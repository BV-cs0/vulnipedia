"""Riesgo de cada puerto (alta, media, baja) y qué hacer para corregirlo.

Las recomendaciones son de defensa: qué significa lo encontrado y cómo arreglarlo o comprobarlo en el equipo.
"""
import re
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

from .analisis import ERROR, NO_EN_NVD, SIN_PRODUCTO, SIN_VERSION, AnalisisServicio
from .cpe import Cpe, partir
from .filtro import NO_AFECTA, clasificar
from .nmap_xml import Host
from .versiones import clave, comparar

ALTA = "alta"
MEDIA = "media"
BAJA = "baja"
NIVELES = (ALTA, MEDIA, BAJA)
_ORDEN = {ALTA: 0, MEDIA: 1, BAJA: 2}

_BASES_DE_DATOS = {"mysql", "postgresql", "ms-sql-s", "mongodb", "mongod", "redis", "oracle-tns", "couchdb",
                   "cassandra", "memcached", "elasticsearch"}
# servicio de nmap → (nivel, consejo)
_SERVICIOS = {
    "telnet": (ALTA, "Telnet manda usuario y contraseña sin cifrar: desactívalo y usa SSH."),
    "ftp": (BAJA, "FTP no cifra nada: si puedes, cámbialo por SFTP o FTPS."),
    "microsoft-ds": (MEDIA, "SMB no debería verse fuera de la red interna: ciérralo en el cortafuegos y "
                            "desactiva SMBv1."),
    "netbios-ssn": (MEDIA, "NetBIOS/SMB no debería verse fuera de la red interna: ciérralo en el cortafuegos."),
    "ms-wbt-server": (MEDIA, "Escritorio remoto expuesto: ponlo detrás de una VPN y activa NLA."),
    "vnc": (MEDIA, "VNC suele ir sin cifrar: úsalo solo a través de SSH o de una VPN, y con contraseña fuerte."),
    "rpcbind": (MEDIA, "rpcbind/NFS: revisa qué carpetas se exportan y limítalas a los equipos que las usan."),
    "nfs": (MEDIA, "NFS: revisa /etc/exports y limita cada carpeta a los equipos que la usan."),
    "snmp": (MEDIA, "SNMP v1/v2c usa comunidades en claro: cambia «public»/«private» y pasa a SNMPv3."),
    "http": (BAJA, "La web va sin cifrar: sírvela por HTTPS."),
}
_BASE_DE_DATOS = (MEDIA, "Base de datos accesible por la red: que escuche solo en localhost o tras el "
                         "cortafuegos, y siempre con contraseña.")


_RE_VULNERABLE = re.compile(r"^\s*State:\s*(?:LIKELY )?VULNERABLE\b", re.MULTILINE)


def es_vulnerable(salida: str) -> bool:
    """La librería vulns de nmap escribe «State: VULNERABLE» (o «LIKELY VULNERABLE») en su propia línea.
    No basta con buscar la palabra: «NOT VULNERABLE» o un banner del equipo escaneado también la llevan."""
    return bool(_RE_VULNERABLE.search(salida))


@dataclass(frozen=True)
class Riesgo:
    nivel: str
    motivos: Tuple[str, ...]            # por qué tiene ese nivel, en una línea cada uno
    consejos: Tuple[str, ...]           # qué hacer

    @property
    def orden(self) -> int:
        return _ORDEN[self.nivel]


def _peor(a: str, b: str) -> str:
    return a if _ORDEN[a] <= _ORDEN[b] else b


def version_que_corrige(a: AnalisisServicio) -> Optional[str]:
    """La versión más baja, mayor que la actual, en la que NVD ya no marca ninguno de sus CVE.
    Candidatas: los «hasta (sin incluir)» de este producto. Cada una se comprueba contra TODOS los CVE
    (un tramo posterior, 2.5.0–2.5.3, puede volver a afectar); si ninguna sirve, no se recomienda versión."""
    if not a.resultados or a.cpe is None:
        return None
    candidatas = {m.hasta_excluida for r in a.resultados for m in r.cve.coincidencias
                  if m.vulnerable and m.hasta_excluida and comparar(a.version, m.hasta_excluida) < 0
                  and (partir(m.criterio) or a.cpe).clave_producto == a.cpe.clave_producto}
    for candidata in sorted(candidatas, key=clave):
        objetivo = Cpe(a.cpe.parte, a.cpe.fabricante, a.cpe.producto, candidata)
        if all(clasificar(r.cve, objetivo).estado == NO_AFECTA for r in a.resultados):
            return candidata
    return None


EPSS_ALTO = 0.5          # FIRST: la mitad o más de probabilidad de que se explote en 30 días


def _nivel_por_cve(a: AnalisisServicio, nombre: str) -> Tuple[str, List[str], List[str]]:
    """El nivel según la señal más fuerte: KEV > exploit en Metasploit > EPSS alto > gravedad."""
    epss = max((r.cve.epss for r in a.resultados if r.cve.epss is not None), default=None)
    urgente = f"Actualiza {nombre} cuanto antes: "
    if a.explotados:
        return ALTA, [f"{a.explotados} CVE se están explotando de verdad (catálogo KEV de la CISA)"], \
            [urgente + "tiene fallos que ya se usan en ataques reales."]
    if a.con_exploit:
        return ALTA, [f"{a.con_exploit} CVE tienen exploit público en Metasploit"], \
            [urgente + "Metasploit tiene exploits para CVE que le afectan."]
    if epss is not None and epss >= EPSS_ALTO:
        return ALTA, [f"EPSS del {epss * 100:.0f} %: es muy probable que se explote pronto"], \
            [urgente + "según EPSS, alguno de sus CVE se va a explotar con mucha probabilidad."]
    grave_con_edb = any(r.cve.gravedad in ("CRITICAL", "HIGH") and r.cve.exploitdb for r in a.resultados)
    if a.peor_gravedad == "CRITICAL" or grave_con_edb:
        motivo = (f"CVE críticos (CVSS {a.peor_cvss:.1f})" if a.peor_gravedad == "CRITICAL" else
                  f"CVE graves (CVSS {a.peor_cvss:.1f}) con exploit público en Exploit-DB")
        return ALTA, [motivo], []
    if a.peor_gravedad in ("HIGH", "MEDIUM"):
        return MEDIA, [f"{len(a.resultados)} CVE, el peor con CVSS {a.peor_cvss:.1f}"], []
    return BAJA, [f"{len(a.resultados)} CVE de gravedad baja"], []


def _por_cve(a: AnalisisServicio) -> Tuple[str, List[str], List[str]]:
    nombre = f"{a.producto.titulo if a.producto else a.puerto.producto} {a.version}".strip()
    nivel, motivos, consejos = _nivel_por_cve(a, nombre)
    if a.explotados and a.con_exploit:
        motivos.append(f"{a.con_exploit} con exploit público en Metasploit")
    if a.con_exploitdb and "Exploit-DB" not in " ".join(motivos):
        motivos.append(f"{a.con_exploitdb} con exploit público en Exploit-DB")
    if a.corregidos:
        motivos.append(f"{len(a.corregidos)} CVE más ya parcheados por la distribución (no cuentan)")
    if not consejos:
        consejos.append(f"Actualiza {nombre}: tiene {len(a.resultados)} CVE publicados.")
    corrige = version_que_corrige(a)
    if corrige:
        consejos.append(f"Según los rangos de NVD, a partir de la versión {corrige} ya no le afecta ninguno.")
    return nivel, motivos, consejos


def _por_scripts(scripts: Sequence[Tuple[str, str]]) -> Tuple[str, List[str], List[str]]:
    nivel, motivos, consejos = BAJA, [], []
    for script, salida in scripts:
        if script == "ftp-anon" and salida.lstrip().startswith("Anonymous FTP login allowed"):
            nivel = ALTA
            motivos.append("nmap ha comprobado que el FTP deja entrar como anónimo")
            consejos.append("Desactiva el acceso anónimo al FTP (en vsftpd, «anonymous_enable=NO») salvo que "
                            "sea un FTP público a propósito y sin nada privado.")
        elif es_vulnerable(salida):
            nivel = ALTA
            motivos.append(f"el script {script} de nmap lo marca como VULNERABLE")
            consejos.append(f"Lee la salida del script {script} y aplica el parche o la configuración que indica.")
    return nivel, motivos, consejos


def evaluar(a: AnalisisServicio) -> Riesgo:
    nivel, motivos, consejos = BAJA, [], []
    if a.resultados:
        nivel, motivos, consejos = _por_cve(a)
    elif a.estado == SIN_VERSION and a.puerto.servicio == "web":
        motivos.append("WhatWeb no ha sacado la versión")
        consejos.append(f"Mira qué versión de {a.puerto.producto} tiene la web (o prueba WhatWeb con «-a 3») "
                        "para saber si tiene CVE.")
    elif a.estado == SIN_VERSION:
        motivos.append("nmap no ha sacado la versión")
        consejos.append("Mira la versión en el propio equipo (o prueba el perfil Estándar, con -sC) para saber "
                        "si tiene CVE.")
    elif a.estado == SIN_PRODUCTO:
        motivos.append("nmap no sabe qué programa es")
        consejos.append("Si no reconoces este servicio, averigua qué proceso lo abre y ciérralo si no hace falta.")
    elif a.estado == NO_EN_NVD:
        motivos.append("NVD no tiene esta versión")
    elif a.estado == ERROR:
        motivos.append("no se ha podido consultar NVD: sus CVE están sin comprobar")
        consejos.append("Vuelve a abrir el escaneo cuando NVD responda (o pon una clave de la API en Ajustes) "
                        "para saber si tiene CVE.")
    elif a.corregidos:
        motivos.append(f"sus {len(a.corregidos)} CVE ya los ha parcheado la distribución (según el banner)")
        consejos.append("Comprueba con el gestor de paquetes del equipo que de verdad tiene esa versión del paquete.")
    else:
        motivos.append("sin CVE conocidos para esta versión")
    nivel_s, motivos_s, consejos_s = _por_scripts(a.puerto.scripts)
    servicio = a.puerto.servicio
    nivel_x, consejo_x = _BASE_DE_DATOS if servicio in _BASES_DE_DATOS else _SERVICIOS.get(servicio, (BAJA, ""))
    if servicio == "http" and a.puerto.tunel == "ssl":         # ya va cifrada (https)
        nivel_x, consejo_x = BAJA, ""
    if consejo_x:
        if nivel_x != BAJA:
            motivos.append(f"servicio {servicio} expuesto")
        consejos.append(consejo_x)
    return Riesgo(_peor(_peor(nivel, nivel_s), nivel_x), tuple(motivos + motivos_s), tuple(consejos + consejos_s))


def evaluar_equipo(equipo: Host) -> Optional[Riesgo]:
    """Riesgo de los scripts de equipo (<hostscript>, como smb-vuln-ms17-010). None si no dicen nada grave."""
    nivel, motivos, consejos = _por_scripts(equipo.scripts)
    return Riesgo(nivel, tuple(motivos), tuple(consejos)) if motivos else None
