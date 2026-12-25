"""De los servicios que ha visto nmap (-sV) a sus CVE: producto y versión → NVD → KEV."""
import re
from dataclasses import dataclass, replace
from typing import Callable, Dict, List, Optional, Protocol, Tuple

from .cpe import COMODINES, Cpe, desde_uri
from .filtro import Resultado, filtrar
from .modelos import Cve, Producto
from .nmap_xml import Host, Informe, Puerto
from .nvd import BusquedaProductos, ErrorNvd
from .versiones import comparar

CON_CVE = "con CVE"
SIN_CVE = "sin CVE conocidos"
SIN_VERSION = "sin versión"
SIN_PRODUCTO = "sin identificar"
NO_EN_NVD = "no está en NVD"
ERROR = "error"
BUSCANDO = "buscando CVE…"

GRAVEDADES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "")
MAX_SERVICIOS = 300          # más servicios serían horas de consultas a NVD sin clave
_VERSION_IMPRECISA = re.compile(r" - |\bor (?:later|earlier|newer|older)\b|\.x\b", re.IGNORECASE)
MarcarKev = Callable[[List[Cve]], Tuple[List[Cve], str]]
# (puerto, CVE) → ({cve: versión del paquete que lo corrige}, aviso): parches de Debian/Ubuntu (backports).
MarcarBackports = Callable[[Puerto, List[str]], Tuple[Dict[str, str], str]]


class OrigenNvd(Protocol):
    def versiones(self, producto: Cpe) -> List[Cpe]: ...
    def cves_de_version(self, cpe: Cpe) -> List[Cve]: ...
    def buscar_productos(self, texto: str) -> BusquedaProductos: ...


@dataclass(frozen=True)
class AnalisisServicio:
    host: str
    puerto: Puerto
    producto: Optional[Producto]
    version: str
    estado: str
    resultados: Tuple[Resultado, ...] = ()
    mensaje: str = ""
    cpe: Optional[Cpe] = None           # la entrada del diccionario de NVD que se ha consultado
    corregidos: Tuple[Resultado, ...] = ()   # afectan a la versión, pero la distribución ya los parcheó

    @property
    def peor_cvss(self) -> Optional[float]:
        notas = [r.cve.cvss for r in self.resultados if r.cve.cvss is not None]
        return max(notas) if notas else None

    @property
    def peor_gravedad(self) -> str:
        presentes = {r.cve.gravedad for r in self.resultados}
        return next((g for g in GRAVEDADES if g and g in presentes), "")

    @property
    def explotados(self) -> int:
        return sum(r.cve.kev for r in self.resultados)

    @property
    def con_exploit(self) -> int:
        """CVE con módulo «exploit» de Metasploit (ataque público listo para usar)."""
        return sum(r.cve.exploit_publico for r in self.resultados)

    @property
    def con_exploitdb(self) -> int:
        """CVE con exploit público en Exploit-DB."""
        return sum(bool(r.cve.exploitdb) for r in self.resultados)


def cpe_de_puerto(puerto: Puerto) -> Optional[Cpe]:
    """El primer CPE de aplicación («a») que da nmap para el puerto."""
    for uri in puerto.cpes:
        cpe = desde_uri(uri)
        if cpe is not None and cpe.parte == "a":
            return cpe
    return None


def version_de_puerto(puerto: Puerto, cpe: Optional[Cpe]) -> str:
    """La del CPE; si no tiene, el primer trozo de lo que dice nmap («7.2p2 Ubuntu 4ubuntu2.10» → «7.2p2»).
    Si nmap solo da una horquilla («3.X - 4.X», «9.6.0 or later»), no hay versión: sería engañoso."""
    if _VERSION_IMPRECISA.search(puerto.version):
        return ""
    if cpe is not None and cpe.version not in COMODINES:
        return cpe.version_completa
    trozos = puerto.version.split()
    return trozos[0] if trozos and any(c.isdigit() for c in trozos[0]) else ""


def elegir_entrada(version: str, versiones: List[Cpe]) -> Optional[Cpe]:
    """La entrada del diccionario igual a la versión de nmap («7.2p2» == «7.2» + «p2»); la final si hay varias."""
    iguales = [v for v in versiones if comparar(v.version_completa, version) == 0]
    finales = [v for v in iguales if v.actualizacion in COMODINES]
    return (finales or iguales or [None])[0]


class Analizador:
    """Recuerda lo ya consultado: si diez equipos tienen el mismo OpenSSH, NVD se consulta una vez."""

    def __init__(self, nvd: OrigenNvd, marcar_kev: MarcarKev, backports: Optional[MarcarBackports] = None):
        self.nvd = nvd
        self.marcar_kev = marcar_kev
        self.backports = backports
        self.aviso_kev = ""
        self._parches: Dict[Tuple[str, str, str], Dict[str, str]] = {}
        self._productos: Dict[str, Optional[Tuple[Producto, List[Cpe], str]]] = {}
        self._cves: Dict[Tuple[str, str], Tuple[Cpe, Tuple[Resultado, ...]]] = {}

    def _producto(self, cpe: Cpe, nombre: str) -> Optional[Tuple[Producto, List[Cpe], str]]:
        clave = cpe.clave_producto
        if clave not in self._productos:
            self._productos[clave] = self._resolver(Cpe(cpe.parte, cpe.fabricante, cpe.producto), nombre)
        return self._productos[clave]

    def _resolver(self, cpe: Cpe, nombre: str) -> Optional[Tuple[Producto, List[Cpe], str]]:
        """El producto en NVD, sus versiones y una nota si el fabricante no es el que dice nmap."""
        versiones = self.nvd.versiones(cpe)
        if versiones:
            return Producto(cpe, nombre or cpe.producto, len(versiones)), versiones, ""
        # Plan B: nmap dice «vsftpd:vsftpd» y NVD «vsftpd_project:vsftpd». Se busca por el nombre del producto
        # y solo se acepta si hay UN fabricante con ese producto: con varios, se podrían mezclar programas.
        encontrados = self.nvd.buscar_productos(cpe.producto.replace("_", " ")).productos
        candidatos = [p for p in encontrados if p.cpe.producto == cpe.producto and p.cpe.parte == cpe.parte]
        if len(candidatos) != 1:
            return None
        versiones = self.nvd.versiones(candidatos[0].cpe)
        nota = (f"nmap lo llama «{cpe.fabricante}:{cpe.producto}» y NVD «{candidatos[0].cpe.fabricante}:"
                f"{cpe.producto}»: comprueba que es el mismo programa.")
        if not versiones:
            return None
        return replace(candidatos[0], titulo=nombre or candidatos[0].titulo), versiones, nota

    def servicio(self, host: Host, puerto: Puerto) -> AnalisisServicio:
        cpe = cpe_de_puerto(puerto)
        if cpe is None:
            return AnalisisServicio(host.direccion, puerto, None, "", SIN_PRODUCTO,
                                    mensaje="nmap no identifica el producto de este puerto.")
        version = version_de_puerto(puerto, cpe)
        nombre = puerto.producto or cpe.producto
        if not version:
            consejo = ("WhatWeb no ha sacado la versión: prueba con «-a 3» en sus opciones o búscala a mano."
                       if puerto.servicio == "web" else
                       "nmap no ha sacado la versión: prueba el perfil con scripts o búscala a mano.")
            return AnalisisServicio(host.direccion, puerto, Producto(cpe, nombre, 0), "", SIN_VERSION,
                                    mensaje=consejo)
        try:
            return self._consultar(host, puerto, cpe, nombre, version)
        except ErrorNvd as e:
            return AnalisisServicio(host.direccion, puerto, Producto(cpe, nombre, 0), version, ERROR, mensaje=str(e))

    def _consultar(self, host: Host, puerto: Puerto, cpe: Cpe, nombre: str, version: str) -> AnalisisServicio:
        resuelto = self._producto(cpe, nombre)
        if resuelto is None:
            return AnalisisServicio(host.direccion, puerto, Producto(cpe, nombre, 0), version, NO_EN_NVD,
                                    mensaje=f"NVD no tiene «{cpe.fabricante}:{cpe.producto}» en su diccionario.")
        producto, versiones, nota = resuelto
        clave = (producto.cpe.clave_producto, version.lower())
        if clave not in self._cves:
            entrada = elegir_entrada(version, versiones)
            if entrada is None:
                return AnalisisServicio(host.direccion, puerto, producto, version, NO_EN_NVD,
                                        mensaje=f"La versión {version} no está en el diccionario de NVD.")
            cves, aviso = self.marcar_kev(self.nvd.cves_de_version(entrada))
            self._avisar(aviso)
            self._cves[clave] = (entrada, tuple(filtrar(cves, entrada)))
        entrada, todos = self._cves[clave]
        resultados, corregidos = self._separar_parcheados(puerto, todos)
        estado = CON_CVE if resultados else SIN_CVE
        return AnalisisServicio(host.direccion, puerto, producto, version, estado, resultados, nota, entrada,
                                corregidos)

    def _avisar(self, aviso: str) -> None:
        """Junta los avisos (KEV, EPSS, OSV…) sin repetirlos, para que uno no tape a otro."""
        if aviso and aviso not in self.aviso_kev:
            self.aviso_kev = f"{self.aviso_kev} {aviso}".strip()

    def _separar_parcheados(self, puerto: Puerto, resultados: Tuple[Resultado, ...]
                            ) -> Tuple[Tuple[Resultado, ...], Tuple[Resultado, ...]]:
        """Los que siguen abiertos y los que el paquete de la distribución ya corrige («7.2p2 Ubuntu 4ubuntu2.10»)."""
        if self.backports is None or not resultados:
            return resultados, ()
        clave = (puerto.producto.lower(), puerto.version, ",".join(r.cve.id for r in resultados))
        if clave not in self._parches:
            parches, aviso = self.backports(puerto, [r.cve.id for r in resultados])
            self._parches[clave] = parches
            self._avisar(aviso)
        parches = self._parches[clave]
        abiertos = tuple(r for r in resultados if r.cve.id not in parches)
        cerrados = tuple(replace(r, cve=r.cve.con_backport(parches[r.cve.id])) for r in resultados
                         if r.cve.id in parches)
        return abiertos, cerrados


def servicios_abiertos(informe: Informe) -> List[Tuple[Host, Puerto]]:
    return [(h, p) for h in informe.hosts if h.estado == "up" for p in h.puertos if p.estado == "open"]


def analizar(informe: Informe, nvd: OrigenNvd, marcar_kev: MarcarKev,
             progreso: Optional[Callable[[str], None]] = None,
             cancelado: Callable[[], bool] = lambda: False,
             al_servicio: Optional[Callable[[AnalisisServicio], None]] = None,
             backports: Optional[MarcarBackports] = None) -> Tuple[List[AnalisisServicio], str]:
    """Analiza cada puerto abierto. Devuelve los análisis y los avisos (KEV, recorte; vacío si todo fue bien)."""
    analizador = Analizador(nvd, marcar_kev, backports)
    pendientes = servicios_abiertos(informe)
    recorte = ""
    if len(pendientes) > MAX_SERVICIOS:
        recorte = (f"Solo se han buscado los CVE de los {MAX_SERVICIOS} primeros servicios de {len(pendientes)}: "
                   "escanea menos equipos a la vez.")
        pendientes = pendientes[:MAX_SERVICIOS]
    hechos: List[AnalisisServicio] = []
    for n, (host, puerto) in enumerate(pendientes, 1):
        if cancelado():
            break
        if progreso:
            nombre = " ".join(x for x in (puerto.producto, puerto.version.split(" ")[0]) if x) or puerto.servicio
            progreso(f"Buscando CVE: {n} de {len(pendientes)} — {nombre} en {host.direccion}:{puerto.numero}")
        hecho = analizador.servicio(host, puerto)
        hechos.append(hecho)
        if al_servicio:
            al_servicio(hecho)
    return hechos, " ".join(a for a in (recorte, analizador.aviso_kev) if a)


def resumen(analisis: List[AnalisisServicio]) -> Dict[str, int]:
    """CVE distintos por gravedad («CRITICAL»… y «» sin puntuación) y explotados distintos («KEV»)."""
    vistos: Dict[str, Cve] = {}
    for a in analisis:
        for r in a.resultados:
            vistos[r.cve.id] = r.cve
    cuentas = {g: 0 for g in GRAVEDADES}
    for cve in vistos.values():
        cuentas[cve.gravedad if cve.gravedad in cuentas else ""] += 1
    cuentas["KEV"] = sum(c.kev for c in vistos.values())
    cuentas["MSF"] = sum(c.exploit_publico for c in vistos.values())
    cuentas["EDB"] = sum(bool(c.exploitdb) for c in vistos.values())
    return cuentas
