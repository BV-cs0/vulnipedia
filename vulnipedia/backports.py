"""Backports de Ubuntu y Debian: CVE que la distribución ya ha corregido sin cambiar la versión de origen.

nmap ve «OpenSSH 7.2p2 Ubuntu 4ubuntu2.10» y NVD dice que 7.2p2 es vulnerable, pero Ubuntu y Debian
aplican los parches en la revisión del paquete (4ubuntu2.1, 10+deb10u2…) sin tocar el número de origen.
Las entradas de OSV (UBUNTU-CVE-… y DEBIAN-CVE-…) dicen en qué versión del paquete se corrigió cada CVE.
"""
import functools
import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from . import __version__
from .cache import DIA, Cache
from .red import ERRORES_RED, abrir

URL_OSV = "https://api.osv.dev/v1/vulns/"
VIDA_CACHE = 7 * DIA
TIEMPO_LIMITE = 20
MAX_CONSULTAS = 150
MAX_LARGO_VERSION = 100

AbrirUrl = Callable[[urllib.request.Request, float], bytes]

PATRON_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
_PATRON_VERSION = re.compile(
    r"\s*(?P<upstream>[0-9][0-9A-Za-z.+~]{0,39})[ -](?P<distro>Ubuntu|Debian)[ -]"
    r"(?P<revision>[0-9][0-9A-Za-z.+~]{0,39})(?=$|\s)", re.IGNORECASE)
_PATRON_EPOCA = re.compile(r"[0-9]+:")

# Producto de nmap (en minúsculas) → paquetes fuente candidatos de Ubuntu/Debian.
PAQUETES_FUENTE: Dict[str, Tuple[str, ...]] = {
    "openssh": ("openssh",), "apache httpd": ("apache2",), "nginx": ("nginx",),
    "proftpd": ("proftpd-dfsg",), "vsftpd": ("vsftpd",), "samba": ("samba",), "postfix": ("postfix",),
    "dovecot": ("dovecot",), "openssl": ("openssl",), "isc bind": ("bind9",), "exim": ("exim4",),
    "mysql": ("mysql-5.7", "mysql-8.0", "mysql-5.5"), "mariadb": ("mariadb", "mariadb-10.3", "mariadb-10.1"),
    "postgresql": ("postgresql-common",), "squid": ("squid", "squid3"), "lighttpd": ("lighttpd",),
    "tomcat": ("tomcat9", "tomcat8"),
}

# Distro → (prefijo del id en OSV, prefijo del ecosistema en «affected»).
PREFIJOS_OSV: Dict[str, Tuple[str, str]] = {"ubuntu": ("UBUNTU-", "Ubuntu:"), "debian": ("DEBIAN-", "Debian:")}


@dataclass(frozen=True)
class PaqueteDistro:
    distro: str                     # «ubuntu» o «debian»
    fuentes: Tuple[str, ...]        # paquetes fuente candidatos
    upstream: str                   # «7.2p2»
    revision: str                   # «4ubuntu2.10»
    version_paquete: str            # «7.2p2-4ubuntu2.10»


def fuentes_de_producto(producto: str) -> Tuple[str, ...]:
    """Paquetes fuente del producto de nmap: primero por prefijo y, si no, por contenido (gana el más largo)."""
    nombre = " ".join(str(producto or "").lower().split())
    if not nombre:
        return ()
    candidatos = [c for c in PAQUETES_FUENTE if nombre.startswith(c)]
    candidatos = candidatos or [c for c in PAQUETES_FUENTE if c in nombre]
    return PAQUETES_FUENTE[max(candidatos, key=len)] if candidatos else ()


def paquete_de_nmap(producto: str, version: str) -> Optional[PaqueteDistro]:
    """El paquete de la distro a partir de «7.2p2 Ubuntu 4ubuntu2.10»; None si no trae revisión o no se conoce."""
    fuentes = fuentes_de_producto(producto)
    if not fuentes or not isinstance(version, str):
        return None
    encontrado = _PATRON_VERSION.match(version)
    if not encontrado:
        return None
    upstream, revision = encontrado.group("upstream"), encontrado.group("revision")
    return PaqueteDistro(distro=encontrado.group("distro").lower(), fuentes=fuentes, upstream=upstream,
                         revision=revision, version_paquete=f"{upstream}-{revision}")


# --- Comparación de versiones de Debian (dpkg) ---

def _es_digito(c: str) -> bool:
    return "0" <= c <= "9"


def _orden(c: str) -> int:
    """Peso de un carácter no numérico: «~» antes que nada, luego el final, luego letras y luego el resto."""
    if not c or _es_digito(c):
        return 0
    if c == "~":
        return -1
    if c.isascii() and c.isalpha():
        return ord(c)
    return ord(c) + 256


def _comparar_no_digitos(a: str, i: int, b: str, j: int) -> Tuple[int, int, int]:
    while (i < len(a) and not _es_digito(a[i])) or (j < len(b) and not _es_digito(b[j])):
        diferencia = _orden(a[i] if i < len(a) else "") - _orden(b[j] if j < len(b) else "")
        if diferencia:
            return diferencia, i, j
        i, j = i + 1, j + 1
    return 0, i, j


def _comparar_digitos(a: str, i: int, b: str, j: int) -> Tuple[int, int, int]:
    while i < len(a) and a[i] == "0":
        i += 1
    while j < len(b) and b[j] == "0":
        j += 1
    primera = 0
    while i < len(a) and _es_digito(a[i]) and j < len(b) and _es_digito(b[j]):
        primera = primera or ord(a[i]) - ord(b[j])
        i, j = i + 1, j + 1
    if i < len(a) and _es_digito(a[i]):
        return 1, i, j
    if j < len(b) and _es_digito(b[j]):
        return -1, i, j
    return primera, i, j


def _comparar_trozo(a: str, b: str) -> int:
    """verrevcmp de dpkg: alterna tramos no numéricos (orden léxico especial) y numéricos (valor)."""
    i = j = 0
    while i < len(a) or j < len(b):
        for paso in (_comparar_no_digitos, _comparar_digitos):
            diferencia, i, j = paso(a, i, b, j)
            if diferencia:
                return diferencia
    return 0


def _partes(version: str) -> Tuple[int, str, str]:
    """(epoch, upstream, revisión). Un epoch que no es un número se deja dentro del upstream."""
    texto = str(version or "").strip()
    epoca = 0
    if _PATRON_EPOCA.match(texto):
        antes, texto = texto.split(":", 1)
        epoca = int(antes)
    if "-" in texto:
        upstream, revision = texto.rsplit("-", 1)
    else:
        upstream, revision = texto, ""
    return epoca, upstream, revision


def comparar_dpkg(a: str, b: str) -> int:
    """-1, 0 o 1 según a sea menor, igual o mayor que b, con las reglas de Debian (epoch:upstream-revisión)."""
    epoca_a, upstream_a, revision_a = _partes(a)
    epoca_b, upstream_b, revision_b = _partes(b)
    diferencia = (epoca_a - epoca_b) or _comparar_trozo(upstream_a, upstream_b) \
        or _comparar_trozo(revision_a, revision_b)
    return (diferencia > 0) - (diferencia < 0)


def upstream_de(version: str) -> str:
    """La versión de origen: sin epoch y sin la revisión tras el último «-»."""
    return _partes(version)[1]


def quitar_epoca(version: str) -> str:
    return _PATRON_EPOCA.sub("", str(version or "").strip(), count=1)


# --- Cliente de OSV con caché ---

class ErrorOsv(Exception):
    """No se ha podido consultar OSV (sin red, servidor caído, límite de peticiones…)."""


class ClienteOsv:
    """Lee entradas de OSV por id. La caché guarda también los 404 («no hay entrada») durante 7 días."""

    def __init__(self, cache: Optional[Cache], abrir_url: AbrirUrl = abrir):
        self._cache = cache
        self._abrir = abrir_url

    def en_cache(self, id_osv: str) -> Tuple[bool, Optional[dict]]:
        """(se sabe, entrada). «Se sabe» con entrada None significa que OSV respondió 404."""
        guardado = self._cache.leer(URL_OSV + id_osv, VIDA_CACHE) if self._cache else None
        if not isinstance(guardado, dict) or not isinstance(guardado.get("hay"), bool):
            return False, None
        entrada = guardado.get("entrada")
        if guardado["hay"] and not isinstance(entrada, dict):
            return False, None
        return True, entrada if guardado["hay"] else None

    def descargar(self, id_osv: str) -> Optional[dict]:
        """La entrada, o None si no existe o ha llegado rota. Lanza ErrorOsv si falla la red."""
        peticion = urllib.request.Request(URL_OSV + id_osv, headers={
            "User-Agent": f"Vulnipedia/{__version__}", "Accept": "application/json"})
        try:
            crudo = self._abrir(peticion, TIEMPO_LIMITE)
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise ErrorOsv(f"OSV ha respondido con el error {e.code}.") from e
            self._guardar(id_osv, None)
            return None
        except ERRORES_RED as e:
            raise ErrorOsv("No se ha podido conectar con OSV.") from e
        except ValueError:          # respuesta demasiado grande: no se guarda, se reintentará otro día
            return None
        entrada = _json_o_nada(crudo)
        if entrada is not None:
            self._guardar(id_osv, entrada)
        return entrada

    def _guardar(self, id_osv: str, entrada: Optional[dict]) -> None:
        if self._cache is None:
            return
        try:
            self._cache.guardar(URL_OSV + id_osv, {"hay": entrada is not None, "entrada": entrada})
        except OSError:
            pass        # sin caché el dato sigue valiendo para esta consulta


def _json_o_nada(crudo: Any) -> Optional[dict]:
    """El JSON como diccionario; None si está roto (no se guarda en la caché)."""
    try:
        datos = json.loads(crudo.decode("utf-8"))
    except (AttributeError, ValueError, RecursionError):      # RecursionError: un JSON trampa muy anidado
        return None
    return datos if isinstance(datos, dict) else None


# --- Lectura de las entradas de OSV ---

def _es_del_paquete(afectado: Any, paquete: PaqueteDistro, ecosistema: str) -> bool:
    if not isinstance(afectado, dict) or not isinstance(afectado.get("package"), dict):
        return False
    nombre, eco = afectado["package"].get("name"), afectado["package"].get("ecosystem")
    return isinstance(eco, str) and eco.startswith(ecosistema) and nombre in paquete.fuentes


def _versiones_fijas(afectado: dict) -> List[str]:
    fijas = []
    rangos = afectado.get("ranges")
    for rango in rangos if isinstance(rangos, list) else ():
        if not isinstance(rango, dict) or rango.get("type") != "ECOSYSTEM":
            continue
        eventos = rango.get("events")
        for evento in eventos if isinstance(eventos, list) else ():
            fija = evento.get("fixed") if isinstance(evento, dict) else None
            if isinstance(fija, str) and 0 < len(fija) <= MAX_LARGO_VERSION:
                fijas.append(fija.strip())
    return fijas


def _version_listada(afectado: dict, paquete: PaqueteDistro) -> bool:
    """OSV enumera en «versions» las versiones afectadas: si está la nuestra, no está corregido."""
    versiones = afectado.get("versions")
    if not isinstance(versiones, list):
        return False
    return any(isinstance(v, str) and quitar_epoca(v) == paquete.version_paquete for v in versiones)


def version_que_corrige(paquete: PaqueteDistro, entrada: Any) -> Optional[str]:
    """La versión fija de la entrada OSV que ya cubre nuestro paquete, o None."""
    afectados = entrada.get("affected") if isinstance(entrada, dict) else None
    if not isinstance(afectados, list) or paquete.distro not in PREFIJOS_OSV:
        return None
    ecosistema = PREFIJOS_OSV[paquete.distro][1]
    fijas: List[str] = []
    for afectado in afectados:
        if not _es_del_paquete(afectado, paquete, ecosistema):
            continue
        if _version_listada(afectado, paquete):
            return None
        # Solo cuentan las versiones fijas del mismo upstream: con otro upstream la revisión no dice nada.
        fijas.extend(f for f in _versiones_fijas(afectado) if upstream_de(f) == paquete.upstream)
    if not fijas:
        return None
    # Si varias versiones de la distro comparten upstream, se exige la mayor: dar por corregido un CVE
    # que no lo está es peor que lo contrario.
    mayor = max(fijas, key=functools.cmp_to_key(comparar_dpkg))
    # nmap nunca muestra el epoch («1:» en «1:7.2p2-4ubuntu2.1») y el paquete real sí lo tiene. Si se
    # comparara tal cual, el epoch 1 ganaría siempre a nuestro 0 y nada constaría como corregido; como
    # el upstream ya es el mismo, el epoch es igual en los dos y se puede quitar sin riesgo.
    nuestra = paquete.version_paquete
    referencia = mayor if _PATRON_EPOCA.match(nuestra) else quitar_epoca(mayor)
    return mayor if comparar_dpkg(nuestra, referencia) >= 0 else None


# --- Fachada ---

class _Ronda:
    """Contadores de una llamada a corregidos()."""

    def __init__(self) -> None:
        self.consultas = 0
        self.sin_red = False
        self.tope = False


def _ids_validos(cve_ids: Iterable[str]) -> List[str]:
    if isinstance(cve_ids, str):
        cve_ids = [cve_ids]
    vistos: List[str] = []
    for cve_id in cve_ids or ():
        normal = str(cve_id or "").strip().upper()
        if PATRON_CVE.fullmatch(normal) and normal not in vistos:
            vistos.append(normal)
    return vistos


class Backports:
    def __init__(self, cache: Optional[Cache], abrir_url: AbrirUrl = abrir, max_consultas: int = MAX_CONSULTAS,
                 sin_conexion: Callable[[], bool] = lambda: False) -> None:
        self._sin_conexion = sin_conexion
        self._osv = ClienteOsv(cache, abrir_url)
        self._max = max(0, max_consultas)

    def corregido(self, paquete: PaqueteDistro, cve_id: str) -> Optional[str]:
        """La versión del paquete que corrige el CVE si la nuestra ya la incluye; None si no consta o no se sabe."""
        resultado, _ = self.corregidos(paquete, [cve_id])
        return resultado.get(str(cve_id or "").strip().upper())

    def corregidos(self, paquete: PaqueteDistro, cve_ids: Iterable[str]) -> Tuple[Dict[str, str], str]:
        """{cve: versión que lo corrige} y un aviso (vacío si todo fue bien). Nunca lanza excepciones."""
        if not isinstance(paquete, PaqueteDistro) or paquete.distro not in PREFIJOS_OSV:
            return {}, ""
        if self._sin_conexion():
            return {}, "Sin conexión: no se han comprobado los parches de Debian/Ubuntu."
        prefijo = PREFIJOS_OSV[paquete.distro][0]
        ronda = _Ronda()
        resultado: Dict[str, str] = {}
        for cve_id in _ids_validos(cve_ids):
            fija = version_que_corrige(paquete, self._entrada(prefijo + cve_id, ronda))
            if fija:
                resultado[cve_id] = fija
        return resultado, self._aviso(ronda)

    def _entrada(self, id_osv: str, ronda: _Ronda) -> Optional[dict]:
        sabido, entrada = self._osv.en_cache(id_osv)
        if sabido:
            return entrada
        if ronda.sin_red:
            return None
        if ronda.consultas >= self._max:
            ronda.tope = True
            return None
        ronda.consultas += 1
        try:
            return self._osv.descargar(id_osv)
        except ErrorOsv:
            ronda.sin_red = True        # no se insiste: el resto sale solo de la caché
            return None

    def _aviso(self, ronda: _Ronda) -> str:
        avisos = []
        if ronda.sin_red:
            avisos.append("No se ha podido consultar OSV (¿sin conexión?): los parches de Ubuntu y Debian "
                          "solo se han mirado en la caché.")
        if ronda.tope:
            avisos.append(f"Hay más de {self._max} CVE por consultar en OSV: los parches del resto se "
                          "comprobarán en la próxima búsqueda.")
        return " ".join(avisos)
