"""Cliente de la API 2.0 de NVD (National Vulnerability Database) del NIST.

Sin clave, NVD deja 5 peticiones cada 30 segundos: se espera 6 s entre una y otra. Con clave gratuita,
50 cada 30 s: se espera 0,6 s. Las respuestas se guardan en caché para no repetir consultas.
"""
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from . import __version__
from .cache import DIA, Cache
from .cpe import Cpe, partir
from .modelos import Cve, Producto, Rama, cve_de_json
from .red import ERRORES_RED, abrir
from .versiones import clave

BASE = "https://services.nvd.nist.gov/rest/json"
TIEMPO_LIMITE = 60
ESPERA_SIN_CLAVE = 6.0
ESPERA_CON_CLAVE = 0.6
REINTENTOS = (6, 12, 24)
CODIGOS_REINTENTO = {403, 429, 500, 502, 503, 504}
POR_PAGINA_CVE = 2000
POR_PAGINA_CPE = 10000
MAX_PAGINAS = 50                    # 100 000 CVE: más que cualquier producto real
_RE_NOMBRE_PEGADO = re.compile(r"^([^\W\d_]{2,})(\d)")   # «drupal8»: nombre y versión sin espacio
PRODUCTOS_POR_BUSQUEDA = 500
_RE_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)

AbrirUrl = Callable[[urllib.request.Request, float], bytes]
Progreso = Callable[[str], None]


@dataclass(frozen=True)
class BusquedaProductos:
    productos: Tuple[Producto, ...]
    leidas: int                  # entradas del diccionario leídas
    total: int                   # entradas que coinciden en NVD

    @property
    def recortada(self) -> bool:
        return self.total > self.leidas


class ErrorNvd(Exception):
    """Algo ha ido mal hablando con NVD. El mensaje ya está en español y listo para enseñarlo."""


def separar_version(texto: str) -> str:
    return _RE_NOMBRE_PEGADO.sub(r"\1 \2", texto)


def es_id_cve(texto: str) -> bool:
    return bool(_RE_CVE.match((texto or "").strip()))


class ClienteNvd:
    def __init__(self, cache: Cache, clave_api: str = "", abrir_url: AbrirUrl = abrir,
                 reloj: Callable[[], float] = time.monotonic, dormir: Callable[[float], None] = time.sleep):
        self._cache = cache
        self._clave = (clave_api or "").strip()
        self._abrir = abrir_url
        self._reloj = reloj
        self._dormir = dormir
        self._cerrojo = threading.Lock()
        self._ultima_peticion: Optional[float] = None

    def con_clave(self, clave_api: str) -> "ClienteNvd":
        """Otro cliente igual pero con otra clave de API (vacía = sin clave)."""
        return ClienteNvd(self._cache, clave_api, self._abrir, self._reloj, self._dormir)

    @property
    def tiene_clave(self) -> bool:
        return bool(self._clave)

    # ---------- peticiones ----------

    @staticmethod
    def construir_url(ruta: str, parametros: Dict[str, Any], marcas: Tuple[str, ...] = ()) -> str:
        """URL con los parámetros codificados. Las `marcas` (p. ej. isVulnerable) van sin «=»."""
        consulta = urllib.parse.urlencode(parametros)
        extra = "&".join(marcas)
        unidas = "&".join(t for t in (consulta, extra) if t)
        return f"{BASE}/{ruta}?{unidas}" if unidas else f"{BASE}/{ruta}"

    def _esperar_turno(self) -> None:
        espera = ESPERA_CON_CLAVE if self._clave else ESPERA_SIN_CLAVE
        with self._cerrojo:
            if self._ultima_peticion is not None:
                falta = espera - (self._reloj() - self._ultima_peticion)
                if falta > 0:
                    self._dormir(falta)
            self._ultima_peticion = self._reloj()

    def _peticion(self, url: str) -> urllib.request.Request:
        peticion = urllib.request.Request(
            url, headers={"User-Agent": f"Vulnipedia/{__version__}", "Accept": "application/json"})
        if self._clave:
            # En la cabecera (nunca en la URL ni en la caché) y sin reenviarla si hubiera una redirección.
            peticion.add_unredirected_header("apiKey", self._clave)
        return peticion

    def _descargar(self, url: str) -> Dict[str, Any]:
        ultimo_error = ""
        for intento in range(len(REINTENTOS) + 1):
            self._esperar_turno()
            try:
                datos = json.loads(self._abrir(self._peticion(url), TIEMPO_LIMITE).decode("utf-8"))
            except urllib.error.HTTPError as e:
                if e.code == 404 and "apikey" in str(e.headers.get("message", "")).lower():
                    raise ErrorNvd("NVD dice que la clave de la API no es válida. "
                                   "Revísala o quítala en Ajustes → Clave de la API de NVD.") from e
                if e.code == 404:
                    raise ErrorNvd("NVD no encuentra lo que se ha pedido.") from e
                if e.code not in CODIGOS_REINTENTO:
                    raise ErrorNvd(f"NVD ha respondido con un error {e.code}.") from e
                ultimo_error = f"NVD está saturado (error {e.code})"
            except urllib.error.URLError as e:
                ultimo_error = f"No se puede conectar con NVD ({e.reason})"
            except ERRORES_RED:
                ultimo_error = "NVD no responde o ha cortado la respuesta"
            except ValueError as e:
                raise ErrorNvd("NVD ha devuelto una respuesta que no se entiende.") from e
            else:
                if isinstance(datos, dict):
                    return datos
                raise ErrorNvd("NVD ha devuelto una respuesta que no se entiende.")
            if intento < len(REINTENTOS):
                self._dormir(REINTENTOS[intento])
        raise ErrorNvd(f"{ultimo_error}. Prueba de nuevo en un minuto.")

    def _consultar(self, url: str, vida: float, refrescar: bool) -> Dict[str, Any]:
        if not refrescar:
            guardado = self._cache.leer(url, vida)
            if isinstance(guardado, dict):
                return guardado
        datos = self._descargar(url)
        try:
            self._cache.guardar(url, datos)
        except OSError:
            pass        # sin caché (disco lleno, permisos...) la consulta sigue valiendo
        return datos

    def _paginar(self, ruta: str, parametros: Dict[str, Any], marcas: Tuple[str, ...], lista: str,
                 por_pagina: int, vida: float, refrescar: bool, progreso: Optional[Progreso]) -> List[dict]:
        elementos: List[dict] = []
        inicio, total = 0, None
        for _ in range(MAX_PAGINAS):
            if total is not None and inicio >= total:
                break
            pagina = inicio // por_pagina + 1
            if progreso:
                paginas = "?" if total is None else str(max(1, -(-total // por_pagina)))
                progreso(f"Consultando NVD… página {pagina} de {paginas}")
            url = self.construir_url(ruta, {**parametros, "resultsPerPage": por_pagina, "startIndex": inicio}, marcas)
            datos = self._consultar(url, vida, refrescar)
            pagina_cruda = datos.get(lista)
            nuevos = pagina_cruda if isinstance(pagina_cruda, list) else []
            elementos.extend(e for e in nuevos if isinstance(e, dict))
            total = _entero(datos.get("totalResults"), len(elementos))
            if not nuevos:
                break
            inicio += len(nuevos)
        return elementos

    # ---------- consultas ----------

    def buscar_productos(self, texto: str, refrescar: bool = False,
                         progreso: Optional[Progreso] = None) -> BusquedaProductos:
        """Productos del diccionario CPE que coinciden con el texto, los más frecuentes primero.
        Solo se lee la primera página: si hay más, `recortada` lo dice para pedir algo más concreto."""
        texto = (texto or "").strip()
        if not texto:
            return BusquedaProductos((), 0, 0)
        busqueda = self._buscar_productos(texto, refrescar, progreso)
        separado = separar_version(texto)
        if not busqueda.productos and separado != texto:
            busqueda = self._buscar_productos(separado, refrescar, progreso)   # «drupal8» → «drupal 8»
        return busqueda

    def _buscar_productos(self, texto: str, refrescar: bool, progreso: Optional[Progreso]) -> BusquedaProductos:
        if progreso:
            progreso(f"Buscando «{texto}» en el diccionario de productos de NVD…")
        url = self.construir_url("cpes/2.0", {"keywordSearch": texto, "resultsPerPage": PRODUCTOS_POR_BUSQUEDA})
        datos = self._consultar(url, 7 * DIA, refrescar)
        entradas = [p for p in datos.get("products") or [] if isinstance(p, dict)]
        total = _entero(datos.get("totalResults"), len(entradas))
        return BusquedaProductos(tuple(agrupar_productos(entradas)), len(entradas), total)

    def versiones(self, producto: Cpe, refrescar: bool = False,
                  progreso: Optional[Progreso] = None) -> List[Cpe]:
        """Todas las versiones del producto en el diccionario CPE (sin las obsoletas), ordenadas."""
        patron = f"cpe:2.3:{producto.clave_producto}"
        productos = self._paginar("cpes/2.0", {"cpeMatchString": patron}, (), "products",
                                  POR_PAGINA_CPE, 7 * DIA, refrescar, progreso)
        return lista_de_versiones(productos, producto)

    def cves_de_version(self, cpe: Cpe, refrescar: bool = False,
                        progreso: Optional[Progreso] = None) -> List[Cve]:
        """Los CVE en los que NVD marca esa versión concreta como vulnerable."""
        elementos = self._paginar("cves/2.0", {"cpeName": cpe.nombre()}, ("isVulnerable",),
                                  "vulnerabilities", POR_PAGINA_CVE, DIA, refrescar, progreso)
        return cves_sin_repetir(e.get("cve") for e in elementos)

    def cves_de_rama(self, rama: Rama, refrescar: bool = False,
                     progreso: Optional[Progreso] = None) -> List[Cve]:
        """Los CVE cuyo rango toca alguna versión de la rama (p. ej. 8.x = de 8 a antes de 9).
        Trae también algo de ruido (módulos que «funcionan sobre» el producto): lo quita `filtro`."""
        parametros = {"virtualMatchString": f"cpe:2.3:{rama.producto.clave_producto}",
                      "versionStart": rama.desde, "versionStartType": "including",
                      "versionEnd": rama.hasta, "versionEndType": "excluding"}
        elementos = self._paginar("cves/2.0", parametros, (), "vulnerabilities", POR_PAGINA_CVE, DIA,
                                  refrescar, progreso)
        return cves_sin_repetir(e.get("cve") for e in elementos)

    def cve(self, cve_id: str, refrescar: bool = False) -> Optional[Cve]:
        """Un CVE suelto por su identificador, o None si NVD no lo tiene."""
        cve_id = (cve_id or "").strip().upper()
        if not es_id_cve(cve_id):
            raise ErrorNvd(f"«{cve_id}» no es un identificador de CVE (tiene que ser como CVE-2018-7600).")
        datos = self._consultar(self.construir_url("cves/2.0", {"cveId": cve_id}), DIA, refrescar)
        encontrados = cves_sin_repetir(v.get("cve") for v in datos.get("vulnerabilities") or [] if isinstance(v, dict))
        return encontrados[0] if encontrados else None


# ---------- tratamiento de las respuestas (puro) ----------

def _entero(valor: Any, por_defecto: int) -> int:
    try:
        return int(valor)
    except (TypeError, ValueError):
        return por_defecto


def cves_sin_repetir(objetos: Iterable[Any]) -> List[Cve]:
    """Los CVE en orden, sin repetidos ni rotos (sin id o con campos de tipos inesperados)."""
    vistos, resultado = set(), []
    for objeto in objetos:
        if not isinstance(objeto, dict):
            continue
        try:
            cve = cve_de_json(objeto)
        except (AttributeError, TypeError, ValueError):
            continue
        if cve.id and cve.id not in vistos:
            vistos.add(cve.id)
            resultado.append(cve)
    return resultado

def titulo_ingles(cpe_json: dict) -> str:
    for titulo in cpe_json.get("titles") or []:
        if titulo.get("lang") == "en" and titulo.get("title"):
            return str(titulo["title"])
    return ""


def quitar_version(titulo: str, version: str) -> str:
    """«Drupal 8.0.0 Beta 10» → «Drupal»: corta el título donde empieza la versión."""
    if version and version not in ("*", "-"):
        posicion = titulo.lower().find(version.lower())
        if posicion > 0:
            return titulo[:posicion].strip(" -:,")
    return titulo


def agrupar_productos(productos: List[dict]) -> List[Producto]:
    """Junta las entradas del diccionario por fabricante:producto y cuenta cuántas versiones tiene cada uno."""
    cuentas: Dict[str, int] = {}
    titulos: Dict[str, str] = {}
    cpes: Dict[str, Cpe] = {}
    for entrada in productos:
        datos = entrada.get("cpe") or {}
        cpe = partir(datos.get("cpeName", ""))
        if cpe is None:
            continue
        clave = cpe.clave_producto
        cuentas[clave] = cuentas.get(clave, 0) + 1
        cpes.setdefault(clave, Cpe(cpe.parte, cpe.fabricante, cpe.producto))
        if clave not in titulos:
            titulos[clave] = quitar_version(titulo_ingles(datos), cpe.version) or cpe.producto
    orden = sorted(cuentas, key=lambda c: (-cuentas[c], c))
    return [Producto(cpes[c], titulos[c], cuentas[c]) for c in orden]


def lista_de_versiones(productos: List[dict], producto: Cpe) -> List[Cpe]:
    vistos, resultado = set(), []
    for entrada in productos:
        datos = entrada.get("cpe") or {}
        if datos.get("deprecated"):
            continue
        cpe = partir(datos.get("cpeName", ""))
        if cpe is None or cpe.clave_producto != producto.clave_producto or cpe.version in ("*", "-"):
            continue
        if (cpe.version, cpe.actualizacion) not in vistos:
            vistos.add((cpe.version, cpe.actualizacion))
            resultado.append(cpe)
    sin_update = ("*", "-")
    return sorted(resultado, key=lambda c: (clave(c.version), c.actualizacion not in sin_update, c.actualizacion))
