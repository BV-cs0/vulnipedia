"""Puntuación EPSS de FIRST: la probabilidad de que un CVE se explote en los próximos 30 días.

Complementa a KEV (lo que ya se está explotando) y a la gravedad CVSS (lo grave que sería): sirve para
ordenar qué corregir antes. Se consulta por tandas de hasta 100 CVE y cada CVE se guarda un día en la caché.
"""
import json
import math
import re
import urllib.request
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Sequence, Tuple

if TYPE_CHECKING:
    from .base_local import BaseLocal

from . import __version__
from .cache import DIA, Cache
from .nvd import ErrorNvd
from .red import ERRORES_RED, abrir

URL_EPSS = "https://api.first.org/data/v1/epss"
MAX_POR_PETICION = 100
TIEMPO_LIMITE = 30
INTENTOS = 2
VIDA_CACHE = DIA
PREFIJO_CACHE = "epss:"
SIN_PUNTUACION = "sin_puntuacion"
_RE_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.ASCII)
_RE_FECHA = re.compile(r"\d{4}-\d{2}-\d{2}", re.ASCII)

AbrirUrl = Callable[[urllib.request.Request, float], bytes]


class ErrorEpss(Exception):
    """No se ha podido conseguir la puntuación EPSS."""


@dataclass(frozen=True)
class Epss:
    probabilidad: float     # 0…1: probabilidad de explotación en los próximos 30 días
    percentil: float        # 0…1: qué parte de los CVE tiene una probabilidad igual o menor
    fecha: str              # día del cálculo, «2026-12-23»


def texto_epss(e: Optional[Epss]) -> str:
    """«97,3 %», o «» si no hay puntuación."""
    if e is None:
        return ""
    return f"{e.probabilidad * 100:.1f} %".replace(".", ",")


def epss_de_dato(dato: Any) -> Optional[Tuple[str, Epss]]:
    """(CVE, Epss) de una entrada de la respuesta, o None si algo no cuadra."""
    if not isinstance(dato, dict):
        return None
    cve = dato.get("cve")
    probabilidad, percentil = _fraccion(dato.get("epss")), _fraccion(dato.get("percentile"))
    if not (isinstance(cve, str) and _RE_CVE.fullmatch(cve.strip().upper())):
        return None
    if probabilidad is None or percentil is None:
        return None
    fecha = dato.get("date")
    fecha = fecha if isinstance(fecha, str) and _RE_FECHA.fullmatch(fecha) else ""
    return cve.strip().upper(), Epss(probabilidad, percentil, fecha)


def _fraccion(valor: Any) -> Optional[float]:
    """Un número entre 0 y 1 (la API los manda como texto, «0.97»); None si no lo es."""
    if isinstance(valor, bool) or not isinstance(valor, (str, int, float)):
        return None
    try:
        numero = float(valor)
    except ValueError:
        return None
    return numero if math.isfinite(numero) and 0.0 <= numero <= 1.0 else None


def puntuaciones_de_json(datos: Any) -> Dict[str, Epss]:
    """Las puntuaciones válidas de la respuesta. Lanza ErrorEpss si la respuesta no tiene la forma esperada."""
    lista = datos.get("data") if isinstance(datos, dict) else None
    if not isinstance(datos, dict) or datos.get("status") != "OK" or not isinstance(lista, list):
        raise ErrorEpss("La respuesta de FIRST ha llegado en un formato que no se entiende.")
    puntuaciones: Dict[str, Epss] = {}
    for dato in lista:
        par = epss_de_dato(dato)
        if par is not None:
            puntuaciones[par[0]] = par[1]
    return puntuaciones


def normalizar(cve_ids: Sequence[str]) -> List[str]:
    """Los CVE válidos, en mayúsculas y sin repetir, en el mismo orden."""
    vistos: Dict[str, None] = {}
    for cve_id in cve_ids:
        cve_id = cve_id.strip().upper() if isinstance(cve_id, str) else ""
        if _RE_CVE.fullmatch(cve_id):
            vistos[cve_id] = None
    return list(vistos)


class FuenteEpss:
    def __init__(self, cache: Cache, abrir_url: AbrirUrl = abrir, intentos: int = INTENTOS,
                 base: Optional["BaseLocal"] = None, usar_local: Callable[[], bool] = lambda: False) -> None:
        self._base = base
        self._usar_local = usar_local
        self._cache = cache
        self._abrir = abrir_url
        self._intentos = max(1, intentos)

    def puntuaciones(self, cve_ids: Sequence[str]) -> Tuple[Dict[str, Epss], str]:
        """Las puntuaciones que se conocen y un aviso («» si todo ha ido bien). Nunca lanza excepciones:
        sin red devuelve lo que haya en la caché."""
        try:
            if self._base is not None and self._usar_local():
                return self._base.epss(normalizar(cve_ids)), ""
        except ErrorNvd:
            return {}, "No se han podido leer las puntuaciones EPSS sin conexión."
        conocidas: Dict[str, Epss] = {}
        pendientes: List[str] = []
        for cve_id in normalizar(cve_ids):
            guardado = self._leer(cve_id)
            if guardado is None:
                pendientes.append(cve_id)
            elif isinstance(guardado, Epss):
                conocidas[cve_id] = guardado
        for inicio in range(0, len(pendientes), MAX_POR_PETICION):
            tanda = pendientes[inicio:inicio + MAX_POR_PETICION]
            try:
                nuevas = self._descargar(tanda)
            except ErrorEpss as e:
                return conocidas, f"{e} {len(pendientes) - inicio} CVE salen sin puntuación EPSS."
            except Exception as e:      # noqa: BLE001 — la puntuación es un extra: nunca debe tumbar el análisis
                return conocidas, (f"Fallo inesperado al consultar EPSS ({type(e).__name__}): "
                                   f"{len(pendientes) - inicio} CVE salen sin puntuación EPSS.")
            conocidas.update(nuevas)
            self._guardar(tanda, nuevas)
        return conocidas, ""

    def _leer(self, cve_id: str) -> Optional[object]:
        """Un Epss, SIN_PUNTUACION si FIRST no tenía nada, o None si no está en la caché (o está roto)."""
        try:
            guardado = self._cache.leer(PREFIJO_CACHE + cve_id, VIDA_CACHE)
        except (OSError, ValueError, TypeError, RecursionError):
            return None
        if isinstance(guardado, dict) and guardado.get(SIN_PUNTUACION) is True:
            return SIN_PUNTUACION
        if not isinstance(guardado, dict):
            return None
        par = epss_de_dato({"cve": cve_id, "epss": guardado.get("epss"),
                            "percentile": guardado.get("percentil"), "date": guardado.get("fecha")})
        return par[1] if par is not None else None

    def _guardar(self, tanda: Sequence[str], nuevas: Dict[str, Epss]) -> None:
        for cve_id in tanda:
            e = nuevas.get(cve_id)
            datos = ({SIN_PUNTUACION: True} if e is None
                     else {"epss": e.probabilidad, "percentil": e.percentil, "fecha": e.fecha})
            try:
                self._cache.guardar(PREFIJO_CACHE + cve_id, datos)
            except OSError:
                return              # sin caché las puntuaciones siguen valiendo para esta consulta

    def _descargar(self, tanda: Sequence[str]) -> Dict[str, Epss]:
        url = f"{URL_EPSS}?cve={','.join(tanda)}"        # CVE ya validados: no hace falta escapar nada
        peticion = urllib.request.Request(url, headers={"User-Agent": f"Vulnipedia/{__version__}"})
        for intento in range(self._intentos):
            try:
                datos = json.loads(self._abrir(peticion, TIEMPO_LIMITE).decode("utf-8"))
            except (ValueError, RecursionError) as e:   # incluye el texto que no es UTF-8 y la respuesta enorme
                raise ErrorEpss("La respuesta de FIRST ha llegado en un formato que no se entiende.") from e
            except ERRORES_RED as e:            # incluye HTTPError y las respuestas cortadas a medias
                if intento == self._intentos - 1:
                    raise ErrorEpss("No se ha podido consultar la puntuación EPSS de FIRST.") from e
                continue
            pedidos = set(tanda)
            return {c: e for c, e in puntuaciones_de_json(datos).items() if c in pedidos}
        raise ErrorEpss("No se ha podido consultar la puntuación EPSS de FIRST.")
