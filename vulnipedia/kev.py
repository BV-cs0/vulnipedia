"""Catálogo KEV de la CISA: los CVE que se sabe que se están explotando de verdad."""
import json
import urllib.request
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Dict, FrozenSet, Optional

from . import __version__
from .cache import DIA, Cache
from .red import ERRORES_RED, abrir

URL_KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
TIEMPO_LIMITE = 60
INTENTOS = 2

AbrirUrl = Callable[[urllib.request.Request, float], bytes]


class ErrorKev(Exception):
    """No se ha podido conseguir la lista KEV."""


@dataclass(frozen=True)
class FichaKev:
    cve_id: str
    nombre: str
    fecha: str
    ransomware: bool
    accion: str


def es_catalogo_valido(datos: Any) -> bool:
    """Un catálogo vacío o con otra forma (un portal cautivo, un cambio de formato) no se da por bueno:
    haría creer que ningún CVE se está explotando."""
    lista = datos.get("vulnerabilities") if isinstance(datos, dict) else None
    return isinstance(lista, list) and bool(lista) and all(isinstance(v, dict) for v in lista)


def fichas_de_json(datos: dict) -> Dict[str, FichaKev]:
    fichas = {}
    for v in datos.get("vulnerabilities") or []:
        cve_id = str(v.get("cveID", "")).upper()
        if not cve_id:
            continue
        fichas[cve_id] = FichaKev(
            cve_id=cve_id, nombre=str(v.get("vulnerabilityName", "")), fecha=str(v.get("dateAdded", "")),
            ransomware=str(v.get("knownRansomwareCampaignUse", "")).lower() == "known",
            accion=str(v.get("requiredAction", "")))
    return fichas


class CatalogoKev:
    def __init__(self, cache: Cache, abrir_url: AbrirUrl = abrir, intentos: int = INTENTOS,
                 sin_conexion: Callable[[], bool] = lambda: False) -> None:
        self._sin_conexion = sin_conexion
        self.aviso = ""
        self._cache = cache
        self._abrir = abrir_url
        self._intentos = max(1, intentos)
        self._fichas: Optional[Dict[str, FichaKev]] = None

    def cargar(self, refrescar: bool = False) -> None:
        """Descarga (o lee de la caché, 24 h) la lista. Lanza ErrorKev si no se puede."""
        self.aviso = ""
        datos = None if refrescar else self._cache.leer(URL_KEV, DIA)
        if not es_catalogo_valido(datos):
            try:
                if self._sin_conexion():
                    raise ErrorKev("Sin conexión: no hay una copia disponible de la lista KEV.")
                datos = self._descargar()
            except ErrorKev:
                copia = self._cache.leer_cualquiera(URL_KEV)
                if copia is None or not es_catalogo_valido(copia[0]):
                    raise
                datos, fecha = copia
                try:
                    dia = datetime.fromtimestamp(fecha).strftime("%d/%m/%Y")
                except (ValueError, OverflowError, OSError) as error:
                    raise ErrorKev("La fecha de la copia de KEV no es válida.") from error
                # Con «refrescar» y sin red tampoco es un error: se sigue con la copia y queda el aviso.
                self.aviso = f"Sin conexión: se usa la lista KEV descargada el {dia}."
            else:
                try:
                    self._cache.guardar(URL_KEV, datos)
                except OSError:
                    self.aviso = "No se ha podido guardar la lista KEV en la caché."
        self._fichas = fichas_de_json(datos)

    def _descargar(self) -> dict:
        peticion = urllib.request.Request(URL_KEV, headers={"User-Agent": f"Vulnipedia/{__version__}"})
        for intento in range(self._intentos):
            try:
                datos = json.loads(self._abrir(peticion, TIEMPO_LIMITE).decode("utf-8"))
            except ValueError as e:
                raise ErrorKev("La lista KEV de la CISA ha llegado en un formato que no se entiende.") from e
            except ERRORES_RED as e:            # incluye HTTPError y las respuestas cortadas a medias
                if intento == self._intentos - 1:
                    raise ErrorKev("No se ha podido descargar la lista KEV de la CISA.") from e
                continue
            if not es_catalogo_valido(datos):
                raise ErrorKev("La lista KEV de la CISA ha llegado vacía o con otro formato.")
            return datos
        raise ErrorKev("No se ha podido descargar la lista KEV de la CISA.")

    @property
    def cargado(self) -> bool:
        return self._fichas is not None

    def ids_explotados(self) -> FrozenSet[str]:
        return frozenset(self._fichas or {})

    def ficha(self, cve_id: str) -> Optional[FichaKev]:
        return (self._fichas or {}).get((cve_id or "").upper())
