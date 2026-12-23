"""La wiki en español de los tipos de vulnerabilidad (CWE), que viene dentro del paquete."""
import json
import unicodedata
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Dict, List, Optional, Tuple

URL_MITRE = "https://cwe.mitre.org/data/definitions/{}.html"


@dataclass(frozen=True)
class EntradaWiki:
    id: str
    nombre: str
    nombre_en: str
    resumen: str
    que_es: str
    como_reconocerlo: Tuple[str, ...]
    ejemplo: str
    como_arreglarlo: Tuple[str, ...]
    owasp: str
    relacionados: Tuple[str, ...]

    @property
    def numero(self) -> int:
        return numero_cwe(self.id)


def numero_cwe(cwe_id: str) -> int:
    trozo = (cwe_id or "").upper().replace("CWE-", "")
    return int(trozo) if trozo.isdigit() else 0


def url_mitre(cwe_id: str) -> str:
    return URL_MITRE.format(numero_cwe(cwe_id))


def _sin_tildes(texto: str) -> str:
    normal = unicodedata.normalize("NFKD", texto or "")
    return "".join(c for c in normal if not unicodedata.combining(c)).lower()


def _entrada(datos: dict) -> EntradaWiki:
    return EntradaWiki(
        id=str(datos["id"]).upper(), nombre=str(datos.get("nombre", "")), nombre_en=str(datos.get("nombre_en", "")),
        resumen=str(datos.get("resumen", "")), que_es=str(datos.get("que_es", "")),
        como_reconocerlo=tuple(str(x) for x in datos.get("como_reconocerlo") or []),
        ejemplo=str(datos.get("ejemplo", "")),
        como_arreglarlo=tuple(str(x) for x in datos.get("como_arreglarlo") or []),
        owasp=str(datos.get("owasp", "")), relacionados=tuple(str(x).upper() for x in datos.get("relacionados") or []))


class Wiki:
    def __init__(self, entradas: List[EntradaWiki]):
        self._entradas: Dict[str, EntradaWiki] = {e.id: e for e in entradas}

    @classmethod
    def desde_json(cls, texto: str) -> "Wiki":
        datos = json.loads(texto)
        return cls([_entrada(d) for d in datos if isinstance(d, dict) and d.get("id")])

    @classmethod
    def cargar(cls, ruta: Optional[Path] = None) -> "Wiki":
        """La wiki del paquete (o la de `ruta`). Si no hay archivo, una wiki vacía: la app arranca igual."""
        try:
            if ruta is not None:
                texto = Path(ruta).read_text(encoding="utf-8")
            else:
                texto = resources.files("vulnipedia").joinpath("datos/cwe.json").read_text(encoding="utf-8")
        except (FileNotFoundError, OSError):
            return cls([])
        return cls.desde_json(texto)

    def __len__(self) -> int:
        return len(self._entradas)

    def todas(self) -> List[EntradaWiki]:
        return sorted(self._entradas.values(), key=lambda e: e.numero)

    def entrada(self, cwe_id: str) -> Optional[EntradaWiki]:
        return self._entradas.get((cwe_id or "").strip().upper())

    def nombre(self, cwe_id: str) -> str:
        """«Inyección SQL» si está en la wiki; si no, cadena vacía."""
        e = self.entrada(cwe_id)
        return e.nombre if e else ""

    def buscar(self, texto: str) -> List[EntradaWiki]:
        """Por identificador («89», «CWE-89»), nombre en español o en inglés, sin tildes ni mayúsculas."""
        busqueda = _sin_tildes(texto).strip()
        if not busqueda:
            return self.todas()
        if busqueda.replace("cwe-", "").isdigit():
            numero = int(busqueda.replace("cwe-", ""))
            return [e for e in self.todas() if e.numero == numero]
        return [e for e in self.todas()
                if busqueda in _sin_tildes(e.nombre) or busqueda in _sin_tildes(e.nombre_en)
                or busqueda in _sin_tildes(e.resumen)]
