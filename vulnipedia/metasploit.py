"""Qué CVE tienen módulo en Metasploit, leyendo el catálogo que msfconsole trae en el propio equipo (sin red).

Solo se usa para avisar y priorizar: un CVE con módulo «exploit» tiene un ataque público listo para usar,
así que conviene corregirlo antes. La app no lanza msfconsole ni prepara nada.
"""
import json
import os
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Tuple

CATALOGO = "modules_metadata_base.json"
# Kali y Parrot (paquete), instalador oficial de Rapid7 en Linux y en Windows.
RUTAS = ("/usr/share/metasploit-framework/db/" + CATALOGO,
         "/opt/metasploit-framework/embedded/framework/db/" + CATALOGO,
         "C:/metasploit-framework/embedded/framework/db/" + CATALOGO)
MAX_CATALOGO = 200 * 1024 * 1024
MAX_CACHE = 20 * 1024 * 1024
MAX_MODULOS_POR_CVE = 20
TIPOS = ("exploit", "auxiliary")             # «post» necesita una sesión ya abierta: no dice nada del CVE
VERSION_INDICE = 1
_RE_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
# «exploit/multi/http/apache_normalize_path_rce»: trozos de letras, números, «_», «-» y «.», sin «..» ni «//».
_RE_MODULO = re.compile(r"(?:exploit|auxiliary)(?:/[a-z0-9_-][a-z0-9_.-]{0,60}){1,6}")


@dataclass(frozen=True)
class Modulo:
    nombre: str          # «exploit/unix/webapp/drupal_drupalgeddon2»
    rango: int           # 600 = excellent … 0 = manual (cómo de fiable es el módulo)

    @property
    def es_exploit(self) -> bool:
        return self.nombre.startswith("exploit/")


def localizar(entorno: Optional[Mapping[str, str]] = None) -> Optional[Path]:
    """El catálogo: el de VULNIPEDIA_MSF si se ha puesto, o el de una instalación conocida."""
    entorno = os.environ if entorno is None else entorno
    propio = entorno.get("VULNIPEDIA_MSF")
    for ruta in ([propio] if propio else []) + list(RUTAS):
        if Path(ruta).is_file():
            return Path(ruta)
    return None


def indice_de_catalogo(datos: object) -> Dict[str, List[Tuple[str, int]]]:
    """{"CVE-2018-7600": [("exploit/unix/webapp/drupal_drupalgeddon2", 600)], …} del JSON de Metasploit."""
    indice: Dict[str, List[Tuple[str, int]]] = {}
    if not isinstance(datos, dict):
        raise ValueError("El catálogo de Metasploit no tiene la forma esperada.")
    for ficha in datos.values():
        if not isinstance(ficha, dict):
            continue
        nombre, referencias = ficha.get("fullname"), ficha.get("references")
        if not isinstance(nombre, str) or not _RE_MODULO.fullmatch(nombre) or not isinstance(referencias, list):
            continue
        rango = ficha.get("rank") if isinstance(ficha.get("rank"), int) else 0
        for ref in referencias:
            if isinstance(ref, str) and _RE_CVE.fullmatch(ref.upper()):
                lista = indice.setdefault(ref.upper(), [])
                if len(lista) < MAX_MODULOS_POR_CVE and all(n != nombre for n, _ in lista):
                    lista.append((nombre, rango))
    return indice


class CatalogoMetasploit:
    """Carga perezosa: la primera consulta lee el catálogo (decenas de MB) o, si no ha cambiado, el índice
    pequeño que se guardó en la caché la vez anterior."""

    def __init__(self, cache: Optional[Path] = None, ruta: Optional[Path] = None, buscar: bool = True):
        self._ruta = ruta if ruta is not None else (localizar() if buscar else None)
        self._cache = cache
        self._indice: Optional[Dict[str, Tuple[Modulo, ...]]] = None
        self._cerrojo = threading.Lock()
        self._fallo: Optional[List[object]] = None     # firma del catálogo la última vez que falló
        self.aviso = ""

    @property
    def disponible(self) -> bool:
        return self._ruta is not None

    @property
    def ruta(self) -> Optional[Path]:
        return self._ruta

    def modulos(self, cve_id: str) -> Tuple[Modulo, ...]:
        if self._ruta is None:
            return ()
        with self._cerrojo:
            if self._indice is None or (self._fallo is not None and self._fallo != self._firma_o_nada()):
                self._indice = self._cargar()   # un fallo se reintenta solo si el archivo ha cambiado desde entonces
            indice = self._indice
        return indice.get(cve_id.upper(), ())

    def _firma_o_nada(self) -> Optional[List[object]]:
        try:
            return self._firma()
        except OSError:
            return None

    def _cargar(self) -> Dict[str, Tuple[Modulo, ...]]:
        try:
            firma = self._firma()                # antes de leer: si apt lo cambia en medio, no se confunde
            crudo = self._de_cache(firma)
            if crudo is None:
                crudo = self._de_catalogo(firma)
        except (OSError, ValueError, RecursionError) as e:
            self.aviso = f"No se ha podido leer el catálogo de Metasploit ({e}): los CVE salen sin esa marca."
            self._fallo = self._firma_o_nada()
            return {}
        self.aviso, self._fallo = "", None
        ordenar = lambda m: (not m.es_exploit, -m.rango, m.nombre)          # noqa: E731
        return {cve: tuple(sorted((Modulo(n, r) for n, r in lista), key=ordenar)) for cve, lista in crudo.items()}

    def _firma(self) -> List[object]:
        estado = self._ruta.stat()
        return [VERSION_INDICE, str(self._ruta), estado.st_size, int(estado.st_mtime)]

    def _de_cache(self, firma: List[object]) -> Optional[Dict[str, List[Tuple[str, int]]]]:
        """El índice guardado, o None si falta, no es de este catálogo o tiene algo raro (se rehace)."""
        try:
            if self._cache is None or not self._cache.is_file() or self._cache.stat().st_size > MAX_CACHE:
                return None
            guardado = json.loads(self._cache.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            return None
        if not isinstance(guardado, dict) or guardado.get("firma") != firma:
            return None
        indice = guardado.get("indice")
        return indice if _indice_valido(indice) else None

    def _de_catalogo(self, firma: List[object]) -> Dict[str, List[Tuple[str, int]]]:
        if self._ruta.stat().st_size > MAX_CATALOGO:
            raise ValueError("es demasiado grande")
        with self._ruta.open("r", encoding="utf-8", errors="replace") as archivo:
            indice = indice_de_catalogo(json.load(archivo))
        if self._cache is not None:
            try:
                self._cache.parent.mkdir(parents=True, exist_ok=True)
                self._cache.write_text(json.dumps({"firma": firma, "indice": indice}), encoding="utf-8")
            except OSError:
                pass                          # sin caché solo se tarda un poco más la próxima vez
        return indice


def _indice_valido(indice: object) -> bool:
    if not isinstance(indice, dict):
        return False
    for cve, lista in indice.items():
        if not (isinstance(cve, str) and _RE_CVE.fullmatch(cve) and isinstance(lista, list)):
            return False
        for par in lista:
            if not (isinstance(par, list) and len(par) == 2 and isinstance(par[0], str)
                    and _RE_MODULO.fullmatch(par[0]) and isinstance(par[1], int)):
                return False
    return True
