"""Entender lo que se escribe en el campo «Versión»: una versión exacta («8.5.0», «8.5.0-rc1») o toda una
rama («8», «8.x», «8.5», incluso «Drupal 8»)."""
import re
from typing import Iterable, List, Optional, Set, Tuple, Union

from .cpe import COMODINES, Cpe
from .modelos import Producto, Rama
from .versiones import clave, comparar

SUFIJO_RAMA = " (toda la rama)"
_RE_RAMA = re.compile(r"^(\d+(?:\.\d+)*)(?:\.[x*])?$")
_RE_RAMA_EXPLICITA = re.compile(r"^(\d+(?:\.\d+)*)\.[x*]$")
_RE_PEGADO = re.compile(r"^([^\W\d_]+)(\d.*)$")
_PALABRAS_SOBRANTES = {"v", "ver", "version", "versión", "versiones", "rama"}


def texto_version(cpe: Cpe) -> str:
    """Cómo se ve una versión en la lista: «8.5.0» o «8.5.0 rc1»."""
    return cpe.version if cpe.actualizacion in COMODINES else f"{cpe.version} {cpe.actualizacion}"


def _normal(texto: str) -> str:
    """«8.5.0-RC1», «8.5.0_rc1» y «8.5.0 rc1» se escriben igual."""
    return " ".join(texto.replace("-", " ").replace("_", " ").lower().split())


def _despegar(trozo: str, sobrantes: Set[str]) -> str:
    """«drupal8» → «8»: el nombre del producto escrito pegado a la versión."""
    pegado = _RE_PEGADO.match(trozo)
    return pegado.group(2) if pegado and pegado.group(1).lower() in sobrantes else trozo


def limpiar(texto: str, producto: Optional[Producto] = None) -> str:
    """Quita lo que no es la versión: el nombre del producto («Drupal 8» o «drupal8» → «8»), «versión», «v8» → «8»
    y el «(toda la rama)» de la lista."""
    texto = texto.replace(SUFIJO_RAMA, "").strip()
    sobrantes = set(_PALABRAS_SOBRANTES)
    if producto is not None:
        nombres = f"{producto.titulo} {producto.cpe.producto} {producto.cpe.fabricante}"
        sobrantes |= {p for p in re.split(r"[\s_:]+", nombres.lower()) if p and not p[0].isdigit()}
    trozos = [_despegar(t, sobrantes) for t in texto.split() if t.lower() not in sobrantes]
    limpio = " ".join(trozos)
    return limpio[1:] if re.match(r"^[vV]\d", limpio) else limpio


_RE_VERSION_SUELTA = re.compile(r"^[vV]?(\d+(?:\.\d+)*(?:\.[x*])?(?:[-_]?(?:rc|beta|alpha)\d*)?)$", re.IGNORECASE)
_RE_NOMBRE_Y_VERSION = re.compile(r"^([^\W\d_]{3,})(\d+(?:\.\d+)*(?:\.[x*])?)$")


def separar_version(texto: str) -> Tuple[str, str]:
    """Lo escrito en «Producto» puede llevar ya la versión: «drupal 8» → («drupal 8», «8»),
    «drupal8.5.0» → («drupal», «8.5.0»). El primer valor es lo que se busca en NVD: con espacio se busca
    todo (así «windows 10» sigue encontrando Windows 10); pegado, solo el nombre. Sin versión, («log4j», «»)."""
    trozos = texto.split()
    if len(trozos) >= 2:
        suelta = _RE_VERSION_SUELTA.match(trozos[-1])
        if suelta:
            return texto.strip(), suelta.group(1)
    if len(trozos) == 1:
        pegado = _RE_NOMBRE_Y_VERSION.match(trozos[0])
        if pegado:
            return pegado.group(1), pegado.group(2)
    return texto.strip(), ""


def elegir_version(texto: str, versiones: List[Cpe]) -> Optional[Cpe]:
    """La entrada del diccionario que corresponde a lo escrito. Sin «update», la versión final."""
    texto = _normal(texto)
    exacta = next((v for v in versiones if _normal(texto_version(v)) == texto), None)
    if exacta is not None:
        return exacta
    iguales = [v for v in versiones if comparar(v.version, texto) == 0]
    finales = [v for v in iguales if v.actualizacion in COMODINES]
    return (finales or iguales or [None])[0]


def _tiene_rama(prefijo: str, versiones: Iterable[Cpe]) -> bool:
    return any(v.version.startswith(prefijo + ".") for v in versiones)


def interpretar(texto: str, versiones: List[Cpe], producto: Producto) -> Union[Cpe, Rama, None]:
    """Una versión exacta (Cpe), una rama (Rama) o None si no se entiende.

    - «8.x» o «8.*» es siempre la rama.
    - Si lo escrito está tal cual en el diccionario («8.5.0»), es esa versión.
    - Si es un número que empieza otras versiones («8», «8.5» cuando no existe la 8.5 a secas), es la rama.
    """
    limpio = limpiar(texto, producto)
    if not limpio:
        return None
    explicita = _RE_RAMA_EXPLICITA.match(limpio)
    if explicita:
        return Rama(producto.cpe, explicita.group(1))
    exacta = next((v for v in versiones if _normal(texto_version(v)) == _normal(limpio)), None)
    if exacta is not None:
        return exacta
    numerica = _RE_RAMA.match(limpio)
    if numerica and _tiene_rama(numerica.group(1), versiones):
        return Rama(producto.cpe, numerica.group(1))
    return elegir_version(limpio, versiones)


def ramas_principales(versiones: Iterable[Cpe]) -> List[str]:
    """Las ramas por el primer número («10.x», «9.x», «8.x»...), las más nuevas primero."""
    primeros = {v.version.split(".")[0] for v in versiones if "." in v.version}
    return sorted((p for p in primeros if p.isdigit()), key=int, reverse=True)


def opciones_de_version(versiones: List[Cpe], escrito: str, producto: Optional[Producto] = None) -> List[str]:
    """Lo que enseña la lista desplegable: primero las ramas y luego las versiones (más nuevas arriba),
    filtradas por lo que se lleva escrito."""
    prefijo = limpiar(escrito, producto)
    ramas = [f"{r}.x{SUFIJO_RAMA}" for r in ramas_principales(versiones)]
    exactas = [texto_version(v) for v in sorted(versiones, key=lambda v: clave(v.version), reverse=True)]
    todas = ramas + exactas
    return [t for t in todas if t.startswith(prefijo)] if prefijo else todas


def sugerencias(texto: str, versiones: List[Cpe], cuantas: int = 6) -> List[str]:
    """Versiones que se parecen a lo escrito, para el mensaje de «no la encuentro»."""
    primero = re.split(r"[.\s-]", texto.strip())[0]
    parecidas = [texto_version(v) for v in versiones if primero and v.version.startswith(primero)]
    return parecidas[-cuantas:] if parecidas else [f"{r}.x" for r in ramas_principales(versiones)][:cuantas]
