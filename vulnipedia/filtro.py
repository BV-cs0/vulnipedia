"""Decidir en local si un CVE afecta a una versión concreta, explicar por qué y ordenar los resultados."""
from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple, Union

from .cpe import COMODINES, Cpe, partir
from .modelos import Coincidencia, Cve, Rama

Objetivo = Union[Cpe, Rama]
from .versiones import comparar, en_rango, texto_rango

AFECTA = "Afecta"
DUDOSO = "Dudoso"
NO_AFECTA = "No afecta"


@dataclass(frozen=True)
class Resultado:
    cve: Cve
    estado: str          # AFECTA, DUDOSO o NO_AFECTA
    motivo: str          # «8.5.0 ≤ v < 8.5.1», «versión 8.5.0», «todas las versiones»...


def _tiene_rango(m: Coincidencia) -> bool:
    return any(v is not None for v in (m.desde_incluida, m.desde_excluida, m.hasta_incluida, m.hasta_excluida))


def _misma_actualizacion(criterio: Cpe, objetivo: Cpe) -> bool:
    """«*» en el criterio vale para cualquiera; «-» solo para la versión final; «rc1» solo para «rc1»."""
    final = objetivo.actualizacion in COMODINES
    if criterio.actualizacion == "*":
        return True
    if criterio.actualizacion == "-":
        return final
    return not final and criterio.actualizacion.lower() == objetivo.actualizacion.lower()


def _evaluar(m: Coincidencia, objetivo: Cpe) -> Optional[Tuple[str, str]]:
    """(estado, motivo) según una sola coincidencia, o None si no incluye la versión buscada."""
    cpe = partir(m.criterio)
    if not m.vulnerable or cpe is None or cpe.clave_producto != objetivo.clave_producto:
        return None
    if cpe.version not in COMODINES:
        if comparar(cpe.version, objetivo.version) == 0 and _misma_actualizacion(cpe, objetivo):
            return AFECTA, f"versión {cpe.version_completa}"
        return None
    limites = (m.desde_incluida, m.desde_excluida, m.hasta_incluida, m.hasta_excluida)
    if not _tiene_rango(m):
        return DUDOSO, "todas las versiones (NVD no da un rango)"
    if en_rango(objetivo.version_completa, *limites):
        return AFECTA, texto_rango(*limites)
    return None


def _se_solapa(m: Coincidencia, rama: Rama) -> bool:
    """¿El rango de la coincidencia tiene alguna versión dentro de [rama.desde, rama.hasta)?"""
    if m.desde_incluida is not None and comparar(m.desde_incluida, rama.hasta) >= 0:
        return False
    if m.desde_excluida is not None and comparar(m.desde_excluida, rama.hasta) >= 0:
        return False
    if m.hasta_excluida is not None and comparar(m.hasta_excluida, rama.desde) <= 0:
        return False
    if m.hasta_incluida is not None and comparar(m.hasta_incluida, rama.desde) < 0:
        return False
    return True


def _evaluar_rama(m: Coincidencia, rama: Rama) -> Optional[Tuple[str, str]]:
    """Como `_evaluar`, pero para toda una rama: afecta si alguna versión de la rama está incluida."""
    cpe = partir(m.criterio)
    if not m.vulnerable or cpe is None or cpe.clave_producto != rama.producto.clave_producto:
        return None
    if cpe.version not in COMODINES:
        if en_rango(cpe.version_completa, desde_incluida=rama.desde, hasta_excluida=rama.hasta):
            return AFECTA, f"versión {cpe.version_completa}"
        return None
    if not _tiene_rango(m):
        return DUDOSO, "todas las versiones (NVD no da un rango)"
    if _se_solapa(m, rama):
        return AFECTA, texto_rango(m.desde_incluida, m.desde_excluida, m.hasta_incluida, m.hasta_excluida)
    return None


def clasificar(cve: Cve, objetivo: Objetivo) -> Resultado:
    """AFECTA si alguna coincidencia vulnerable incluye la versión (o alguna de la rama); DUDOSO si solo hay
    comodines sin rango. El motivo junta todos los rangos que afectan («8.0.0 ≤ v < 8.3.9; 8.5.0 ≤ v < 8.5.1»)."""
    evaluar = _evaluar_rama if isinstance(objetivo, Rama) else _evaluar
    afectan: List[str] = []
    dudoso = ""
    for m in cve.coincidencias:
        evaluado = evaluar(m, objetivo)          # type: ignore[arg-type]
        if evaluado is None:
            continue
        estado, motivo = evaluado
        if estado == AFECTA and motivo not in afectan:
            afectan.append(motivo)
        elif estado == DUDOSO:
            dudoso = dudoso or motivo
    if afectan:
        return Resultado(cve, AFECTA, "; ".join(afectan))
    return Resultado(cve, DUDOSO, dudoso) if dudoso else Resultado(cve, NO_AFECTA, "")


def clave_orden(resultado: Resultado) -> tuple:
    """Primero los explotados (KEV), luego por CVSS de mayor a menor y luego por fecha más reciente."""
    cve = resultado.cve
    fecha = int("".join(c for c in cve.publicado if c.isdigit()) or 0)
    return (not cve.kev, -(cve.cvss if cve.cvss is not None else -1), -fecha, cve.id)


def filtrar(cves: Iterable[Cve], objetivo: Objetivo, mostrar_dudosos: bool = False, solo_kev: bool = False,
            cwe: Optional[str] = None) -> List[Resultado]:
    """Los resultados que hay que enseñar, ya ordenados."""
    resultados = []
    for cve in cves:
        r = clasificar(cve, objetivo)
        if r.estado == NO_AFECTA or (r.estado == DUDOSO and not mostrar_dudosos):
            continue
        if solo_kev and not cve.kev:
            continue
        if cwe and cwe not in cve.cwes:
            continue
        resultados.append(r)
    return sorted(resultados, key=clave_orden)
