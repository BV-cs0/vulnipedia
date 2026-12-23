"""Comparar números de versión de los CPE y comprobar si una versión cae dentro de un rango.

Las versiones de NVD son de todo tipo: «8.5.0», «8.5.0-rc1», «7.x-1.0», «2.0 SP1»... Aquí nunca se lanza
una excepción: cualquier texto da una clave de orden estable.
"""
import re
from typing import Optional, Tuple

# Orden de las etiquetas de prelanzamiento: van antes que la versión final («8.5.0-rc1» < «8.5.0»).
_PRELANZAMIENTO = {"dev": 0, "alpha": 1, "beta": 2, "pre": 3, "rc": 3}
# «a» y «b» solo son alpha y beta si les sigue un número («2.0a1», «2.0b2»). Solas son letras de parche
# que van DESPUÉS de la versión: OpenSSL 1.0.1 < 1.0.1a < 1.0.1g (Heartbleed afecta a 1.0.1 ≤ v < 1.0.1g).
_PRELANZAMIENTO_CON_NUMERO = {"a": 1, "b": 2}
_FINAL = 4          # la versión sin etiqueta
_TEXTO = 5          # una etiqueta desconocida («sp1», «patch»...) va después de la final
_TROZO = re.compile(r"\d+|[a-z]+")

Trozo = Tuple[int, int, str]


def _trozo(texto: str, siguiente: str) -> Trozo:
    if texto.isdigit():
        return (_FINAL + 10, int(texto), "")        # los números siempre pesan más que las etiquetas
    if texto in _PRELANZAMIENTO:
        return (_PRELANZAMIENTO[texto], 0, "")
    if texto in _PRELANZAMIENTO_CON_NUMERO and siguiente.isdigit():
        return (_PRELANZAMIENTO_CON_NUMERO[texto], 0, "")
    return (_TEXTO, 0, texto)


def clave(version: str) -> Tuple[Trozo, ...]:
    """Clave de orden de una versión. Los ceros del final de la parte numérica no cuentan:
    «8.5» == «8.5.0», y «8.5-rc1» == «8.5.0-rc1»."""
    textos = _TROZO.findall((version or "").lower())
    trozos = [_trozo(t, textos[i + 1] if i + 1 < len(textos) else "") for i, t in enumerate(textos)]
    fin_numeros = next((i for i, t in enumerate(trozos) if t[0] != _FINAL + 10), len(trozos))
    numeros, resto = trozos[:fin_numeros], trozos[fin_numeros:]
    while numeros and numeros[-1] == (_FINAL + 10, 0, ""):
        numeros.pop()
    # Sin etiqueta, la marca de versión final, que va después de dev/alpha/beta/rc y antes de «sp1».
    return tuple(numeros) + (tuple(resto) or ((_FINAL, 0, ""),))


def comparar(a: str, b: str) -> int:
    """-1 si a < b, 0 si son la misma versión, 1 si a > b."""
    ka, kb = clave(a), clave(b)
    return (ka > kb) - (ka < kb)


def en_rango(version: str, desde_incluida: Optional[str] = None, desde_excluida: Optional[str] = None,
             hasta_incluida: Optional[str] = None, hasta_excluida: Optional[str] = None) -> bool:
    """True si la versión cumple todos los límites que se den (los que son None no cuentan)."""
    if desde_incluida is not None and comparar(version, desde_incluida) < 0:
        return False
    if desde_excluida is not None and comparar(version, desde_excluida) <= 0:
        return False
    if hasta_incluida is not None and comparar(version, hasta_incluida) > 0:
        return False
    if hasta_excluida is not None and comparar(version, hasta_excluida) >= 0:
        return False
    return True


def texto_rango(desde_incluida: Optional[str] = None, desde_excluida: Optional[str] = None,
                hasta_incluida: Optional[str] = None, hasta_excluida: Optional[str] = None) -> str:
    """«8.5.0 ≤ v < 8.5.1», «v ≤ 7.57»... o «todas las versiones» si no hay límites."""
    izquierda = (f"{desde_incluida} ≤ " if desde_incluida is not None
                 else f"{desde_excluida} < " if desde_excluida is not None else "")
    derecha = (f" ≤ {hasta_incluida}" if hasta_incluida is not None
               else f" < {hasta_excluida}" if hasta_excluida is not None else "")
    if not izquierda and not derecha:
        return "todas las versiones"
    return f"{izquierda}v{derecha}"
