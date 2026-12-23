"""Leer CPE 2.2 y partir y construir nombres CPE 2.3."""
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import unquote

_PARTES = {"a", "o", "h"}           # aplicación, sistema operativo, hardware
_SEGURO = re.compile(r"^[A-Za-z0-9._\-~!$%&'()+,;=@\\]+$")
COMODINES = {"*", "-"}


@dataclass(frozen=True)
class Cpe:
    parte: str
    fabricante: str
    producto: str
    version: str = "*"
    actualizacion: str = "*"

    @property
    def clave_producto(self) -> str:
        """«a:drupal:drupal»: identifica el producto sin la versión."""
        return f"{self.parte}:{self.fabricante}:{self.producto}"

    @property
    def version_completa(self) -> str:
        """La versión con su actualización, para compararla con rangos: «9.8» + «p1» → «9.8p1»."""
        if self.actualizacion in COMODINES:
            return self.version
        return f"{self.version}{self.actualizacion}"

    def nombre(self) -> str:
        """El nombre CPE 2.3 completo, con los 13 campos."""
        return (f"cpe:2.3:{self.parte}:{self.fabricante}:{self.producto}:{self.version}:"
                f"{self.actualizacion}:*:*:*:*:*:*")


def desde_uri(uri: str) -> Optional[Cpe]:
    """Lee un CPE 2.2 de nmap. Un campo vacío equivale a «*»."""
    if not (uri or "").startswith("cpe:/"):
        return None
    campos = uri[5:].split(":")
    if not 3 <= len(campos) <= 7 or campos[0] not in _PARTES or not all(campos[1:3]):
        return None
    # Se separan primero los campos para que «%3A» no se tome por un separador.
    return Cpe(*(unquote(c) or "*" for c in campos[:5]))


def partir(nombre: str) -> Optional[Cpe]:
    """De «cpe:2.3:a:drupal:drupal:8.5.0:rc1:...» a un Cpe. None si no tiene forma de CPE 2.3."""
    campos = _dividir(nombre or "")
    if len(campos) < 5 or campos[0] != "cpe" or campos[1] != "2.3" or campos[2] not in _PARTES:
        return None
    resto = campos[5:7] + ["*", "*"]
    return Cpe(campos[2], campos[3], campos[4], resto[0] or "*", resto[1] or "*")


def _dividir(nombre: str) -> list:
    """Parte por «:» respetando los «\\:» escapados que usa NVD dentro de los campos."""
    campos, actual, escapado = [], [], False
    for letra in nombre:
        if escapado:
            actual.append(letra)
            escapado = False
        elif letra == "\\":
            actual.append(letra)
            escapado = True
        elif letra == ":":
            campos.append("".join(actual))
            actual = []
        else:
            actual.append(letra)
    campos.append("".join(actual))
    return campos


def producto_de_texto(texto: str) -> Optional[Cpe]:
    """Si el usuario escribe «drupal:drupal» o «a:drupal:drupal», el producto sin buscarlo. Si no, None."""
    trozos = (texto or "").strip().lower().split(":")
    if len(trozos) == 3 and trozos[0] in _PARTES:
        parte, fabricante, producto = trozos
    elif len(trozos) == 2:
        parte, (fabricante, producto) = "a", trozos
    else:
        return None
    if not (_SEGURO.match(fabricante) and _SEGURO.match(producto)):
        return None
    return Cpe(parte, fabricante, producto)
