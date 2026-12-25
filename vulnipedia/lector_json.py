"""Lectura en flujo con memoria acotada: listas JSON, hash de lo descomprimido y líneas con tope."""
import hashlib
import io
import json
from typing import Any, BinaryIO, Callable, Dict, Iterator, Optional, TextIO

MAX_ELEMENTO = 16 << 20         # caracteres de un solo elemento (o valor de la cabecera)
_ESCALARES = (str, int, float, bool, type(None))
_ERROR = "El JSON está incompleto o tiene un formato incorrecto."


def _constante_invalida(valor: str) -> None:
    raise ValueError(_ERROR)


class _Lector:
    def __init__(self, flujo: TextIO, trozo: int) -> None:
        if trozo < 1:
            raise ValueError("El tamaño del trozo debe ser positivo.")
        self.flujo = flujo
        self.trozo = min(trozo, 1 << 20)
        self.texto = ""
        self.pos = 0
        self.fin = False
        self.decoder = json.JSONDecoder(parse_constant=_constante_invalida)

    def rellenar(self, cantidad: int = 0) -> None:
        nuevo = self.flujo.read(max(self.trozo, cantidad))
        self.fin = not nuevo
        self.texto = self.texto[self.pos:] + nuevo
        self.pos = 0

    def mirar(self) -> str:
        while True:
            while self.pos < len(self.texto):
                letra = self.texto[self.pos]
                if letra not in " \t\r\n":
                    return letra
                self.pos += 1
            if self.fin:
                return ""
            self.rellenar()

    def exigir(self, signo: str) -> None:
        if self.mirar() != signo:
            raise ValueError(_ERROR)
        self.pos += 1

    def valor(self) -> Any:
        if not self.mirar():
            raise ValueError(_ERROR)
        while True:
            try:
                dato, fin = self.decoder.raw_decode(self.texto, self.pos)
            except json.JSONDecodeError as error:
                if self.fin:
                    raise ValueError(_ERROR) from error
            else:
                # Un número puede continuar en el siguiente trozo, incluso tras el punto o la e.
                if (not isinstance(dato, (int, float)) or self.fin
                        or (fin < len(self.texto) and self.texto[fin] not in ".eE")):
                    self.pos = fin
                    return dato
            pendiente = len(self.texto) - self.pos
            if pendiente >= MAX_ELEMENTO:
                raise ValueError("El JSON contiene un elemento demasiado grande o mal formado.")
            # Leer tanto como lo pendiente duplica el búfer: el coste total queda lineal, no cuadrático.
            self.rellenar(pendiente)

    def objetos(self) -> Iterator[dict]:
        self.exigir("[")
        if self.mirar() != "]":
            while True:
                objeto = self.valor()
                if not isinstance(objeto, dict):
                    raise ValueError("La lista JSON debe contener solo objetos.")
                yield objeto
                if self.mirar() == "]":
                    break
                self.exigir(",")
        self.exigir("]")


def elementos_de_lista(flujo_texto: TextIO, clave: str, trozo: int = 1 << 20,
                       cabecera: Optional[Dict[str, Any]] = None) -> Iterator[dict]:
    """Valida también los separadores, la cabecera y el cierre del documento.

    Si se pasa `cabecera`, se rellena con los valores sencillos de la raíz («format», «version»…)
    a medida que aparecen; está completa cuando el iterador se agota."""
    lector = _Lector(flujo_texto, trozo)
    encontrada = False
    try:
        lector.exigir("{")
        if lector.mirar() != "}":
            while True:
                nombre = lector.valor()
                if not isinstance(nombre, str):
                    raise ValueError(_ERROR)
                lector.exigir(":")
                if nombre == clave:
                    if encontrada:
                        raise ValueError("La lista JSON está repetida.")
                    encontrada = True
                    yield from lector.objetos()
                else:
                    valor = lector.valor()
                    if cabecera is not None and isinstance(valor, _ESCALARES):
                        cabecera[nombre] = valor
                if lector.mirar() == "}":
                    break
                lector.exigir(",")
        lector.exigir("}")
        if lector.mirar():
            raise ValueError(_ERROR)
    except (UnicodeError, RecursionError) as error:
        raise ValueError(_ERROR) from error
    if not encontrada:
        raise ValueError("Falta la lista solicitada en el JSON.")


class DemasiadoGrande(ValueError):
    """Lo leído supera el tope previsto (posible bomba de descompresión)."""


class Verificador(io.RawIOBase):
    """Cuenta y calcula el SHA-256 de lo que pasa; corta en cuanto supera `limite`.

    `comprobar` se llama antes de cada lectura (para poder cancelar)."""

    def __init__(self, origen: BinaryIO, limite: int, comprobar: Callable[[], None] = lambda: None) -> None:
        self.origen = origen
        self.limite = limite
        self.comprobar = comprobar
        self.firma = hashlib.sha256()
        self.leidos = 0

    def readable(self) -> bool:
        return True

    def readinto(self, bloque: Any) -> int:
        self.comprobar()
        datos = self.origen.read(len(bloque))
        self.leidos += len(datos)
        if self.leidos > self.limite:
            raise DemasiadoGrande("El tamaño descomprimido supera el previsto.")
        self.firma.update(datos)
        bloque[:len(datos)] = datos
        return len(datos)

    def coincide(self, tamano: int, firma: str) -> bool:
        return self.leidos == tamano and self.firma.hexdigest() == firma.lower()


class Tramo(io.RawIOBase):
    """Un trozo (p. ej. un miembro de un TAR) que pasa por un verificador común sin cerrarlo al acabar."""

    def __init__(self, verificador: Verificador, origen: BinaryIO) -> None:
        self.verificador = verificador
        verificador.origen = origen

    def readable(self) -> bool:
        return True

    def readinto(self, bloque: Any) -> int:
        return self.verificador.readinto(bloque)


def lineas_acotadas(texto: TextIO, max_lineas: int, max_largo: int) -> Iterator[str]:
    """Las líneas de `texto`, con ValueError si hay más de `max_lineas` o alguna pasa de `max_largo`."""
    for _ in range(max_lineas):
        linea = texto.readline(max_largo + 1)
        if not linea:
            return
        if len(linea) > max_largo:
            raise DemasiadoGrande("El fichero tiene una línea demasiado larga.")
        yield linea
    if texto.readline(1):
        raise DemasiadoGrande("El fichero tiene demasiadas líneas.")
