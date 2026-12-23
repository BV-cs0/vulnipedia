"""Utilidades comunes de las pruebas: datos reales recortados de NVD y KEV, y una red simulada."""
import io
import json
import urllib.error
from email.message import Message
from pathlib import Path
from typing import Callable, Dict, List, Union

DATOS = Path(__file__).parent / "datos"


def cargar(nombre: str) -> dict:
    return json.loads((DATOS / nombre).read_text(encoding="utf-8"))


class RedFalsa:
    """Sustituye a urllib: devuelve respuestas por orden (o según la URL) y apunta lo que se pide."""

    def __init__(self, respuestas: Union[List[object], Callable[[str], object]]):
        self._respuestas = respuestas
        self.peticiones: List = []

    @property
    def urls(self) -> List[str]:
        return [p.full_url for p in self.peticiones]

    def __call__(self, peticion, tiempo_limite: float) -> bytes:
        self.peticiones.append(peticion)
        if callable(self._respuestas):
            respuesta = self._respuestas(peticion.full_url)
        else:
            respuesta = self._respuestas.pop(0)
        if isinstance(respuesta, BaseException):
            raise respuesta
        return json.dumps(respuesta).encode("utf-8")


def error_http(codigo: int, cabeceras: Dict[str, str] = None) -> urllib.error.HTTPError:
    mensaje = Message()
    for clave, valor in (cabeceras or {}).items():
        mensaje[clave] = valor
    return urllib.error.HTTPError("https://ejemplo", codigo, "error", mensaje, io.BytesIO(b""))


class Reloj:
    def __init__(self, inicio: float = 1000.0):
        self.ahora = inicio
        self.esperas: List[float] = []

    def __call__(self) -> float:
        return self.ahora

    def dormir(self, segundos: float) -> None:
        self.esperas.append(segundos)
        self.ahora += segundos
