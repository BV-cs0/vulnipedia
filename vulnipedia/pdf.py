"""Escritor de PDF 1.4 con fuentes estándar. Las coordenadas se miden desde arriba a la izquierda."""
import json
import math
import re
import unicodedata
import zlib
from datetime import datetime
from functools import lru_cache
from importlib.resources import files
from typing import Dict, List, Optional, Tuple, Union
from urllib.parse import urlsplit

from . import __version__

ANCHO, ALTO = 595.28, 841.89
Color = Union[str, Tuple[float, float, float]]
_FUENTES = {"helvetica": "Helvetica", "helveticaB": "Helvetica-Bold", "courier": "Courier"}
_CATEGORIAS_FUERA = frozenset(("Cc", "Cf", "Cs"))
_URL_PERMITIDA = re.compile(r"https://[!-~]+", re.ASCII)


@lru_cache(maxsize=1)
def _anchos() -> Dict[str, Dict[str, int]]:
    ruta = files(__package__).joinpath("datos").joinpath("anchos_letra.json")
    try:
        return json.loads(ruta.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ValueError(f"No se han podido leer los anchos de letra: {error}") from error


def transliterar(texto: str) -> str:
    """Conserva las letras de WinAnsi (cp1252), aproxima las demás con NFKD y deja «?» si no hay manera.

    Quita los caracteres de control, de formato y los sustitutos sueltos. Recorta siempre después de esto:
    la transliteración puede cambiar la longitud del texto («ﬃ» → «ffi»).
    """
    salida = []
    for c in texto:
        if unicodedata.category(c) in _CATEGORIAS_FUERA:
            continue
        try:
            c.encode("cp1252")
        except UnicodeEncodeError:
            base = "".join(l for l in unicodedata.normalize("NFKD", c)
                           if not unicodedata.category(l).startswith("M")
                           and unicodedata.category(l) not in _CATEGORIAS_FUERA)
            c = base.encode("cp1252", "replace").decode("cp1252")
        salida.append(c)
    return "".join(salida)


def _escapar(datos: bytes) -> bytes:
    """Último paso, ya sobre los bytes: la barra primero para no duplicar las que se añaden después."""
    for byte, escape in ((b"\\", b"\\\\"), (b"(", b"\\("), (b")", b"\\)"), (b"\r", b"\\r"), (b"\n", b"\\n")):
        datos = datos.replace(byte, escape)
    return datos


def _cadena(texto: str) -> bytes:
    """Cadena literal para el contenido de las páginas: transliterar → cp1252 → escapar."""
    return b"(" + _escapar(transliterar(texto).encode("cp1252")) + b")"


def _cadena_info(texto: str) -> bytes:
    """Cadena de /Info: literal si es ASCII y, si no, UTF-16BE con BOM en hexadecimal (sin escapes posibles)."""
    limpio = "".join(c for c in texto if unicodedata.category(c) not in _CATEGORIAS_FUERA)
    if limpio.isascii():
        return b"(" + _escapar(limpio.encode("ascii")) + b")"
    return b"<FEFF" + limpio.encode("utf-16-be").hex().upper().encode("ascii") + b">"


def _numero(valor: float) -> str:
    if not math.isfinite(valor):
        raise ValueError("El PDF necesita números finitos.")
    return f"{valor:.5f}".rstrip("0").rstrip(".")


def _color(color: Color) -> str:
    if isinstance(color, str):
        if not re.fullmatch(r"#[a-fA-F0-9]{6}", color):
            raise ValueError("El color debe tener el formato #rrggbb.")
        componentes = tuple(int(color[i:i + 2], 16) / 255 for i in (1, 3, 5))
    else:
        componentes = color
    if len(componentes) != 3 or not all(0 <= c <= 1 for c in componentes):
        raise ValueError("El color necesita tres valores entre 0 y 1.")
    return " ".join(map(_numero, componentes))


def _validar(fuente: str, tamano: float) -> None:
    if fuente not in _FUENTES:
        raise ValueError(f"Fuente desconocida: {fuente}.")
    if tamano <= 0 or not math.isfinite(tamano):
        raise ValueError("El tamaño de letra debe ser positivo y finito.")


def _archivo(objetos: List[bytes]) -> bytes:
    salida = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    posiciones = []
    for numero, objeto in enumerate(objetos, 1):
        posiciones.append(len(salida))
        salida.extend(f"{numero} 0 obj\n".encode("ascii"))
        salida.extend(objeto)
        salida.extend(b"\nendobj\n")
    inicio = len(salida)
    total = len(objetos) + 1
    salida.extend(f"xref\n0 {total}\n0000000000 65535 f \n".encode("ascii"))
    for posicion in posiciones:
        salida.extend(f"{posicion:010d} 00000 n \n".encode("ascii"))
    salida.extend(f"trailer\n<< /Size {total} /Root 1 0 R /Info 3 0 R >>\n"
                  f"startxref\n{inicio}\n%%EOF".encode("ascii"))
    return bytes(salida)


class Documento:
    """Página activa para dibujar y flujos independientes para poder añadir los pies al final."""

    def __init__(self, titulo: str, autor: str = "") -> None:
        fecha = datetime.now().strftime("D:%Y%m%d%H%M%S")
        self._info = (b"<< /Title " + _cadena_info(titulo) + b" /Author " + _cadena_info(autor)
                      + b" /Producer " + _cadena_info("Vulnipedia " + __version__)
                      + f" /CreationDate ({fecha}) >>".encode("ascii"))
        self._flujos: List[bytearray] = []
        self._enlaces: List[List[bytes]] = []
        self._actual = -1

    @property
    def paginas(self) -> int:
        return len(self._flujos)

    def pagina_nueva(self) -> None:
        self._actual = self.paginas
        self._flujos.append(bytearray())
        self._enlaces.append([])

    def seleccionar_pagina(self, numero: int) -> None:
        if not 1 <= numero <= self.paginas:
            raise ValueError(f"No existe la página {numero}.")
        self._actual = numero - 1

    def _dibujar(self, orden: bytes) -> None:
        if not self.paginas:
            self.pagina_nueva()
        self._flujos[self._actual].extend(orden + b"\n")

    def texto(self, x: float, y: float, texto: str, fuente: str = "helvetica", tamano: float = 10,
              color: Color = (0, 0, 0)) -> None:
        """La posición indicada corresponde a la línea base."""
        _validar(fuente, tamano)
        self._dibujar(f"BT /{fuente} {_numero(tamano)} Tf {_color(color)} rg "
                      f"{_numero(x)} {_numero(ALTO - y)} Td ".encode("ascii") + _cadena(texto) + b" Tj ET")

    def rectangulo(self, x: float, y: float, ancho: float, alto: float, relleno: Optional[Color] = None,
                   borde: Optional[Color] = None, grosor: float = 0.5) -> None:
        if relleno is None and borde is None:
            return
        fondo = f"{_color(relleno)} rg " if relleno is not None else ""
        trazo = f"{_color(borde)} RG {_numero(grosor)} w " if borde is not None else ""
        accion = "B" if fondo and trazo else ("f" if fondo else "S")
        medidas = " ".join(map(_numero, (x, ALTO - y - alto, ancho, alto)))
        self._dibujar(f"q {fondo}{trazo}{medidas} re {accion} Q".encode("ascii"))

    def linea(self, x1: float, y1: float, x2: float, y2: float, color: Color = (0, 0, 0),
              grosor: float = 0.5) -> None:
        self._dibujar(f"q {_color(color)} RG {_numero(grosor)} w {_numero(x1)} {_numero(ALTO - y1)} m "
                      f"{_numero(x2)} {_numero(ALTO - y2)} l S Q".encode("ascii"))

    def enlace(self, x: float, y: float, ancho: float, alto: float, url: str) -> None:
        """Solo /URI hacia direcciones https:// de ASCII imprimible sin espacios; las demás se omiten."""
        if not isinstance(url, str) or not _URL_PERMITIDA.fullmatch(url):
            return
        try:
            partes = urlsplit(url)
            if not partes.hostname or partes.port == 0:
                return
        except ValueError:
            return  # Un destino mal formado se muestra como texto sin enlace.
        if not self.paginas:
            self.pagina_nueva()
        zona = " ".join(map(_numero, (x, ALTO - y - alto, x + ancho, ALTO - y)))
        self._enlaces[self._actual].append(
            f"<< /Type /Annot /Subtype /Link /Rect [{zona}] /Border [0 0 0] /A << /S /URI /URI ".encode("ascii")
            + b"(" + _escapar(url.encode("ascii")) + b") >> >>")

    def ancho(self, texto: str, fuente: str, tamano: float) -> float:
        _validar(fuente, tamano)
        tabla = _anchos()[fuente]
        return sum(tabla.get(c, 556) for c in transliterar(texto)) * tamano / 1000

    def partir(self, texto: str, fuente: str, tamano: float, ancho_maximo: float) -> List[str]:
        """Por palabras; una palabra que no cabe se corta por letras. Lineal en la longitud del texto.

        Acumula milésimas de punto para evitar errores de redondeo en el límite.
        """
        _validar(fuente, tamano)
        if ancho_maximo <= 0 or not math.isfinite(ancho_maximo):
            raise ValueError("El ancho de línea debe ser positivo y finito.")
        tabla = _anchos()[fuente]
        limite = ancho_maximo * 1000 / tamano
        espacio = tabla.get(" ", 556)
        lineas: List[str] = []
        linea: List[str] = []
        usado = 0
        for palabra in transliterar(texto).split():
            largo = sum(tabla.get(c, 556) for c in palabra)
            if linea and usado + espacio + largo <= limite:
                linea += [" ", palabra]
                usado += espacio + largo
                continue
            if linea:
                lineas.append("".join(linea))
            linea, usado = [], 0
            if largo <= limite:
                linea, usado = [palabra], largo
                continue
            for c in palabra:
                medida = tabla.get(c, 556)
                if medida > limite:
                    raise ValueError("El ancho de línea no permite ni una letra.")
                if usado + medida > limite:
                    lineas.append("".join(linea))
                    linea, usado = [], 0
                linea.append(c)
                usado += medida
        if linea:
            lineas.append("".join(linea))
        return lineas

    def a_bytes(self) -> bytes:
        if not self.paginas:
            self.pagina_nueva()
        # Objetos 1–3: catálogo, árbol e información. 4–6: fuentes. Después, pares página/flujo.
        hijos = " ".join(f"{7 + 2 * i} 0 R" for i in range(self.paginas))
        recursos = " ".join(f"/{nombre} {i} 0 R" for i, nombre in enumerate(_FUENTES, 4))
        objetos = [b"<< /Type /Catalog /Pages 2 0 R >>",
                   f"<< /Type /Pages /Count {self.paginas} /Kids [{hijos}] >>".encode("ascii"),
                   self._info]
        for fuente in _FUENTES.values():
            objetos.append(f"<< /Type /Font /Subtype /Type1 /BaseFont /{fuente} "
                           f"/Encoding /WinAnsiEncoding >>".encode("ascii"))
        for flujo, enlaces in zip(self._flujos, self._enlaces):
            anotaciones = b"/Annots [" + b" ".join(enlaces) + b"]" if enlaces else b""
            pagina = (f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {ANCHO} {ALTO}] "
                      f"/Resources << /Font << {recursos} >> >> /Contents {len(objetos) + 2} 0 R ").encode("ascii")
            objetos.append(pagina + anotaciones + b" >>")
            datos = zlib.compress(bytes(flujo))
            cabecera = f"<< /Length {len(datos)} /Filter /FlateDecode >>\nstream\n"
            objetos.append(cabecera.encode("ascii") + datos + b"\nendstream")
        return _archivo(objetos)
