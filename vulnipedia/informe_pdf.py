"""Informe de auditoría imprimible a partir de un escaneo y sus análisis ya disponibles.

Aquí están los datos de la auditoría, la maquetación (párrafos, avisos y tablas con paginación) y `a_pdf`;
el contenido de cada sección está en `informe_pdf_secciones`.
"""
import re
from dataclasses import dataclass, replace
from datetime import date
from typing import Iterable, List, Optional, Tuple

from .analisis import AnalisisServicio
from .exportar import GENERADO_POR, NombreCwe, _limpio
from .inventario import Analisis, clave_servicio, puertos_ordenados
from .nmap_xml import Host, Informe, Puerto
from .pdf import Documento, transliterar
from .riesgo import Riesgo, evaluar

VERDE, GRIS, TINTA, AVISO_COLOR = "#1a6b1a", "#444444", "#202020", "#a65300"
FONDO_CABECERA, FONDO_AVISO, RAYA = "#e5ede5", "#fbf1e6", "#cccccc"
COLORES = {"CRITICAL": "#5b2a99", "HIGH": "#b00000", "MEDIUM": "#a65300", "LOW": "#7a6500"}
NIVELES = {"alta": COLORES["HIGH"], "media": COLORES["MEDIUM"], "baja": VERDE}
GRAVEDAD = {"CRITICAL": "Crítica", "HIGH": "Alta", "MEDIUM": "Media", "LOW": "Baja"}
NORMAL, NEGRITA = "helvetica", "helveticaB"
IZQUIERDA, ANCHO, ARRIBA, FIN = 40, 515, 62, 778
DERECHA = IZQUIERDA + ANCHO
LETRA_TABLA, LINEA_TABLA, RELLENO_TABLA = 9, 11, 10
LETRA_NOTA, LINEA_NOTA = 8.5, 10.5
ALTO_CABECERA = 20
MAX_LINEAS_CELDA, MAX_LINEAS_NOTA, MAX_LINEAS_JUNTAS = 50, 10, 6
# Topes de los textos ajenos, siempre medidos después de transliterar (la longitud puede cambiar).
MAX_TITULO, MAX_PERSONA, MAX_ORDEN, MAX_BANNER, MAX_FUENTE = 150, 120, 300, 120, 300
TITULO_POR_DEFECTO = "Informe de auditoría de vulnerabilidades"


@dataclass(frozen=True)
class DatosAuditoria:
    titulo: str = TITULO_POR_DEFECTO
    organizacion: str = ""
    auditor: str = ""
    fecha: str = ""
    fuente_datos: str = ""
    aviso_datos: str = ""      # p. ej. «La base sin conexión es del 10/12/2026: actualízala.»


@dataclass(frozen=True)
class _Celda:
    texto: str
    color: str = TINTA
    fondo: str = ""
    url: str = ""
    barra: float = 0


@dataclass(frozen=True)
class _Fila:
    celdas: Tuple[_Celda, ...]
    descripcion: str = ""


@dataclass(frozen=True)
class _Servicio:
    equipo: Host
    puerto: Puerto
    analisis: Optional[AnalisisServicio]
    riesgo: Optional[Riesgo]


def recortar(texto: object, limite: int) -> str:
    """`_limpio` → transliterar → recortar: el tope se aplica a lo que de verdad se va a pintar."""
    final = transliterar(_limpio(texto))
    return final if len(final) <= limite else final[:limite - 1].rstrip() + "…"


def _normalizar(datos: DatosAuditoria) -> DatosAuditoria:
    return replace(datos, titulo=recortar(datos.titulo, MAX_TITULO) or TITULO_POR_DEFECTO,
                   organizacion=recortar(datos.organizacion, MAX_PERSONA),
                   auditor=recortar(datos.auditor, MAX_PERSONA), fecha=recortar(datos.fecha, MAX_PERSONA),
                   fuente_datos=recortar(datos.fuente_datos, MAX_FUENTE),
                   aviso_datos=recortar(datos.aviso_datos, MAX_FUENTE))


class _Maqueta:
    def __init__(self, datos: DatosAuditoria) -> None:
        self.pdf = Documento(datos.titulo, datos.auditor)
        self.nueva()

    def nueva(self) -> None:
        self.pdf.pagina_nueva()
        self.y = ARRIBA

    def reservar(self, alto: float) -> None:
        """Salta de página si no cabe `alto`; un bloque más alto que la página empieza donde esté."""
        if self.y + alto > FIN and self.y > ARRIBA:
            self.nueva()

    def lineas(self, texto: str, ancho: float, fuente: str, tamano: float, limite: int) -> List[str]:
        lineas = self.pdf.partir(_limpio(texto), fuente, tamano, ancho) or [""]
        if len(lineas) > limite:
            ultima = lineas[limite - 1]
            while ultima and self.pdf.ancho(ultima + "…", fuente, tamano) > ancho:
                ultima = ultima[:-1]
            return lineas[:limite - 1] + [ultima + "…"]
        return lineas

    def alto_parrafo(self, texto: str, tamano: float = 10, fuente: str = NORMAL) -> float:
        return len(self.pdf.partir(_limpio(texto), fuente, tamano, ANCHO)) * (tamano + 4) + 6

    def alto_titulo(self, texto: str, menor: bool = False) -> float:
        return 8 + self.alto_parrafo(texto, 12 if menor else 17, NEGRITA)

    def parrafo(self, texto: str, tamano: float = 10, fuente: str = NORMAL, color: str = TINTA) -> None:
        """Un párrafo corto no se parte entre páginas (nada de líneas sueltas arriba de la siguiente)."""
        lineas = self.pdf.partir(_limpio(texto), fuente, tamano, ANCHO)
        if len(lineas) <= MAX_LINEAS_JUNTAS:
            self.reservar(len(lineas) * (tamano + 4))
        for linea in lineas:
            self.reservar(tamano + 4)
            self.pdf.texto(IZQUIERDA, self.y + tamano, linea, fuente, tamano, color)
            self.y += tamano + 4
        self.y += 6

    def titulo(self, texto: str, menor: bool = False) -> None:
        self.reservar(80 if menor else 110)
        self.y += 8
        self.parrafo(texto, 12 if menor else 17, NEGRITA, TINTA if menor else VERDE)

    def aviso(self, texto: str) -> None:
        """Recuadro de advertencia: fondo claro, filete a la izquierda y texto en negrita del color de aviso."""
        lineas = self.lineas(f"Aviso: {texto}", ANCHO - 24, NEGRITA, 10, 6)
        alto = 12 + len(lineas) * 14
        self.reservar(alto + 8)
        self.pdf.rectangulo(IZQUIERDA, self.y, ANCHO, alto, FONDO_AVISO)
        self.pdf.rectangulo(IZQUIERDA, self.y, 3, alto, AVISO_COLOR)
        for i, linea in enumerate(lineas):
            self.pdf.texto(IZQUIERDA + 14, self.y + 18 + i * 14, linea, NEGRITA, 10, AVISO_COLOR)
        self.y += alto + 10

    def portada(self, datos: DatosAuditoria, fecha: str, objetivos: str) -> None:
        self.pdf.rectangulo(IZQUIERDA, 65, ANCHO, 4, VERDE)
        self.pdf.texto(IZQUIERDA, 96, "CONFIDENCIAL", NEGRITA, 11, VERDE)
        self.y = 170
        for linea in self.lineas(datos.titulo, ANCHO, NEGRITA, 29, 4):
            self.pdf.texto(IZQUIERDA, self.y, linea, NEGRITA, 29, TINTA)
            self.y += 35
        self.pdf.linea(IZQUIERDA, 330, IZQUIERDA + 120, 330, VERDE, 1.5)
        self.y = 360
        for etiqueta, valor in (("Organización", datos.organizacion), ("Auditor", datos.auditor),
                                ("Fecha", fecha), ("Objetivos escaneados", objetivos)):
            self.pdf.texto(IZQUIERDA, self.y + 10, etiqueta.upper(), NEGRITA, 8.5, VERDE)
            self.y += 16
            for linea in self.lineas(valor or "—", ANCHO, NORMAL, 13, 3):
                self.pdf.texto(IZQUIERDA, self.y + 13, linea, NORMAL, 13, TINTA)
                self.y += 17
            self.y += 18
        self.pdf.linea(IZQUIERDA, 743, DERECHA, 743, GRIS)
        self.pdf.texto(IZQUIERDA, 765, f"Generado con {GENERADO_POR}", NORMAL, 10, GRIS)
        aviso = "Documento confidencial: solo para sus destinatarios."
        self.pdf.texto(DERECHA - self.pdf.ancho(aviso, NORMAL, 9), 765, aviso, NORMAL, 9, GRIS)
        self.nueva()

    def terminar(self, datos: DatosAuditoria) -> bytes:
        rotulo = " · ".join(filter(None, (datos.titulo, datos.organizacion)))
        cabecera = self.lineas(rotulo, ANCHO, NEGRITA, 9, 1)[0]
        total = self.pdf.paginas - 1
        for numero in range(1, total + 1):
            self.pdf.seleccionar_pagina(numero + 1)
            self.pdf.texto(IZQUIERDA, 36, cabecera, NEGRITA, 9, GRIS)
            self.pdf.linea(IZQUIERDA, 45, DERECHA, 45, VERDE)
            self.pdf.linea(IZQUIERDA, 793, DERECHA, 793, GRIS)
            self.pdf.texto(IZQUIERDA, 809, "CONFIDENCIAL", NORMAL, 8, GRIS)
            pie = f"Página {numero} de {total}"
            self.pdf.texto(DERECHA - self.pdf.ancho(pie, NORMAL, 9), 809, pie, NORMAL, 9, GRIS)
        return self.pdf.a_bytes()

    def _medir(self, anchos: Tuple[int, ...], fila: _Fila) -> Tuple[List[List[str]], List[str], float]:
        textos = [self.lineas(c.texto, ancho - 8, NORMAL, LETRA_TABLA, MAX_LINEAS_CELDA)
                  for c, ancho in zip(fila.celdas, anchos)]
        nota = (self.lineas(fila.descripcion, ANCHO - 8, NORMAL, LETRA_NOTA, MAX_LINEAS_NOTA)
                if fila.descripcion else [])
        alto = RELLENO_TABLA + max(map(len, textos)) * LINEA_TABLA
        if nota:
            alto += len(nota) * LINEA_NOTA + 3
        return textos, nota, alto

    def alto_fila(self, anchos: Tuple[int, ...], fila: _Fila) -> float:
        return self._medir(anchos, fila)[2]

    def _cabecera_tabla(self, anchos: Tuple[int, ...], titulos: Tuple[str, ...]) -> None:
        self.pdf.rectangulo(IZQUIERDA, self.y, ANCHO, ALTO_CABECERA, FONDO_CABECERA)
        x = IZQUIERDA
        for titulo, ancho in zip(titulos, anchos):
            self.pdf.texto(x + 4, self.y + 13.5, titulo, NEGRITA, LETRA_TABLA, TINTA)
            x += ancho
        self.y += ALTO_CABECERA

    def _fila(self, anchos: Tuple[int, ...], fila: _Fila, textos: List[List[str]], nota: List[str],
              alto: float) -> None:
        alto_celdas = RELLENO_TABLA + max(map(len, textos)) * LINEA_TABLA
        x = IZQUIERDA
        for celda, ancho, lineas in zip(fila.celdas, anchos, textos):
            if celda.fondo:
                self.pdf.rectangulo(x, self.y, ancho, alto_celdas, celda.fondo)
            if celda.barra:
                self.pdf.rectangulo(x + 4, self.y + 6, (ancho - 8) * celda.barra, 9, celda.color)
            for i, linea in enumerate(lineas):
                self.pdf.texto(x + 4, self.y + 13 + i * LINEA_TABLA, linea, NORMAL, LETRA_TABLA, celda.color)
            if celda.url:
                self.pdf.enlace(x + 4, self.y + 4, ancho - 8, len(lineas) * LINEA_TABLA, celda.url)
            x += ancho
        for i, linea in enumerate(nota):
            base = self.y + alto_celdas - 2 + LETRA_NOTA + i * LINEA_NOTA
            self.pdf.texto(IZQUIERDA + 4, base, linea, NORMAL, LETRA_NOTA, GRIS)
        self.y += alto
        self.pdf.linea(IZQUIERDA, self.y, DERECHA, self.y, RAYA)

    def tabla(self, anchos: Tuple[int, ...], titulos: Tuple[str, ...], filas: Iterable[_Fila]) -> None:
        """Una fila nunca se parte entre páginas y la cabecera se repite en cada página nueva."""
        primera = True
        for fila in filas:
            textos, nota, alto = self._medir(anchos, fila)
            if self.y + alto + (ALTO_CABECERA if primera else 0) > FIN:
                self.nueva()
                primera = True
            if primera:
                self._cabecera_tabla(anchos, titulos)
                primera = False
            self._fila(anchos, fila, textos, nota, alto)
        self.y += 10


_MESES = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct",
                                     "nov", "dec"), 1)}
_RE_NMAP = re.compile(r"[A-Za-z]{3} ([A-Za-z]{3}) +(\d{1,2}) (\d\d:\d\d):\d\d (\d{4})")
_RE_ISO = re.compile(r"(\d{4})-(\d\d)-(\d\d)[ T](\d\d:\d\d)")


def fecha_legible(texto: str) -> str:
    """«Wed Dec 23 18:00:00 2026» (nmap) o «2026-12-23 18:00:00» (WhatWeb) → «23/12/2026 18:00»."""
    nmap = _RE_NMAP.fullmatch(texto.strip())
    if nmap and nmap.group(1).lower() in _MESES:
        return f"{int(nmap.group(2)):02d}/{_MESES[nmap.group(1).lower()]:02d}/{nmap.group(4)} {nmap.group(3)}"
    iso = _RE_ISO.match(texto.strip())
    return f"{iso.group(3)}/{iso.group(2)}/{iso.group(1)} {iso.group(4)}" if iso else texto


def porcentaje(valor: float) -> str:
    """0.974 → «97,4 %» (coma decimal, como en la ventana)."""
    return f"{valor * 100:.1f} %".replace(".", ",")


def a_pdf(informe: Informe, analisis: Optional[Analisis] = None, nombre_cwe: NombreCwe = lambda _c: "",
          datos: DatosAuditoria = DatosAuditoria()) -> bytes:
    """Genera el informe en memoria sin consultar ninguna fuente externa."""
    # Importación diferida: las secciones usan la maquetación de este módulo.
    from .informe_pdf_secciones import alcance, anexo, detalles, ejecutivo, inventario, objetivos_de

    datos = _normalizar(datos)
    m = _Maqueta(datos)
    fecha = datos.fecha or recortar(fecha_legible(informe.inicio), MAX_PERSONA) or date.today().strftime("%d/%m/%Y")
    objetivos = objetivos_de(informe)
    servicios = []
    for equipo in informe.hosts:
        if equipo.estado == "up":
            for puerto in puertos_ordenados(equipo):
                a = analisis.get(clave_servicio(equipo, puerto)) if analisis else None
                servicios.append(_Servicio(equipo, puerto, a, evaluar(a) if a else None))
    lista = tuple(servicios)
    con_cve = bool(analisis)
    m.portada(datos, fecha, objetivos)
    ejecutivo(m, informe, lista, datos.aviso_datos)
    alcance(m, informe, objetivos, fecha, datos, con_cve)
    inventario(m, informe, lista, con_cve)
    if con_cve:
        detalles(m, lista, nombre_cwe)
    anexo(m, con_cve)
    return m.terminar(datos)
