"""Colores, fuentes y utilidades comunes de la interfaz."""
import tkinter as tk
import webbrowser
from tkinter import font as tkfont
from tkinter import ttk
from typing import Callable
from urllib.parse import urlparse

from . import tema

GRAVEDAD_ES = {"CRITICAL": "Crítica", "HIGH": "Alta", "MEDIUM": "Media", "LOW": "Baja", "NONE": "Ninguna"}
MARGEN = 10


def gravedad_es(gravedad: str) -> str:
    return GRAVEDAD_ES.get((gravedad or "").upper(), gravedad or "—")


def abrir_enlace(url: str) -> bool:
    """Abre en el navegador solo direcciones http(s). Devuelve si lo ha abierto."""
    if urlparse(url or "").scheme not in ("http", "https"):
        return False
    webbrowser.open(url)
    return True


def preparar_tema(raiz: tk.Tk, nombre: str = tema.OSCURO) -> None:
    tema.aplicar(raiz, nombre)
    estilo = ttk.Style(raiz)
    titulo = _fuente(tkfont.nametofont("TkDefaultFont", root=raiz), 1, weight="bold")
    raiz._fuentes_vulnipedia = [titulo]          # si Python suelta la fuente, Tk la borra
    estilo.configure("Titulo.TLabel", font=titulo)


def _fuente(base: tkfont.Font, mas: int, **opciones: str) -> tkfont.Font:
    """Copia de la fuente base `mas` puntos más grande. En X11 el tamaño puede venir en píxeles (negativo):
    entonces «más grande» es restar."""
    fuente = base.copy()
    tamano = int(base.actual("size"))
    fuente.configure(size=tamano + mas if tamano >= 0 else tamano - mas, **opciones)
    return fuente


def preparar_texto(texto: tk.Text) -> None:
    """Estilos de un Text de solo lectura con fichas (título, secciones, código, enlaces)."""
    base = tkfont.nametofont("TkDefaultFont")
    p = tema.actual()
    texto.configure(wrap="word", padx=MARGEN * 1.5, pady=MARGEN, relief="flat", cursor="arrow",
                    font=base, spacing1=2, spacing3=2, background=p.panel, foreground=p.texto,
                    highlightthickness=0, borderwidth=0, selectbackground=p.seleccion)
    fuentes = {"titulo": _fuente(base, 5, weight="bold"), "subtitulo": _fuente(base, 0, slant="italic"),
               "seccion": _fuente(base, 1, weight="bold"), "negrita": _fuente(base, 0, weight="bold")}
    texto._fuentes_vulnipedia = fuentes          # si Python suelta las fuentes, Tk las borra
    texto.tag_configure("titulo", font=fuentes["titulo"], foreground=p.acento, spacing3=4)
    texto.tag_configure("subtitulo", font=fuentes["subtitulo"], foreground=p.tenue, spacing3=6)
    texto.tag_configure("seccion", font=fuentes["seccion"], foreground=p.acento, spacing1=10, spacing3=2)
    texto.tag_configure("codigo", font=tkfont.nametofont("TkFixedFont"), background=p.codigo,
                        foreground=p.acento if not p.filas_coloreadas else p.texto,
                        lmargin1=MARGEN, lmargin2=MARGEN)
    texto.tag_configure("enlace", foreground=p.enlace, underline=True)
    texto.tag_configure("exploit", foreground=p.exploit, font=fuentes["negrita"])
    texto.tag_configure("vineta", lmargin1=MARGEN, lmargin2=MARGEN * 3)
    texto.tag_configure("negrita", font=fuentes["negrita"])
    texto.configure(state="disabled")


def texto_en_pestana(padre: ttk.Notebook, titulo: str) -> tk.Text:
    """Una pestaña de un Notebook con un Text de solo lectura y su barra de desplazamiento."""
    marco = ttk.Frame(padre)
    padre.add(marco, text=f"  {titulo}  ")
    texto = tk.Text(marco, height=8)
    barra = ttk.Scrollbar(marco, orient="vertical", command=texto.yview)
    texto.configure(yscrollcommand=barra.set)
    barra.pack(side="right", fill="y")
    texto.pack(fill="both", expand=True)
    preparar_texto(texto)
    return texto


class EscritorTexto:
    """Rellena un Text de solo lectura con enlaces clicables, sin repetir código en cada pestaña."""

    def __init__(self, texto: tk.Text):
        self.texto = texto
        self._enlaces = 0

    def __enter__(self) -> "EscritorTexto":
        self.texto.configure(state="normal")
        self.texto.delete("1.0", "end")
        for etiqueta in self.texto.tag_names():
            if etiqueta.startswith("enlace-"):
                self.texto.tag_delete(etiqueta)
        return self

    def __exit__(self, *_: object) -> None:
        self.texto.configure(state="disabled")

    def escribir(self, contenido: str, *etiquetas: str) -> None:
        self.texto.insert("end", contenido, etiquetas)

    def enlace(self, contenido: str, accion: Callable[[], None], *etiquetas: str) -> None:
        self._enlaces += 1
        propia = f"enlace-{self._enlaces}"
        self.texto.insert("end", contenido, ("enlace", propia, *etiquetas))
        self.texto.tag_bind(propia, "<Button-1>", lambda _e: accion())
        self.texto.tag_bind(propia, "<Enter>", lambda _e: self.texto.configure(cursor="hand2"))
        self.texto.tag_bind(propia, "<Leave>", lambda _e: self.texto.configure(cursor="arrow"))

    def lista(self, elementos: tuple) -> None:
        for elemento in elementos:
            self.escribir(f"•  {elemento}\n", "vineta")
