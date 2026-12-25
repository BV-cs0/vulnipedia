"""Los dos aspectos de la app: «terminal» (oscuro, verde, letra de consola; el de siempre) y «claro».

Todos los colores salen de aquí. Las pestañas piden la paleta con `actual()` al construirse, así que el
tema se elige al arrancar (cambiarlo pide reiniciar la app).
"""
import tkinter as tk
from dataclasses import dataclass, field
from tkinter import font as tkfont
from tkinter import ttk
from typing import Dict, Optional, Tuple

OSCURO = "terminal"
CLARO = "claro"
TEMAS = {OSCURO: "Terminal (oscuro)", CLARO: "Claro"}
FUENTES_MONO = ("JetBrains Mono", "Cascadia Mono", "Fira Code", "DejaVu Sans Mono", "Ubuntu Sans Mono",
                "Ubuntu Mono", "Liberation Mono", "Noto Sans Mono", "Consolas", "Menlo")


@dataclass(frozen=True)
class Paleta:
    nombre: str
    fondo: str            # ventana
    panel: str            # tablas y textos
    campo: str            # entradas
    borde: str
    texto: str
    tenue: str
    acento: str           # verde de terminal: títulos, botones, selección
    sobre_acento: str     # texto sobre el acento
    seleccion: str
    enlace: str
    exploit: str
    codigo: str           # fondo de los bloques de código
    filas_coloreadas: bool                          # claro: fondo por gravedad; terminal: letra por gravedad
    gravedad: Dict[str, str] = field(default_factory=dict)
    # Bloques de la franja de resumen: (fondo, borde y texto)
    bloques: Dict[str, Tuple[str, str]] = field(default_factory=dict)
    mono: bool = True
    riesgo: Dict[str, str] = field(default_factory=dict)      # color de letra de «alta», «media», «baja»


# Terminal: todo el texto en verde; las vulnerabilidades, del color de su gravedad
# (crítica morado, alta rojo, media naranja, baja amarillo).
TERMINAL = Paleta(
    OSCURO, fondo="#070b08", panel="#0b120d", campo="#09100b", borde="#1d4a2c", texto="#5ef08f",
    tenue="#3b8a57", acento="#a8ffc6", sobre_acento="#04120a", seleccion="#14472a", enlace="#5fd7ff",
    exploit="#ff4f6d", codigo="#050a06", filas_coloreadas=False,
    gravedad={"CRITICAL": "#d17bff", "HIGH": "#ff4f4f", "MEDIUM": "#ff9b3d", "LOW": "#ffe14d"},
    bloques={"CRITICAL": ("#22102e", "#d17bff"), "HIGH": ("#2b0c0c", "#ff4f4f"), "MEDIUM": ("#2b1808", "#ff9b3d"),
             "LOW": ("#28230a", "#ffe14d"), "KEV": ("#2e0a14", "#ff4f6d"), "equipos": ("#0b1f12", "#5ef08f"),
             "espera": ("#0b120d", "#3b8a57")},
    riesgo={"alta": "#ff4f4f", "media": "#ff9b3d", "baja": "#ffe14d"})

CLARO_PALETA = Paleta(
    CLARO, fondo="#f2f2f0", panel="#ffffff", campo="#ffffff", borde="#c8c8c4", texto="#1e1e1e",
    tenue="#5e5c64", acento="#1a7f4b", sobre_acento="#ffffff", seleccion="#cfe8d9", enlace="#1a5fb4",
    exploit="#a51d2d", codigo="#f1f1f1", filas_coloreadas=True, mono=False,
    gravedad={"CRITICAL": "#ead7fb", "HIGH": "#f8d0d0", "MEDIUM": "#fde2c8", "LOW": "#fdf3c4"},
    bloques={"CRITICAL": ("#813d9c", "#ffffff"), "HIGH": ("#c01c28", "#ffffff"), "MEDIUM": ("#e66100", "#ffffff"),
             "LOW": ("#f5c211", "#3d3846"), "KEV": ("#a51d2d", "#ffffff"), "equipos": ("#dceaf5", "#172e45"),
             "espera": ("#eeeeec", "#3d3846")},
    riesgo={"alta": "#c01c28", "media": "#c64600", "baja": "#8a6d00"})

PALETAS = {OSCURO: TERMINAL, CLARO: CLARO_PALETA}
_actual: Paleta = TERMINAL


def actual() -> Paleta:
    return _actual


def familia_mono(disponibles: Tuple[str, ...]) -> Optional[str]:
    return next((f for f in FUENTES_MONO if f in disponibles), None)


def _fuentes(raiz: tk.Tk, paleta: Paleta) -> None:
    """En el tema terminal toda la app usa letra de consola (la que haya en el sistema)."""
    if not paleta.mono:
        return
    familia = familia_mono(tuple(tkfont.families(raiz)))
    for nombre in ("TkDefaultFont", "TkTextFont", "TkHeadingFont", "TkMenuFont", "TkFixedFont"):
        fuente = tkfont.nametofont(nombre, root=raiz)
        if familia:
            fuente.configure(family=familia)
        if nombre == "TkHeadingFont":
            fuente.configure(weight="bold")


def _estilo_basico(estilo: ttk.Style, p: Paleta) -> None:
    estilo.configure(".", background=p.fondo, foreground=p.texto, bordercolor=p.borde, darkcolor=p.fondo,
                     lightcolor=p.fondo, troughcolor=p.panel, fieldbackground=p.campo, focuscolor=p.acento,
                     selectbackground=p.seleccion, selectforeground=p.texto, insertcolor=p.acento)
    estilo.configure("TFrame", background=p.fondo)
    estilo.configure("TLabel", background=p.fondo, foreground=p.texto)
    estilo.configure("Tenue.TLabel", foreground=p.tenue)
    estilo.configure("Titulo.TLabel", foreground=p.acento)
    estilo.configure("TButton", background=p.panel, foreground=p.acento, bordercolor=p.acento, padding=(12, 5),
                     focusthickness=0, relief="solid", borderwidth=1)
    estilo.map("TButton", background=[("disabled", p.fondo), ("pressed", p.seleccion), ("active", p.seleccion)],
               foreground=[("disabled", p.tenue)], bordercolor=[("disabled", p.borde)])
    estilo.configure("Primario.TButton", background=p.acento, foreground=p.sobre_acento)
    estilo.map("Primario.TButton", background=[("disabled", p.fondo), ("active", p.texto)],
               foreground=[("disabled", p.tenue)])
    estilo.configure("TCheckbutton", background=p.fondo, foreground=p.texto, indicatorbackground=p.campo,
                     indicatorforeground=p.acento)
    estilo.map("TCheckbutton", background=[("active", p.fondo)], indicatorbackground=[("selected", p.campo)])
    estilo.configure("TRadiobutton", background=p.fondo, foreground=p.texto, indicatorbackground=p.campo,
                     indicatorforeground=p.acento)
    estilo.map("TRadiobutton", background=[("active", p.fondo)], indicatorbackground=[("selected", p.campo)])
    estilo.configure("TEntry", fieldbackground=p.campo, foreground=p.texto, bordercolor=p.borde, padding=4)
    estilo.map("TEntry", bordercolor=[("focus", p.acento)])
    estilo.configure("TCombobox", fieldbackground=p.campo, foreground=p.texto, background=p.panel,
                     arrowcolor=p.acento, bordercolor=p.borde, padding=3)
    estilo.map("TCombobox", fieldbackground=[("readonly", p.campo)], foreground=[("readonly", p.texto)],
               bordercolor=[("focus", p.acento)], selectbackground=[("readonly", p.campo)],
               selectforeground=[("readonly", p.texto)])


def _estilo_contenedores(estilo: ttk.Style, p: Paleta) -> None:
    estilo.configure("Treeview", background=p.panel, fieldbackground=p.panel, foreground=p.texto,
                     bordercolor=p.borde, rowheight=26)
    estilo.map("Treeview", background=[("selected", p.seleccion)], foreground=[("selected", p.texto)])
    estilo.configure("Treeview.Heading", background=p.fondo, foreground=p.acento, bordercolor=p.borde,
                     relief="flat", padding=(6, 5))
    estilo.map("Treeview.Heading", background=[("active", p.panel)])
    # Todas las pestañas del mismo alto y en la misma línea: la elegida no «crece» (expand), solo cambia de color.
    estilo.configure("TNotebook", background=p.fondo, bordercolor=p.borde, lightcolor=p.borde,
                     darkcolor=p.borde, tabmargins=(0, 0, 0, 0), tabposition="nw")
    estilo.configure("TNotebook.Tab", background=p.fondo, foreground=p.tenue, bordercolor=p.borde,
                     lightcolor=p.borde, darkcolor=p.borde, padding=(18, 7), expand=(0, 0, 0, 0))
    estilo.map("TNotebook.Tab", background=[("selected", p.panel), ("active", p.panel)],
               foreground=[("selected", p.acento), ("active", p.texto)],
               lightcolor=[("selected", p.acento)], expand=[("selected", (0, 0, 0, 0))],
               padding=[("selected", (18, 7))])           # clam agranda la elegida: aquí no
    estilo.configure("Horizontal.TProgressbar", background=p.acento, troughcolor=p.panel, bordercolor=p.borde,
                     lightcolor=p.acento, darkcolor=p.acento, thickness=8)
    estilo.configure("TScrollbar", background=p.panel, troughcolor=p.fondo, bordercolor=p.fondo,
                     arrowcolor=p.tenue, relief="flat")
    estilo.map("TScrollbar", background=[("active", p.borde)])
    estilo.configure("TPanedwindow", background=p.borde)
    estilo.configure("Sash", sashthickness=6, gripcount=0, background=p.borde)
    # Botones de filtro sin el circulito de las casillas (Toolbutton), como pestañas pequeñas.
    estilo.configure("Filtro.Toolbutton", background=p.panel, foreground=p.tenue, bordercolor=p.borde,
                     lightcolor=p.panel, darkcolor=p.panel, padding=(14, 4), relief="solid", borderwidth=1)
    estilo.map("Filtro.Toolbutton", background=[("selected", p.seleccion), ("active", p.seleccion)],
               foreground=[("selected", p.acento)], bordercolor=[("selected", p.acento)],
               relief=[("selected", "solid")])
    estilo.configure("Estado.TLabel", background=p.panel, foreground=p.tenue, padding=(8, 3))
    estilo.configure("Aviso.TLabel", background=p.panel, foreground=p.enlace, padding=(8, 3))
    estilo.configure("Indicador.TLabel", background=p.panel, foreground=p.acento, padding=(8, 3))
    estilo.configure("AvisoNvd.TLabel", background=p.panel, foreground=p.riesgo["media"], padding=(8, 3))
    estilo.configure("Advertencia.TLabel", foreground=p.riesgo["media"])


def _opciones_tk(raiz: tk.Tk, p: Paleta) -> None:
    """Lo que no es ttk: menús, la lista desplegable de los combobox, Listbox y Text."""
    for patron, valor in (("*Menu.background", p.panel), ("*Menu.foreground", p.texto),
                          ("*Menu.activeBackground", p.seleccion), ("*Menu.activeForeground", p.acento),
                          ("*TCombobox*Listbox.background", p.campo), ("*TCombobox*Listbox.foreground", p.texto),
                          ("*TCombobox*Listbox.selectBackground", p.seleccion),
                          ("*TCombobox*Listbox.selectForeground", p.acento),
                          ("*Listbox.background", p.panel), ("*Listbox.foreground", p.texto),
                          ("*Listbox.selectBackground", p.seleccion), ("*Listbox.selectForeground", p.acento),
                          ("*Listbox.highlightThickness", 0), ("*Listbox.borderWidth", 0),
                          ("*Text.background", p.panel), ("*Text.foreground", p.texto),
                          ("*Text.insertBackground", p.acento), ("*Text.selectBackground", p.seleccion),
                          ("*Text.highlightThickness", 0), ("*Text.borderWidth", 0),
                          ("*Canvas.background", p.fondo)):
        raiz.option_add(patron, valor)
    raiz.configure(background=p.fondo)


def aplicar(raiz: tk.Tk, nombre: str = OSCURO) -> Paleta:
    global _actual
    paleta = PALETAS.get(nombre, TERMINAL)
    _actual = paleta
    estilo = ttk.Style(raiz)
    if "clam" in estilo.theme_names():
        estilo.theme_use("clam")
    _fuentes(raiz, paleta)
    _estilo_basico(estilo, paleta)
    _estilo_contenedores(estilo, paleta)
    _opciones_tk(raiz, paleta)
    return paleta


def colorear_gravedad(arbol: ttk.Treeview) -> None:
    """Etiquetas CRITICAL/HIGH/MEDIUM/LOW de una tabla: fondo (tema claro) o color de letra (terminal)."""
    p = actual()
    for gravedad, color in p.gravedad.items():
        if p.filas_coloreadas:
            arbol.tag_configure(gravedad, background=color)
        else:
            arbol.tag_configure(gravedad, foreground=color)
