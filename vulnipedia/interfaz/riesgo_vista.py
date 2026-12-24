"""Riesgo en la pestaña Escanear: los botones de filtro (todos, alta, media, baja) y la lista de recomendaciones."""
import tkinter as tk
from tkinter import ttk
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from .. import inventario
from ..nmap_xml import Host
from ..riesgo import NIVELES, Riesgo, evaluar_equipo
from . import tema
from .estilos import MARGEN, EscritorTexto

TODOS = "todos"
EXPLICACION = ("alta = actuar ya (explotado, crítico o mal configurado) · media = revisar con calma · "
               "baja = informativo")


class FiltroRiesgo(ttk.Frame):
    def __init__(self, padre: tk.Misc, al_cambiar: Callable[[str], None]):
        super().__init__(padre)
        self.valor = tk.StringVar(value=TODOS)
        ttk.Label(self, text="Riesgo:").pack(side="left", padx=(0, MARGEN))
        for nivel in (TODOS, *NIVELES):
            ttk.Radiobutton(self, text=nivel, value=nivel, variable=self.valor, style="Filtro.Toolbutton",
                            command=lambda: al_cambiar(self.valor.get())).pack(side="left", padx=(0, 4))
        ttk.Label(self, text=EXPLICACION, style="Tenue.TLabel").pack(side="left", padx=(MARGEN, 0))


def aplicar_filtro(arbol: ttk.Treeview, iid: str, riesgo: Optional[Riesgo],
                   posiciones: Dict[str, Tuple[str, int]], filtro: str) -> None:
    """Enseña u oculta la fila de un puerto según el filtro. Al volver a enseñarla, va a su sitio de antes.
    `posiciones`: fila → (fila del equipo, orden original)."""
    visible = filtro == TODOS or (riesgo is not None and riesgo.nivel == filtro)
    padre, orden = posiciones[iid]
    if not visible:
        arbol.detach(iid)
        return
    hermanos = arbol.get_children(padre)
    if iid in hermanos:
        return
    # Su sitio: delante del primer hermano visible que iba detrás de él.
    sitio = next((n for n, h in enumerate(hermanos) if h in posiciones and posiciones[h][1] > orden), len(hermanos))
    arbol.move(iid, padre, sitio)


def vaciar_arbol(arbol: ttk.Treeview, posiciones: Dict[str, Tuple[str, int]]) -> None:
    """Borra todo, también las filas que el filtro tiene desligadas (get_children no las ve)."""
    arbol.delete(*[iid for iid in posiciones if arbol.exists(iid)])
    arbol.delete(*arbol.get_children())


def recomendaciones(filas: Dict[str, tuple], riesgos: Dict[str, Riesgo],
                    equipos: Sequence[Host] = ()) -> List[Tuple[str, str, Riesgo]]:
    """Los puertos (y los equipos con scripts que avisan) del más grave al menos, para `pintar_recomendaciones`."""
    lista = [(inventario.titulo_equipo(e), "scripts de nmap del equipo", r)
             for e in equipos for r in (evaluar_equipo(e),) if r is not None]
    for iid, riesgo in riesgos.items():
        equipo, puerto, _resultado = filas[iid]
        titulo = inventario.destino(equipo, puerto) + "/" + inventario.nombre_puerto(puerto).split("/")[1]
        servicio = " ".join(x for x in (puerto.servicio, puerto.producto, puerto.version.split(" ")[0]) if x)
        lista.append((titulo, servicio or "servicio desconocido", riesgo))
    return sorted(lista, key=lambda x: x[2].orden)


def preparar_colores(texto: tk.Text) -> None:
    for nivel, color in tema.actual().riesgo.items():
        texto.tag_configure(f"riesgo-{nivel}", foreground=color)


def pintar_recomendaciones(texto: tk.Text, puertos: List[Tuple[str, str, Riesgo]]) -> None:
    """`puertos`: (título «10.0.2.5:21/tcp», servicio «ftp vsftpd 2.3.4», riesgo), ya ordenados por riesgo."""
    with EscritorTexto(texto) as t:
        if not puertos:
            t.escribir("Qué hacer en cada puerto\n", "titulo")
            t.escribir("Aquí saldrán, al acabar la búsqueda de CVE, los puertos abiertos ordenados por riesgo "
                       "con qué significa lo encontrado y cómo corregirlo.")
            return
        t.escribir(f"Qué hacer en cada puerto ({len(puertos)})\n", "titulo")
        for titulo, servicio, riesgo in puertos:
            t.escribir(f"[{riesgo.nivel.upper()}] ", "seccion", f"riesgo-{riesgo.nivel}")
            t.escribir(f"{titulo} · {servicio}\n", "seccion")
            if riesgo.motivos:
                t.escribir("   por qué: " + "; ".join(riesgo.motivos) + "\n", "subtitulo")
            for consejo in riesgo.consejos:
                t.escribir(f"   → {consejo}\n")
            t.escribir("\n")
