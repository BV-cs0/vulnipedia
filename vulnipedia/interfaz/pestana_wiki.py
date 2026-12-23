"""Pestaña «Wiki»: los tipos de vulnerabilidad (CWE) explicados en español."""
import tkinter as tk
from tkinter import ttk
from typing import List

from ..wiki import EntradaWiki, Wiki, url_mitre
from .estilos import MARGEN, EscritorTexto, abrir_enlace, preparar_texto


class PestanaWiki(ttk.Frame):
    def __init__(self, padre: tk.Misc, wiki: Wiki):
        super().__init__(padre, padding=MARGEN)
        self.wiki = wiki
        self._visibles: List[EntradaWiki] = []
        self._busqueda = tk.StringVar()
        self._construir()
        self._busqueda.trace_add("write", lambda *_: self._filtrar())
        self._filtrar()

    def _construir(self) -> None:
        arriba = ttk.Frame(self)
        arriba.pack(fill="x", pady=(0, MARGEN))
        ttk.Label(arriba, text="Buscar:").pack(side="left")
        entrada = ttk.Entry(arriba, textvariable=self._busqueda, width=40)
        entrada.pack(side="left", padx=MARGEN)
        self._contador = ttk.Label(arriba, text="")
        self._contador.pack(side="left")

        panel = ttk.PanedWindow(self, orient="horizontal")
        panel.pack(fill="both", expand=True)
        izquierda = ttk.Frame(panel)
        self._lista = tk.Listbox(izquierda, activestyle="none", exportselection=False, width=38)
        barra = ttk.Scrollbar(izquierda, orient="vertical", command=self._lista.yview)
        self._lista.configure(yscrollcommand=barra.set)
        self._lista.pack(side="left", fill="both", expand=True)
        barra.pack(side="right", fill="y")
        self._lista.bind("<<ListboxSelect>>", lambda _e: self._mostrar_seleccionada())
        panel.add(izquierda, weight=1)

        derecha = ttk.Frame(panel)
        self._texto = tk.Text(derecha, height=10)
        barra_texto = ttk.Scrollbar(derecha, orient="vertical", command=self._texto.yview)
        self._texto.configure(yscrollcommand=barra_texto.set)
        self._texto.pack(side="left", fill="both", expand=True)
        barra_texto.pack(side="right", fill="y")
        preparar_texto(self._texto)
        panel.add(derecha, weight=3)

    def _filtrar(self) -> None:
        self._visibles = self.wiki.buscar(self._busqueda.get())
        self._lista.delete(0, "end")
        for e in self._visibles:
            self._lista.insert("end", f"{e.id}  ·  {e.nombre}")
        total = len(self.wiki)
        self._contador.configure(text=f"{len(self._visibles)} de {total} fichas" if total
                                 else "La wiki todavía está vacía")

    def _mostrar_seleccionada(self) -> None:
        seleccion = self._lista.curselection()
        if seleccion:
            self._pintar(self._visibles[seleccion[0]])

    def mostrar(self, cwe_id: str) -> None:
        """Abre la ficha de un CWE (desde la pestaña Buscar o desde un «relacionado»)."""
        self._busqueda.set("")
        entrada = self.wiki.entrada(cwe_id)
        if entrada is None:
            self._pintar_sin_ficha(cwe_id)
            return
        indice = next((i for i, e in enumerate(self._visibles) if e.id == entrada.id), None)
        if indice is not None:
            self._lista.selection_clear(0, "end")
            self._lista.selection_set(indice)
            self._lista.see(indice)
        self._pintar(entrada)

    def _pintar_sin_ficha(self, cwe_id: str) -> None:
        with EscritorTexto(self._texto) as t:
            t.escribir(f"{cwe_id}\n", "titulo")
            t.escribir("Sin ficha todavía en la wiki.\n\n", "subtitulo")
            t.enlace("Ver la definición en MITRE", lambda: abrir_enlace(url_mitre(cwe_id)))

    def _pintar(self, e: EntradaWiki) -> None:
        with EscritorTexto(self._texto) as t:
            t.escribir(f"{e.nombre}\n", "titulo")
            t.escribir(f"{e.id} · {e.nombre_en}\n", "subtitulo")
            t.escribir(f"{e.resumen}\n")
            t.escribir("Qué es\n", "seccion")
            t.escribir(f"{e.que_es}\n")
            if e.como_reconocerlo:
                t.escribir("Cómo reconocerlo\n", "seccion")
                t.lista(e.como_reconocerlo)
            if e.ejemplo:
                t.escribir("Ejemplo\n", "seccion")
                t.escribir(f"{e.ejemplo}\n", "codigo")
            if e.como_arreglarlo:
                t.escribir("Cómo se arregla\n", "seccion")
                t.lista(e.como_arreglarlo)
            if e.owasp:
                t.escribir("OWASP Top 10\n", "seccion")
                t.escribir(f"{e.owasp}\n")
            self._pintar_relacionados(t, e)
            t.escribir("\n")
            t.enlace("Ver la definición oficial en MITRE", lambda: abrir_enlace(url_mitre(e.id)))

    def _pintar_relacionados(self, t: EscritorTexto, e: EntradaWiki) -> None:
        if not e.relacionados:
            return
        t.escribir("Relacionados\n", "seccion")
        for i, relacionado in enumerate(e.relacionados):
            nombre = self.wiki.nombre(relacionado)
            texto = f"{relacionado} ({nombre})" if nombre else relacionado
            t.enlace(texto, lambda r=relacionado: self.mostrar(r))
            t.escribir("   " if i < len(e.relacionados) - 1 else "\n")
