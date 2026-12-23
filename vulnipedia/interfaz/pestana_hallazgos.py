"""Pestaña «Hallazgos»: lo que has encontrado, con su estado y notas, exportable a Markdown."""
import sqlite3
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Callable, Dict, List, Optional

from ..hallazgos import ESTADOS, Hallazgo, Hallazgos, exportar_markdown
from .estilos import MARGEN

COLUMNAS = (("fecha", "Fecha", 92), ("objetivo", "Objetivo", 200), ("producto", "Producto y versión", 180),
            ("vuln", "CVE / CWE", 160), ("gravedad", "Gravedad", 80), ("estado", "Estado", 110))
CAMPOS = (("objetivo", "Objetivo"), ("producto", "Producto"), ("version", "Versión"),
          ("cve", "CVE"), ("cwe", "CWE"), ("gravedad", "Gravedad"))


class PestanaHallazgos(ttk.Frame):
    def __init__(self, padre: tk.Misc, hallazgos: Hallazgos, nombre_cwe: Callable[[str], str],
                 estado: Callable[[str], None]):
        super().__init__(padre, padding=MARGEN)
        self.hallazgos = hallazgos
        self._nombre_cwe = nombre_cwe
        self._estado = estado
        self._lista: List[Hallazgo] = []
        self._actual: Optional[int] = None
        self._variables: Dict[str, tk.StringVar] = {c: tk.StringVar() for c, _ in CAMPOS}
        self._variables["estado"] = tk.StringVar(value=ESTADOS[0])
        self._filtro = tk.StringVar()
        self._construir()
        self._filtro.trace_add("write", lambda *_: self.recargar())
        self.recargar()

    def _construir(self) -> None:
        arriba = ttk.Frame(self)
        arriba.pack(fill="x", pady=(0, MARGEN))
        ttk.Label(arriba, text="Filtrar:").pack(side="left")
        ttk.Entry(arriba, textvariable=self._filtro, width=30).pack(side="left", padx=MARGEN)
        for texto, accion in (("Exportar a Markdown…", self.exportar), ("Borrar", self.borrar),
                              ("Nuevo", self.nuevo)):
            ttk.Button(arriba, text=texto, command=accion).pack(side="right", padx=(MARGEN, 0))
        panel = ttk.PanedWindow(self, orient="horizontal")
        panel.pack(fill="both", expand=True)
        panel.add(self._construir_tabla(panel), weight=3)
        panel.add(self._construir_formulario(panel), weight=2)

    def _construir_tabla(self, padre: tk.Misc) -> ttk.Frame:
        marco = ttk.Frame(padre)
        self._tabla = ttk.Treeview(marco, columns=[c for c, _, _ in COLUMNAS], show="headings", selectmode="extended")
        for nombre, titulo, ancho in COLUMNAS:
            self._tabla.heading(nombre, text=titulo)
            self._tabla.column(nombre, width=ancho, minwidth=50, stretch=nombre == "objetivo")
        barra = ttk.Scrollbar(marco, orient="vertical", command=self._tabla.yview)
        self._tabla.configure(yscrollcommand=barra.set)
        self._tabla.pack(side="left", fill="both", expand=True)
        barra.pack(side="right", fill="y")
        self._tabla.bind("<<TreeviewSelect>>", lambda _e: self._cargar_seleccionado())
        return marco

    def _construir_formulario(self, padre: tk.Misc) -> ttk.Frame:
        marco = ttk.Frame(padre, padding=(MARGEN, 0, 0, 0))
        marco.columnconfigure(1, weight=1)
        for fila, (campo, titulo) in enumerate(CAMPOS):
            ttk.Label(marco, text=f"{titulo}:").grid(row=fila, column=0, sticky="w", pady=2)
            ttk.Entry(marco, textvariable=self._variables[campo]).grid(row=fila, column=1, sticky="ew", pady=2)
        fila = len(CAMPOS)
        ttk.Label(marco, text="Estado:").grid(row=fila, column=0, sticky="w", pady=2)
        ttk.Combobox(marco, textvariable=self._variables["estado"], values=ESTADOS, state="readonly").grid(
            row=fila, column=1, sticky="ew", pady=2)
        ttk.Label(marco, text="Notas:").grid(row=fila + 1, column=0, sticky="nw", pady=2)
        self._notas = tk.Text(marco, height=10, wrap="word", undo=True)
        self._notas.grid(row=fila + 1, column=1, sticky="nsew", pady=2)
        marco.rowconfigure(fila + 1, weight=1)
        ttk.Button(marco, text="Guardar", command=self.guardar).grid(row=fila + 2, column=1, sticky="e", pady=MARGEN)
        return marco

    # ---------- datos ----------

    def recargar(self, seleccionar: Optional[int] = None) -> None:
        try:
            self._lista = self.hallazgos.listar(self._filtro.get())
        except sqlite3.Error as e:
            self._lista = []
            self._estado(f"No se pueden leer los hallazgos: {e}")
        self._tabla.delete(*self._tabla.get_children())
        for h in self._lista:
            producto = f"{h.producto} {h.version}".strip()
            vulnerabilidad = " · ".join(x for x in (h.cve, h.cwe) if x)
            self._tabla.insert("", "end", iid=str(h.id), values=(
                h.creado[:10], h.objetivo, producto, vulnerabilidad, h.gravedad, h.estado))
        if seleccionar is not None and self._tabla.exists(str(seleccionar)):
            self._tabla.selection_set(str(seleccionar))
            self._tabla.see(str(seleccionar))

    def _cargar_seleccionado(self) -> None:
        seleccion = self._tabla.selection()
        hallazgo = next((h for h in self._lista if seleccion and str(h.id) == seleccion[0]), None)
        if hallazgo is None:
            return
        self._actual = hallazgo.id
        for campo, _ in CAMPOS:
            self._variables[campo].set(getattr(hallazgo, campo))
        self._variables["estado"].set(hallazgo.estado)
        self._notas.delete("1.0", "end")
        self._notas.insert("1.0", hallazgo.notas)

    def _datos_formulario(self) -> Dict[str, str]:
        datos = {campo: self._variables[campo].get() for campo, _ in CAMPOS}
        datos["estado"] = self._variables["estado"].get()
        datos["notas"] = self._notas.get("1.0", "end").rstrip()
        return datos

    def nuevo(self, datos: Optional[Dict[str, str]] = None) -> None:
        """Vacía el formulario (o lo rellena con `datos`, p. ej. desde la pestaña Buscar)."""
        self._actual = None
        self._tabla.selection_remove(*self._tabla.selection())
        for campo, _ in CAMPOS:
            self._variables[campo].set((datos or {}).get(campo, ""))
        self._variables["estado"].set(ESTADOS[0])
        self._notas.delete("1.0", "end")

    def guardar(self) -> None:
        datos = self._datos_formulario()
        if not any(datos[c] for c in ("objetivo", "cve", "cwe", "producto")):
            self._estado("Rellena al menos el objetivo, el producto, el CVE o el CWE.")
            return
        try:
            if self._actual is None:
                guardado = self.hallazgos.crear(**datos)
            else:
                guardado = self.hallazgos.actualizar(self._actual, datos)
        except (ValueError, OSError, sqlite3.Error) as e:
            messagebox.showerror("Vulnipedia", f"No se ha podido guardar: {e}", parent=self)
            return
        if guardado is not None:
            self._actual = guardado.id
            self.recargar(seleccionar=guardado.id)
        self._estado("Hallazgo guardado.")

    def borrar(self) -> None:
        ids = [int(i) for i in self._tabla.selection()]
        if not ids:
            self._estado("Selecciona primero el hallazgo que quieres borrar.")
            return
        texto = "este hallazgo" if len(ids) == 1 else f"estos {len(ids)} hallazgos"
        if not messagebox.askyesno("Vulnipedia", f"¿Borrar {texto}? No se puede deshacer.", parent=self):
            return
        try:
            for hallazgo_id in ids:
                self.hallazgos.borrar(hallazgo_id)
        except sqlite3.Error as e:
            messagebox.showerror("Vulnipedia", f"No se ha podido borrar: {e}", parent=self)
        self.nuevo()
        self.recargar()
        self._estado("Borrado.")

    def exportar(self) -> None:
        seleccion = {int(i) for i in self._tabla.selection()}
        elegidos = [h for h in self._lista if h.id in seleccion] or self._lista
        if not elegidos:
            self._estado("No hay hallazgos que exportar.")
            return
        ruta = filedialog.asksaveasfilename(parent=self, title="Exportar hallazgos", defaultextension=".md",
                                            initialfile="hallazgos.md",
                                            filetypes=(("Markdown", "*.md"), ("Todos los archivos", "*")))
        if not ruta:
            return
        try:
            Path(ruta).write_text(exportar_markdown(elegidos, self._nombre_cwe), encoding="utf-8")
        except OSError as e:
            messagebox.showerror("Vulnipedia", f"No se ha podido guardar el archivo: {e}", parent=self)
            return
        self._estado(f"{len(elegidos)} hallazgos exportados a {ruta}")
