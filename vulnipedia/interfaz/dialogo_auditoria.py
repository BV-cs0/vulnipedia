"""Diálogo pequeño del PDF de auditoría: organización auditada y auditor (se recuerdan en los ajustes)."""
import tkinter as tk
from dataclasses import replace
from pathlib import Path
from tkinter import ttk
from typing import Callable, Optional, Tuple

from .. import ajustes as modulo_ajustes
from ..servicios import ruta_ajustes
from .estilos import MARGEN
from .modal import esperar_dialogo

MAX_CAMPO = 200
EXPLICACION = "Salen en la portada y en la cabecera de cada página. Se recuerdan para el próximo informe."


class DialogoAuditoria(tk.Toplevel):
    """`resultado` queda en (organización, auditor) al aceptar; None si se cancela."""

    def __init__(self, padre: tk.Misc, organizacion: str = "", auditor: str = ""):
        super().__init__(padre)
        self.resultado: Optional[Tuple[str, str]] = None
        self.title("PDF de auditoría")
        self.transient(padre.winfo_toplevel())
        self.resizable(False, False)
        self.organizacion = tk.StringVar(value=organizacion)
        self.auditor = tk.StringVar(value=auditor)
        self._construir()
        self.bind("<Return>", lambda _e: self.aceptar())
        self.bind("<Escape>", lambda _e: self.destroy())

    def _construir(self) -> None:
        marco = ttk.Frame(self, padding=MARGEN * 1.5)
        marco.pack(fill="both", expand=True)
        ttk.Label(marco, text="Datos del informe de auditoría", style="Titulo.TLabel").pack(anchor="w")
        ttk.Label(marco, text=EXPLICACION, style="Tenue.TLabel", wraplength=420,
                  justify="left").pack(anchor="w", pady=(2, MARGEN))
        rejilla = ttk.Frame(marco)
        rejilla.pack(fill="x")
        rejilla.columnconfigure(1, weight=1)
        for fila, (texto, variable) in enumerate((("Organización auditada:", self.organizacion),
                                                  ("Auditor:", self.auditor))):
            ttk.Label(rejilla, text=texto).grid(row=fila, column=0, sticky="w", padx=(0, MARGEN), pady=3)
            entrada = ttk.Entry(rejilla, textvariable=variable, width=40)
            entrada.grid(row=fila, column=1, sticky="ew", pady=3)
            if fila == 0:
                entrada.focus_set()
        botones = ttk.Frame(marco)
        botones.pack(fill="x", pady=(MARGEN, 0))
        ttk.Button(botones, text="Exportar PDF", style="Primario.TButton", command=self.aceptar).pack(side="right")
        ttk.Button(botones, text="Cancelar", command=self.destroy).pack(side="right", padx=(0, 4))

    def aceptar(self) -> None:
        self.resultado = (" ".join(self.organizacion.get().split())[:MAX_CAMPO],
                          " ".join(self.auditor.get().split())[:MAX_CAMPO])
        self.destroy()


def recordar(organizacion: str, auditor: str, ruta: Optional[Path] = None) -> None:
    """Guarda organización y auditor en los ajustes para el próximo informe."""
    ruta = ruta or ruta_ajustes()
    actuales = modulo_ajustes.leer(ruta)
    modulo_ajustes.guardar(ruta, replace(actuales, organizacion=organizacion, auditor=auditor))


def pedir_auditoria(padre: tk.Misc, avisar: Callable[[str], None]) -> Optional[Tuple[str, str]]:
    """Enseña el diálogo con los datos guardados y espera. Al aceptar los recuerda (si no se puede, solo avisa)."""
    actuales = modulo_ajustes.leer(ruta_ajustes())
    dialogo = DialogoAuditoria(padre, actuales.organizacion, actuales.auditor)
    esperar_dialogo(padre, dialogo)
    if dialogo.resultado is None:
        return None
    try:
        recordar(*dialogo.resultado)
    except OSError as e:
        avisar(f"No se han podido guardar la organización y el auditor: {e}")
    return dialogo.resultado
