"""Espera segura para los diálogos modales de Tk."""
import tkinter as tk
import warnings
from contextlib import suppress


def esperar_dialogo(padre: tk.Misc, dialogo: tk.Toplevel) -> None:
    try:
        dialogo.wait_visibility()
        dialogo.grab_set()
        padre.wait_window(dialogo)
    except tk.TclError as error:
        # El usuario puede haber cerrado el diálogo o la aplicación durante la espera.
        with suppress(tk.TclError):
            if dialogo.winfo_exists():
                dialogo.destroy()
                warnings.warn(f"No se pudo mostrar el diálogo. {error}", RuntimeWarning)
