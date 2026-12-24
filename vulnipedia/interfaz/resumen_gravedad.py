"""Franja de la pestaña Escanear: cuántos CVE hay de cada gravedad y cuántos se explotan.

Colores del tema: crítica morado, alta rojo, media naranja, baja amarillo, explotados en rojo vivo.
"""
import tkinter as tk
from typing import Dict, Optional

from ..inventario import Resumen
from . import tema

BLOQUES = (("CRITICAL", "Críticas"), ("HIGH", "Altas"), ("MEDIUM", "Medias"), ("LOW", "Bajas"))
ALTO = 52
HUECO = 4


class ResumenGravedad(tk.Canvas):
    def __init__(self, padre: tk.Misc):
        super().__init__(padre, height=ALTO, highlightthickness=0, background=tema.actual().fondo)
        self._equipos: Optional[Resumen] = None
        self._cuentas: Optional[Dict[str, int]] = None
        self.bind("<Configure>", lambda _e: self._dibujar())

    def mostrar(self, equipos: Optional[Resumen], cuentas: Optional[Dict[str, int]]) -> None:
        self._equipos, self._cuentas = equipos, cuentas
        self._dibujar()

    def _caja(self, x0: float, x1: float, texto: str, clave: str, numero: Optional[int] = None) -> None:
        """Caja con borde y texto del color de su clave. Con 0 casos, apagada (solo el borde tenue)."""
        p = tema.actual()
        fondo, color = p.bloques[clave]
        if numero == 0:
            fondo, color = p.bloques["espera"]
        if p.filas_coloreadas:
            self.create_rectangle(x0 + HUECO / 2, 1, x1 - HUECO / 2, ALTO - 1, fill=fondo, outline="")
        else:
            self.create_rectangle(x0 + HUECO / 2, 1, x1 - HUECO / 2, ALTO - 1, fill=fondo, outline=color, width=1)
        self.create_text((x0 + x1) / 2, ALTO / 2, text=texto, fill=color, justify="center",
                         width=max(1, x1 - x0 - 12), font="TkHeadingFont")

    def _dibujar(self) -> None:
        self.delete("all")
        ancho = max(self.winfo_width(), 1)
        p = tema.actual()
        if self._equipos is None:
            self.create_text(4, ALTO / 2, anchor="w", text="> sin escaneo todavía", fill=p.tenue, font="TkHeadingFont")
            return
        equipos = self._equipos
        corte = ancho * 0.24
        self._caja(0, corte, f"{equipos.contador}\n{equipos.abiertos} puertos abiertos", "equipos")
        cuentas = self._cuentas
        if cuentas is None:
            self._caja(corte, ancho, "> buscando los CVE de cada servicio…", "espera")
            return
        resto = ancho - corte
        x = corte
        for clave, nombre in BLOQUES:
            numero = cuentas.get(clave, 0)
            self._caja(x, x + resto * 0.17, f"{numero}\n{nombre}", clave, numero)
            x += resto * 0.17
        explotados, con_exploit, edb = cuentas.get("KEV", 0), cuentas.get("MSF", 0), cuentas.get("EDB", 0)
        self._caja(x, ancho, f"▲ {explotados} explotados (KEV)\n◆ {con_exploit} Metasploit · {edb} Exploit-DB", "KEV",
                   explotados + con_exploit + edb)
