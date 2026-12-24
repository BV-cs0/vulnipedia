"""Lo que pasa en la pestaña Escanear desde que se lanza nmap o WhatWeb hasta que hay un informe que enseñar.

nmap → (si la casilla está marcada y hay webs) WhatWeb sobre esas webs → informe con las tecnologías colgadas
de su puerto. Con una URL en «Objetivo», solo WhatWeb.
"""
from pathlib import Path
from tkinter import messagebox
from typing import List, Tuple

from .. import whatweb
from ..nmap_xml import Informe, leer_archivo

MAX_LINEAS_SALIDA = 5000


class FlujoEscaneo:
    """Mezcla para PestanaEscanear: usa su barra, su texto de salida, `_lanzar`, `_mostrar` y `_liberar`."""

    def _empieza_nmap(self, orden: List[str]) -> None:
        self._abrir.state(["disabled"])
        self._exportar.state(["disabled"])
        self._comparar.state(["disabled"])
        self._fichas.select(1)
        self._salida.configure(state="normal")
        if not self._encadenado:                 # WhatWeb tras nmap: su salida va debajo de la de nmap
            self._salida.delete("1.0", "end")
        else:
            self._salida.insert("end", "\n")
        self._salida.insert("end", "$ " + " ".join(orden) + "\n", "codigo")
        self._salida.configure(state="disabled")

    def _linea_nmap(self, linea: str) -> None:
        self._salida.configure(state="normal")
        self._salida.insert("end", linea + "\n")
        sobran = int(self._salida.index("end-1c").split(".")[0]) - MAX_LINEAS_SALIDA
        if sobran > 0:
            self._salida.delete("1.0", f"{sobran + 1}.0")
        self._salida.configure(state="disabled")
        self._salida.see("end")

    def _termina_nmap(self, codigo: int, xml: Path, cancelado: bool) -> None:
        self._liberar()
        if cancelado:
            self.ventana.estado("Escaneo cancelado.")
            return
        if codigo != 0 and (not xml.exists() or xml.stat().st_size == 0):
            self._error_de_nmap(codigo)
            return
        # Con error, nmap puede dejar un XML a medias: si no se puede leer, lo que importa es su mensaje.
        al_fallar = (lambda _e: self._error_de_nmap(codigo)) if codigo != 0 else self._fallo
        self._lanzar(lambda: leer_archivo(xml), lambda datos: self._tras_nmap(xml, datos),
                     "Leyendo el resultado de nmap…", al_fallar)

    def _error_de_nmap(self, codigo: int) -> None:
        self._liberar()
        self._barra.ocupado(f"nmap ha fallado (código {codigo}).", 0)
        ultimas = self._salida.get("end-12l", "end").strip()
        messagebox.showerror("Vulnipedia", f"nmap ha fallado (código {codigo}).\n\n{ultimas}", parent=self)

    def _tras_nmap(self, xml: Path, informe: Informe) -> None:
        urls = whatweb.urls_de_informe(informe)
        if not (urls and self._barra.quiere_whatweb()):
            self._mostrar(xml, informe, True)
            return
        self._liberar()
        self._encadenado = True
        try:
            self._barra.lanzar_whatweb(urls, xml, lambda c, ruta, canc, _u: self._termina_web(xml, informe, c,
                                                                                             ruta, canc))
        finally:
            self._encadenado = False
        if not self._barra.en_marcha:               # no se pudo lanzar: se enseña lo de nmap
            self._mostrar(xml, informe, True)

    def _termina_web(self, xml: Path, informe: Informe, codigo: int, ruta: Path, cancelado: bool) -> None:
        """WhatWeb tras nmap. Si falla o se cancela, se enseña lo de nmap con lo que WhatWeb haya alcanzado."""
        self._liberar()
        if cancelado or codigo != 0:
            self.ventana.estado("WhatWeb se ha cancelado." if cancelado else
                                f"WhatWeb ha fallado (código {codigo}): se enseña lo de nmap.")

        def unir() -> Informe:
            if not ruta.is_file() or ruta.stat().st_size == 0:
                return informe
            return whatweb.unir(informe, whatweb.leer_json(ruta)[1])

        self._lanzar(unir, lambda datos: self._mostrar(xml, datos, True), "Leyendo el resultado de WhatWeb…",
                     lambda _e: self._mostrar(xml, informe, True))

    def _termina_solo_web(self, codigo: int, ruta: Path, cancelado: bool, urls: Tuple[str, ...]) -> None:
        self._liberar()
        vacio = not ruta.is_file() or ruta.stat().st_size == 0
        if cancelado and vacio:
            self.ventana.estado("Análisis de la web cancelado.")
            return
        if codigo != 0 and vacio:
            self._barra.ocupado(f"WhatWeb ha fallado (código {codigo}).", 0)
            ultimas = self._salida.get("end-12l", "end").strip()
            messagebox.showerror("Vulnipedia", f"WhatWeb ha fallado (código {codigo}).\n\n{ultimas}", parent=self)
            return
        fecha = whatweb._fecha_de(ruta)

        def leer() -> Informe:
            respondidas, tecnologias = whatweb.leer_json(ruta) if not vacio else ([], [])
            return whatweb.informe_solo_web(urls, tecnologias, fecha, respondidas)

        self._lanzar(leer, lambda datos: self._mostrar(ruta, datos, True), "Leyendo el resultado de WhatWeb…")
