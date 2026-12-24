"""Barra de la pestaña Escanear: lanza nmap (y después WhatWeb sobre las webs), con opciones propias e historial."""
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk
from typing import Callable, List, Optional, Sequence, Tuple

from .. import nmap, whatweb
from ..servicios import Servicios
from .estilos import MARGEN

INSTALAR = ("nmap no está instalado. En Linux: «sudo apt install nmap» (Debian, Ubuntu, Kali), "
            "«sudo dnf install nmap» (Fedora) o «sudo pacman -S nmap» (Arch). En Windows, desde nmap.org. "
            "Mientras tanto puedes abrir un XML de nmap.")
AlTerminar = Callable[[int, Path, bool], None]       # (código de salida, XML o JSON, cancelado)
AlTerminarWeb = Callable[[int, Path, bool, Tuple[str, ...]], None]     # … y las URL analizadas


def _borrar_si_vacio(ruta: Path) -> None:
    try:
        if ruta.exists() and ruta.stat().st_size == 0:
            ruta.unlink()
    except OSError:
        pass                          # solo es limpieza: un archivo vacío de más no importa


class BarraEscaneo(ttk.Frame):
    def __init__(self, padre: tk.Misc, servicios: Servicios, al_linea: Callable[[str], None],
                 al_empezar: Callable[[List[str]], None], al_terminar: AlTerminar,
                 ejecutable: Optional[Sequence[str]] = None,
                 al_elegir_historial: Optional[Callable[[Path], None]] = None,
                 al_terminar_web: Optional[AlTerminarWeb] = None,
                 ejecutable_web: Optional[Sequence[str]] = None):
        super().__init__(padre)
        self.servicios = servicios
        self._al_linea, self._al_empezar, self._al_terminar = al_linea, al_empezar, al_terminar
        self._al_elegir_historial = al_elegir_historial
        encontrado = nmap.localizar_nmap()
        self.ejecutable: Optional[List[str]] = list(ejecutable) if ejecutable else ([encontrado] if encontrado else None)
        de_whatweb = whatweb.localizar_whatweb()
        self.ejecutable_web: Optional[List[str]] = (list(ejecutable_web) if ejecutable_web
                                                    else ([de_whatweb] if de_whatweb else None))
        self._al_terminar_web = al_terminar_web
        self.escaneo: Optional[nmap.Escaneo] = None              # nmap o WhatWeb en marcha
        self._cancelar_otro: Optional[Callable[[], None]] = None     # p. ej. la búsqueda de CVE en marcha
        self._bloqueada = False            # la pestaña está leyendo o pintando un XML
        self._historial: List[Path] = []
        self._cancelacion_pedida = False
        self._construir()
        self.refrescar_historial()
        self._actualizar_botones()

    def _construir(self) -> None:
        """Rejilla de cuatro filas con las etiquetas alineadas en la primera columna."""
        rejilla = ttk.Frame(self)
        rejilla.pack(fill="x")
        rejilla.columnconfigure(1, weight=1)
        self._fila_objetivo(rejilla)
        self._fila_opciones(rejilla)
        self._fila_whatweb(rejilla)
        self._fila_historial(rejilla)
        abajo = ttk.Frame(self)
        abajo.pack(fill="x", pady=(MARGEN, 0))
        self._barra = ttk.Progressbar(abajo, mode="determinate", maximum=100, length=220)
        self._barra.pack(side="left")
        self.fase = ttk.Label(abajo, text="" if self.ejecutable else INSTALAR, wraplength=760)
        self.fase.pack(side="left", padx=(MARGEN, 0), fill="x", expand=True)

    def _etiqueta(self, rejilla: ttk.Frame, fila: int, texto: str) -> None:
        ttk.Label(rejilla, text=texto).grid(row=fila, column=0, sticky="w", padx=(0, MARGEN), pady=3)

    def _fila_objetivo(self, rejilla: ttk.Frame) -> None:
        self._etiqueta(rejilla, 0, "Objetivo:")
        self.objetivo = tk.StringVar()
        entrada = ttk.Entry(rejilla, textvariable=self.objetivo)
        entrada.grid(row=0, column=1, sticky="ew", pady=3)
        entrada.bind("<Return>", lambda _e: self.escanear())
        botones = ttk.Frame(rejilla)
        botones.grid(row=0, column=2, sticky="e", padx=(MARGEN, 0))
        self._boton = ttk.Button(botones, text="> Escanear", command=self.escanear, style="Primario.TButton",
                                 width=14)
        self._boton.pack(side="left")
        self._cancelar = ttk.Button(botones, text="Cancelar", command=self.cancelar, width=14)
        self._cancelar.pack(side="left", padx=(4, 0))

    def _fila_opciones(self, rejilla: ttk.Frame) -> None:
        self._etiqueta(rejilla, 1, "Perfil:")
        linea = ttk.Frame(rejilla)
        linea.grid(row=1, column=1, columnspan=2, sticky="ew", pady=3)
        self.perfil = ttk.Combobox(linea, values=[*nmap.PERFILES, nmap.PERSONALIZADO], state="readonly", width=30)
        self.perfil.current(0)
        self.perfil.pack(side="left")
        self.perfil.bind("<<ComboboxSelected>>", lambda _e: self._perfil_elegido())
        ttk.Label(linea, text="Opciones de nmap:").pack(side="left", padx=(MARGEN * 2, MARGEN))
        self.opciones = tk.StringVar(value=nmap.PERFILES[self.perfil.get()])
        entrada = ttk.Entry(linea, textvariable=self.opciones)
        entrada.pack(side="left", fill="x", expand=True)
        self.opciones.trace_add("write", lambda *_a: self._opciones_editadas())   # también al pegar
        entrada.bind("<Return>", lambda _e: self.escanear())

    def _fila_whatweb(self, rejilla: ttk.Frame) -> None:
        self._etiqueta(rejilla, 2, "Webs:")
        linea = ttk.Frame(rejilla)
        linea.grid(row=2, column=1, columnspan=2, sticky="ew", pady=3)
        self.usar_whatweb = tk.BooleanVar(value=bool(self.ejecutable_web))
        casilla = ttk.Checkbutton(linea, text="Analizar también las webs con WhatWeb", variable=self.usar_whatweb)
        casilla.pack(side="left")
        if not self.ejecutable_web:
            casilla.state(["disabled"])
            ttk.Label(linea, text=whatweb.INSTALAR, style="Tenue.TLabel").pack(side="left", padx=(MARGEN, 0))
            self.opciones_web = tk.StringVar()
            return
        ttk.Label(linea, text="Opciones de WhatWeb:").pack(side="left", padx=(MARGEN * 2, MARGEN))
        self.opciones_web = tk.StringVar()
        entrada = ttk.Entry(linea, textvariable=self.opciones_web)
        entrada.pack(side="left", fill="x", expand=True)
        entrada.bind("<Return>", lambda _e: self.escanear())
        ttk.Label(linea, text="(por defecto -a 1: una petición por web)", style="Tenue.TLabel").pack(
            side="left", padx=(MARGEN, 0))

    def _fila_historial(self, rejilla: ttk.Frame) -> None:
        self._etiqueta(rejilla, 3, "Historial:")
        self.historial = ttk.Combobox(rejilla, state="readonly")
        self.historial.grid(row=3, column=1, sticky="ew", pady=3)
        self.historial.bind("<<ComboboxSelected>>", lambda _e: self._historial_elegido())
        self.acciones = ttk.Frame(rejilla)          # la pestaña pone aquí «Abrir XML…» y «Exportar informe…»
        self.acciones.grid(row=3, column=2, sticky="e", padx=(MARGEN, 0))

    def _perfil_elegido(self) -> None:
        if self.perfil.get() in nmap.PERFILES:
            self.opciones.set(nmap.PERFILES[self.perfil.get()])

    def _opciones_editadas(self) -> None:
        """Si lo escrito ya no es un perfil, el perfil pasa a «Personalizado»."""
        escrito = " ".join(self.opciones.get().split())
        nombre = next((n for n, o in nmap.PERFILES.items() if o == escrito), nmap.PERSONALIZADO)
        self.perfil.set(nombre)

    def refrescar_historial(self) -> None:
        self._historial = nmap.escaneos_guardados()
        self.historial.configure(values=[nmap.nombre_de_escaneo(r) for r in self._historial])
        self.historial.set("Escaneos anteriores…" if self._historial else "Todavía no hay escaneos guardados")

    def _historial_elegido(self) -> None:
        indice = self.historial.current()
        if 0 <= indice < len(self._historial) and self._al_elegir_historial is not None:
            self._al_elegir_historial(self._historial[indice])
        self.historial.set("Escaneos anteriores…")      # la lista es para abrir, no un estado

    @property
    def en_marcha(self) -> bool:
        """Desde que se lanza nmap hasta que la ventana atiende su final (no solo mientras vive el proceso)."""
        return self.escaneo is not None

    def _actualizar_botones(self) -> None:
        cancelable = self.en_marcha or self._cancelar_otro is not None
        listo = bool(self.ejecutable or self.ejecutable_web) and not cancelable and not self._bloqueada
        self._boton.state(["!disabled"] if listo else ["disabled"])
        self._cancelar.state(["!disabled"] if cancelable else ["disabled"])

    def bloquear(self, bloqueada: bool) -> None:
        self._bloqueada = bloqueada
        self._actualizar_botones()

    def trabajo_cancelable(self, cancelar: Optional[Callable[[], None]]) -> None:
        """Mientras haya otro trabajo en marcha, «Cancelar» lo para y «Escanear» espera."""
        self._cancelar_otro = cancelar
        self._actualizar_botones()
        if cancelar is None:
            self._barra.stop()
            self._barra.configure(mode="determinate", value=100)

    def escanear(self) -> None:
        if self.en_marcha or self._cancelar_otro is not None or self._bloqueada:
            return
        if whatweb.es_url(self.objetivo.get()):
            self._solo_web()
            return
        if not self.ejecutable:
            messagebox.showerror("Vulnipedia", INSTALAR, parent=self)
            return
        try:
            objetivos = nmap.validar_objetivos(self.objetivo.get())
            opciones = nmap.leer_opciones(self.opciones.get())
            if self.quiere_whatweb():
                whatweb.leer_opciones(self.opciones_web.get())       # que un error salga antes de escanear
            salida = nmap.ruta_nueva_xml()
        except (ValueError, OSError) as e:
            messagebox.showerror("Vulnipedia", str(e), parent=self)
            return
        orden = nmap.construir_orden(self.ejecutable, objetivos, opciones, salida)
        aviso = "" if nmap.detecta_versiones(opciones) else " (sin -sV nmap no saca versiones: no habrá CVE)"
        self._lanzar(orden, salida, f"Escaneando {', '.join(objetivos)}…{aviso}", "nmap", self._al_terminar)

    def quiere_whatweb(self) -> bool:
        return bool(self.ejecutable_web) and self.usar_whatweb.get()

    def _solo_web(self) -> None:
        """Con una URL en «Objetivo» no hace falta nmap: WhatWeb analiza esa web directamente."""
        if not self.ejecutable_web:
            messagebox.showerror("Vulnipedia", "Para analizar una URL hace falta WhatWeb («sudo apt install "
                                 "whatweb»). Sin él, escribe la IP o el nombre del equipo para usar nmap.",
                                 parent=self)
            return
        try:
            urls = whatweb.validar_urls(self.objetivo.get())
        except ValueError as e:
            messagebox.showerror("Vulnipedia", str(e), parent=self)
            return
        al_terminar = self._al_terminar_web or (lambda *_a: None)
        self.lanzar_whatweb(urls, None, al_terminar)

    def lanzar_whatweb(self, urls: Sequence[str], xml: Optional[Path], al_terminar: AlTerminarWeb) -> None:
        """WhatWeb sobre `urls`. Con `xml` (tras nmap) el resultado va a su lado; sin él, es un análisis nuevo."""
        if not self.ejecutable_web or self.en_marcha:
            return
        try:
            opciones = whatweb.leer_opciones(self.opciones_web.get())
            salida = whatweb.ruta_web_de(xml) if xml else nmap.ruta_nueva_xml(extension=whatweb.EXTENSION)
            if xml:
                salida.touch(mode=0o600, exist_ok=False)
        except (ValueError, OSError) as e:
            messagebox.showerror("Vulnipedia", str(e), parent=self)
            return
        orden = whatweb.construir_orden(self.ejecutable_web, urls, opciones, salida)
        texto = "1 web" if len(urls) == 1 else f"{len(urls)} webs"
        self._lanzar(orden, salida, f"Analizando {texto} con WhatWeb…", "WhatWeb",
                     lambda codigo, ruta, cancelado: al_terminar(codigo, ruta, cancelado, tuple(urls)))

    def _lanzar(self, orden: List[str], salida: Path, fase: str, programa: str, al_terminar: AlTerminar) -> None:
        try:
            self.escaneo = nmap.Escaneo(orden, self._linea_desde_hilo, lambda codigo: self.servicios.avisar(
                lambda: self._fin(codigo, salida, programa, al_terminar)))
        except OSError as e:
            _borrar_si_vacio(salida)
            messagebox.showerror("Vulnipedia", f"No se ha podido lanzar {programa}.\n{e}", parent=self)
            return
        self._al_empezar(orden)
        self._barra.configure(mode="indeterminate")
        self._barra.start(15)
        self.fase.configure(text=fase)
        self._programa = programa
        self._actualizar_botones()

    def _linea_desde_hilo(self, linea: str) -> None:
        self.servicios.avisar(lambda: self._linea(linea))

    def _linea(self, linea: str) -> None:
        self._al_linea(linea)
        # Solo nmap da porcentajes; una web podría tener un título que lo imite.
        progreso = nmap.progreso_de_linea(linea) if getattr(self, "_programa", "") == "nmap" else None
        if progreso:
            fase, porcentaje = progreso
            self._barra.stop()
            self._barra.configure(mode="determinate", value=porcentaje)
            self.fase.configure(text=f"{fase}: {porcentaje:.0f} %")

    def _fin(self, codigo: int, salida: Path, programa: str, al_terminar: AlTerminar) -> None:
        # «Cancelar» justo cuando el proceso ya había salido también cuenta (así no arranca WhatWeb tras nmap).
        cancelado = bool(self.escaneo and self.escaneo.cancelado) or self._cancelacion_pedida
        self.escaneo, self._cancelacion_pedida = None, False
        if cancelado or codigo != 0:
            _borrar_si_vacio(salida)
        self.refrescar_historial()
        self._barra.stop()
        self._barra.configure(mode="determinate", value=0 if cancelado else 100)
        self.fase.configure(text="Cancelado." if cancelado else f"{programa} ha terminado.")
        self._actualizar_botones()
        al_terminar(codigo, salida, cancelado)

    def cancelar(self) -> None:
        if self.escaneo is not None:
            self.fase.configure(text="Cancelando…")
            self._cancelacion_pedida = True
            self.escaneo.cancelar()
        elif self._cancelar_otro is not None:
            self.fase.configure(text="Cancelando…")
            self._cancelar_otro()

    def cerrar(self) -> None:
        """Al cerrar la ventana: que nmap o WhatWeb no sigan sin que nadie lo vea."""
        if self.escaneo is not None:
            self.escaneo.cancelar()
        if self._cancelar_otro is not None:
            self._cancelar_otro()

    def ocupado(self, mensaje: str, valor: Optional[float] = None) -> None:
        """Para la fase de buscar CVE: la misma barra, con otro texto."""
        self.fase.configure(text=mensaje)
        if valor is None:
            self._barra.configure(mode="indeterminate")
            self._barra.start(15)
        else:
            self._barra.stop()
            self._barra.configure(mode="determinate", value=valor)
