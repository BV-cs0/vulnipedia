"""Ajustes → «Base sin conexión…»: estado de la copia local de NVD, descargarla o borrarla, y el modo de consulta.

Leer el estado, descargar y borrar van en segundo plano (`Servicios.en_segundo_plano`); el progreso llega por
la cola de la ventana (`Servicios.avisar`), porque tkinter solo se toca desde el hilo principal.
"""
import tkinter as tk
from dataclasses import replace
from threading import Thread
from tkinter import messagebox, ttk
from typing import Any, Callable, Optional, Tuple

from .. import ajustes as modulo_ajustes
from .. import descarga_local
from ..auditoria import aviso_de, fecha_local
from ..base_local import EstadoBase
from ..servicios import ruta_ajustes
from .estilos import MARGEN

MODOS_ES = (("auto", "Automático: sin conexión si la base está descargada; si no, en línea"),
            ("sin_conexion", "Siempre sin conexión (nada sale a internet)"),
            ("en_linea", "Siempre en línea (API de NVD)"))
ESTADOS_ES = {"vacia": "vacía", "a_medias": "a medias: pulsa «Actualizar ahora» para terminarla",
              "completa": "completa"}
EXPLICACION = ("Una copia de NVD en tu equipo: con ella, Buscar y Escanear funcionan sin internet y sin esperar "
               "a la API. Se pone al día con el fichero de cambios que NVD publica cada 2 horas.")
AVISO_PRIMERA = ("La primera descarga son unos 340 MB y la base ocupará alrededor de 1 GB en disco "
                 "(solo los CVE ya son unos 790 MB). Puede tardar un buen rato; mientras tanto puedes seguir "
                 "usando la app.\n\n¿Descargarla ahora?")
PISTA_PRIMERA = "Primera descarga: unos 340 MB, y alrededor de 1 GB en disco."
FILAS_ESTADO = (("estado", "Estado:"), ("cves", "CVE:"), ("productos", "Productos:"), ("epss", "EPSS:"),
                ("actualizada", "Última actualización:"), ("tamano", "Tamaño en disco:"))


def numero(valor: int) -> str:
    return f"{valor:,}".replace(",", ".")


def tamano(bytes_: int) -> str:
    if bytes_ >= 1 << 30:
        return f"{bytes_ / (1 << 30):.1f} GB".replace(".", ",")
    return f"{bytes_ / (1 << 20):.0f} MB"


def texto_indicador(usa_local: bool, estado: Optional[EstadoBase]) -> str:
    """Lo que se ve a la derecha de la barra de estado."""
    if not usa_local:
        return "NVD: en línea"
    if estado is None or not estado.existe or estado.cves == 0:
        return "NVD: sin conexión · base sin descargar"
    fecha = fecha_local(estado.actualizada, "%d/%m %H:%M")
    return f"NVD: sin conexión · al día {fecha}" if fecha else "NVD: sin conexión"


def leer_indicador(nvd: Any) -> Tuple[str, str]:
    """(texto, aviso) del indicador. Lee la base: llamarla en segundo plano."""
    usa_local = getattr(nvd, "usa_local", False) is True
    local = getattr(nvd, "local", None)
    estado = local.estado() if usa_local and local is not None else None
    return texto_indicador(usa_local, estado), aviso_de(nvd)


def textos_estado(estado: EstadoBase) -> dict:
    if not estado.existe:
        return {"estado": "no descargada", "cves": "—", "productos": "—", "epss": "—", "actualizada": "nunca",
                "tamano": "—"}
    return {"estado": ESTADOS_ES.get(estado.estado, estado.estado), "cves": numero(estado.cves),
            "productos": numero(estado.productos), "epss": numero(estado.epss),
            "actualizada": fecha_local(estado.actualizada) or "nunca", "tamano": tamano(estado.tamano_bytes)}


def resumen_informe(informe: descarga_local.Informe) -> str:
    hecho = (f"Base al día: {numero(informe.cves_nuevos)} CVE nuevos, {numero(informe.cves_borrados)} "
             f"borrados, {informe.ficheros} ficheros importados.")
    return " ".join((hecho, *informe.avisos))


class DialogoBase(tk.Toplevel):
    def __init__(self, padre: tk.Misc, servicios: Any, al_cambiar: Callable[[], None],
                 parar_actualizador: Callable[[], Optional[Thread]]) -> None:
        super().__init__(padre)
        self.servicios = servicios
        self._al_cambiar = al_cambiar
        self._parar_actualizador = parar_actualizador
        self._estado: Optional[EstadoBase] = None
        self._en_marcha = False          # descargando o borrando
        self._descargando = False
        self._cancelado = False
        self._cerrado = False
        self.title("Base sin conexión")
        self.transient(padre.winfo_toplevel())
        self.resizable(False, False)
        self.protocol("WM_DELETE_WINDOW", self.cerrar)
        self._construir()
        self.refrescar()

    @property
    def base(self) -> Any:
        return getattr(self.servicios, "base_local", None)

    # ---------- construcción ----------

    def _construir(self) -> None:
        marco = ttk.Frame(self, padding=MARGEN * 1.5)
        marco.pack(fill="both", expand=True)
        ttk.Label(marco, text="Base sin conexión", style="Titulo.TLabel").pack(anchor="w")
        ttk.Label(marco, text=EXPLICACION, style="Tenue.TLabel", wraplength=520,
                  justify="left").pack(anchor="w", pady=(2, MARGEN))
        self._construir_estado(marco)
        self._construir_modo(marco)
        self._construir_progreso(marco)
        self._construir_botones(marco)

    def _construir_estado(self, padre: ttk.Frame) -> None:
        rejilla = ttk.Frame(padre)
        rejilla.pack(fill="x", pady=(0, MARGEN))
        self._valores = {}
        for fila, (clave, titulo) in enumerate(FILAS_ESTADO):
            ttk.Label(rejilla, text=titulo, style="Tenue.TLabel").grid(row=fila, column=0, sticky="w",
                                                                         padx=(0, MARGEN), pady=1)
            self._valores[clave] = ttk.Label(rejilla, text="…")
            self._valores[clave].grid(row=fila, column=1, sticky="w", pady=1)

    def _construir_modo(self, padre: ttk.Frame) -> None:
        ttk.Label(padre, text="Modo de consulta", style="Titulo.TLabel").pack(anchor="w", pady=(MARGEN // 2, 2))
        self.modo = tk.StringVar(value=getattr(self.servicios.nvd, "modo", "en_linea"))
        for valor, texto in MODOS_ES:
            ttk.Radiobutton(padre, text=texto, value=valor, variable=self.modo,
                            command=self._cambiar_modo).pack(anchor="w", pady=1)
        self.actualizar_solo = tk.BooleanVar(value=modulo_ajustes.leer(ruta_ajustes()).actualizar_solo)
        ttk.Checkbutton(padre, text="Actualizar sola cada 2 horas (mientras la app está abierta)",
                        variable=self.actualizar_solo, command=self._cambiar_actualizar_solo
                        ).pack(anchor="w", pady=(MARGEN // 2, 0))

    def _construir_progreso(self, padre: ttk.Frame) -> None:
        self._barra = ttk.Progressbar(padre, mode="determinate", maximum=100)
        self._barra.pack(fill="x", pady=(MARGEN, 2))
        self.paso = ttk.Label(padre, text="", style="Tenue.TLabel", wraplength=520, justify="left")
        self.paso.pack(anchor="w", fill="x")

    def _construir_botones(self, padre: ttk.Frame) -> None:
        botones = ttk.Frame(padre)
        botones.pack(fill="x", pady=(MARGEN, 0))
        self.borrar = ttk.Button(botones, text="Borrar base", command=self._borrar)
        self.borrar.pack(side="left")
        ttk.Button(botones, text="Cerrar", command=self.cerrar).pack(side="right")
        self.cancelar = ttk.Button(botones, text="Cancelar", command=self._cancelar, state="disabled")
        self.cancelar.pack(side="right", padx=(0, 4))
        self.descargar = ttk.Button(botones, text="Descargar", style="Primario.TButton", command=self._descargar)
        self.descargar.pack(side="right", padx=(0, 4))

    # ---------- estado ----------

    def refrescar(self) -> None:
        if self.base is None:
            self._pintar_estado(EstadoBase(False, "vacia", 0, 0, 0, "", 0))
            return
        self.servicios.en_segundo_plano(self.base.estado, self._pintar_estado, self._estado_fallido)

    def _pintar_estado(self, estado: EstadoBase) -> None:
        if self._cerrado:
            return
        self._estado = estado
        for clave, texto in textos_estado(estado).items():
            self._valores[clave].configure(text=texto)
        self.descargar.configure(text="Actualizar ahora" if estado.existe and estado.estado != "vacia"
                                 else "Descargar")
        if estado.cves == 0 and not self._en_marcha and not self.paso.cget("text"):
            self.paso.configure(text=PISTA_PRIMERA)
        self._botones()

    def _estado_fallido(self, error: Exception) -> None:
        if not self._cerrado:
            self._valores["estado"].configure(text=f"no se puede leer: {error}")
            self._botones()

    def _botones(self) -> None:
        sin_base = self.base is None
        self.descargar.state(["disabled"] if self._en_marcha or sin_base else ["!disabled"])
        self.cancelar.state(["!disabled"] if self._descargando and not self._cancelado else ["disabled"])
        existe = bool(self._estado and self._estado.existe)
        self.borrar.state(["!disabled"] if existe and not self._en_marcha else ["disabled"])

    @property
    def en_marcha(self) -> bool:
        return self._en_marcha

    def _tras_parada(self, tarea: Callable[[], Any]) -> Callable[[], Any]:
        hilo = self._parar_actualizador()

        def ejecutar() -> Any:
            if hilo is not None:
                hilo.join()
            return tarea()

        return ejecutar

    # ---------- descargar ----------

    def _descargar(self) -> None:
        primera = self._estado is None or self._estado.cves == 0
        if primera and not messagebox.askokcancel("Descargar la base sin conexión", AVISO_PRIMERA, parent=self):
            return
        self._en_marcha, self._descargando, self._cancelado = True, True, False
        self._botones()
        self._paso(descarga_local.Paso("Preparando la descarga…"))
        avisar, base = self.servicios.avisar, self.base

        def descargar() -> descarga_local.Informe:
            return descarga_local.actualizar(base, progreso=lambda p: avisar(lambda: self._paso(p)),
                                             cancelado=lambda: self._cancelado)

        self.servicios.en_segundo_plano(self._tras_parada(descargar), self._descarga_lista, self._descarga_fallida)

    def _paso(self, paso: descarga_local.Paso) -> None:
        if self._cerrado:
            return
        self.paso.configure(text=paso.texto, style="Tenue.TLabel")
        if paso.total:
            self._barra.stop()
            self._barra.configure(mode="determinate", value=min(100.0, 100.0 * paso.hecho / paso.total))
        elif str(self._barra.cget("mode")) != "indeterminate":
            self._barra.configure(mode="indeterminate")
            self._barra.start(15)

    def _terminar(self, texto: str, valor: float, aviso: bool) -> None:
        self._en_marcha = self._descargando = False
        self._al_cambiar()
        if self._cerrado:
            return
        self._barra.stop()
        self._barra.configure(mode="determinate", value=valor)
        self.paso.configure(text=texto, style="Advertencia.TLabel" if aviso else "Tenue.TLabel")
        self.refrescar()

    def _descarga_lista(self, informe: descarga_local.Informe) -> None:
        self._terminar(resumen_informe(informe), 100, bool(informe.avisos))

    def _descarga_fallida(self, error: Exception) -> None:
        texto = "Descarga cancelada: la base sigue como estaba." if self._cancelado else str(error)
        self._terminar(texto, 0, not self._cancelado)

    def _cancelar(self) -> None:
        self._cancelado = True
        self.cancelar.state(["disabled"])
        self.paso.configure(text="Cancelando…")

    # ---------- borrar, modo y actualización automática ----------

    def _borrar(self) -> None:
        cuantos = numero(self._estado.cves) if self._estado else "0"
        if not messagebox.askyesno("Borrar la base sin conexión",
                                   f"¿Borrar la base sin conexión ({cuantos} CVE)? Podrás volver a descargarla.",
                                   icon="warning", parent=self):
            return
        self._en_marcha = True
        self._botones()
        self.servicios.en_segundo_plano(self._tras_parada(self.base.borrar),
                                        lambda _r: self._terminar("Base borrada.", 0, False),
                                        lambda e: self._terminar(f"No se ha podido borrar: {e}", 0, True))

    def _cambiar_modo(self) -> None:
        anterior = getattr(self.servicios.nvd, "modo", "en_linea")
        try:
            self.servicios.cambiar_modo(self.modo.get())
        except (OSError, ValueError) as e:
            self.modo.set(anterior)
            messagebox.showerror("Vulnipedia", f"No se ha podido cambiar el modo: {e}", parent=self)
            return
        self._al_cambiar()

    def _cambiar_actualizar_solo(self) -> None:
        try:
            actuales = modulo_ajustes.leer(ruta_ajustes())
            modulo_ajustes.guardar(ruta_ajustes(), replace(actuales, actualizar_solo=self.actualizar_solo.get()))
        except OSError as e:
            self.actualizar_solo.set(not self.actualizar_solo.get())
            messagebox.showerror("Vulnipedia", f"No se ha podido guardar el ajuste.\n{e}", parent=self)
            return
        self._al_cambiar()

    def cerrar(self, preguntar: bool = True) -> None:
        if self._descargando and not self._cancelado:
            if preguntar and not messagebox.askyesno(
                    "Base sin conexión", "La descarga sigue en marcha. ¿Cancelarla y cerrar?", parent=self):
                return
            self._cancelado = True
        self._cerrado = True
        self._barra.stop()
        self.destroy()
