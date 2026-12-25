"""Ventana principal de Vulnipedia: pestañas, menú, barra de estado y aviso de versión nueva."""
import sys
import tkinter as tk
from dataclasses import replace
from tkinter import messagebox, simpledialog, ttk
from threading import Thread
from typing import Dict, Optional, Tuple

from .. import __version__
from ..actualizador import Actualizador
from ..actualizar import URL_DESCARGA, comprobar_en_segundo_plano
from ..descarga_local import Informe as InformeDescarga, Paso
from ..modelos import Producto
from .. import ajustes as modulo_ajustes
from ..servicios import Servicios, ruta_ajustes
from .tema import TEMAS
from .estilos import abrir_enlace, preparar_tema
from .dialogo_base import DialogoBase, leer_indicador
from .pestana_buscar import PestanaBuscar
from .pestana_escanear import PestanaEscanear
from .pestana_hallazgos import PestanaHallazgos
from .pestana_wiki import PestanaWiki

INTERVALO_COLA_MS = 100
ACERCA_DE = (
    "Vulnipedia {version}\n\n"
    "Escribe un producto y su versión y te dice qué CVE le afectan, cuáles se están explotando "
    "y qué es cada tipo de fallo.\n\n"
    "Datos:\n"
    "• CVE y diccionario de productos: NVD (NIST)\n"
    "• Vulnerabilidades explotadas: catálogo KEV de la CISA\n"
    "• Tipos de vulnerabilidad: MITRE CWE (fichas en español propias)\n\n"
    "Este producto usa la API de NVD pero no está avalado ni certificado por NVD.\n\n"
    "Licencia MIT · github.com/BV-cs0/vulnipedia"
)


class VentanaPrincipal:
    def __init__(self, raiz: tk.Tk, servicios: Servicios):
        self.raiz = raiz
        self.servicios = servicios
        self._actualizador: Optional[Actualizador] = None
        self._dialogo_base: Optional[DialogoBase] = None
        raiz.title(f"Vulnipedia {__version__}")
        raiz.geometry("1100x700")
        raiz.minsize(900, 560)
        self._tema = modulo_ajustes.leer(ruta_ajustes()).tema
        preparar_tema(raiz, self._tema)
        self._construir_menu()
        self._construir_estado()
        self._pestanas = ttk.Notebook(raiz)
        self._pestanas.pack(fill="both", expand=True)
        self.escanear = PestanaEscanear(self._pestanas, servicios, self)
        self.buscar = PestanaBuscar(self._pestanas, servicios, self)
        self.wiki = PestanaWiki(self._pestanas, servicios.wiki)
        self.hallazgos = PestanaHallazgos(self._pestanas, servicios.hallazgos, servicios.wiki.nombre, self.estado)
        self._pestanas.add(self.escanear, text="  Escanear  ")
        self._pestanas.add(self.buscar, text="  Buscar  ")
        self._pestanas.add(self.wiki, text="  Wiki  ")
        self._pestanas.add(self.hallazgos, text="  Hallazgos  ")
        raiz.protocol("WM_DELETE_WINDOW", self.cerrar)
        self._atender_cola()
        if getattr(servicios.nvd, "modo", "auto") != "sin_conexion":     # sin conexión: nada sale a la red
            comprobar_en_segundo_plano(lambda v: servicios.avisar(lambda: self._version_nueva(v)))
        self._gestionar_actualizador()
        self.refrescar_nvd()

    def _construir_menu(self) -> None:
        menu = tk.Menu(self.raiz)
        ajustes = tk.Menu(menu, tearoff=False)
        ajustes.add_command(label="Clave de la API de NVD…", command=self._pedir_clave)
        ajustes.add_command(label="Base sin conexión…", command=self.abrir_base)
        temas = tk.Menu(ajustes, tearoff=False)
        self._tema_elegido = tk.StringVar(value=self._tema)
        for clave, nombre in TEMAS.items():
            temas.add_radiobutton(label=nombre, value=clave, variable=self._tema_elegido, command=self._cambiar_tema)
        ajustes.add_cascade(label="Aspecto", menu=temas)
        menu.add_cascade(label="Ajustes", menu=ajustes)
        ayuda = tk.Menu(menu, tearoff=False)
        ayuda.add_command(label="Pedir una clave gratuita de NVD",
                          command=lambda: abrir_enlace("https://nvd.nist.gov/developers/request-an-api-key"))
        ayuda.add_separator()
        ayuda.add_command(label="Acerca de Vulnipedia", command=self._acerca_de)
        menu.add_cascade(label="Ayuda", menu=ayuda)
        self.raiz.configure(menu=menu)

    def _construir_estado(self) -> None:
        barra = ttk.Frame(self.raiz, relief="sunken")
        barra.pack(side="bottom", fill="x")
        self._texto_estado = ttk.Label(barra, text="Listo.", style="Estado.TLabel")
        self._texto_estado.pack(side="left", fill="x", expand=True)
        self._indicador = ttk.Label(barra, text="NVD: …", style="Indicador.TLabel")
        self._indicador.pack(side="right")
        self._aviso_nvd = ttk.Label(barra, text="", style="AvisoNvd.TLabel")
        self._aviso_nvd.pack(side="right")
        self._aviso = ttk.Label(barra, text="", style="Aviso.TLabel", cursor="hand2")
        self._aviso.pack(side="right")
        self._aviso.bind("<Button-1>", lambda _e: abrir_enlace(URL_DESCARGA))

    def _atender_cola(self) -> None:
        try:
            self.servicios.atender(lambda e: self.estado(f"Error interno: {e}"))
        finally:
            self.raiz.after(INTERVALO_COLA_MS, self._atender_cola)

    def cerrar(self) -> None:
        """Al cerrar se paran nmap y las descargas de la base: no deben seguir sin que se vea."""
        try:
            self._parar_actualizador()
            if self._dialogo_base is not None and self._dialogo_base.winfo_exists():
                self._dialogo_base.cerrar(preguntar=False)
            self.escanear.cerrar()
        finally:
            self.raiz.destroy()

    # ---------- lo que piden las pestañas ----------

    def estado(self, mensaje: str) -> None:
        self._texto_estado.configure(text=mensaje)

    def ir_a_buscar(self) -> None:
        self._pestanas.select(self.buscar)

    def ver_en_buscar(self, producto: Producto, version: str) -> None:
        self._pestanas.select(self.buscar)
        self.buscar.buscar_desde_fuera(producto, version)

    def ir_a_wiki(self, cwe_id: str) -> None:
        self._pestanas.select(self.wiki)
        self.wiki.mostrar(cwe_id)

    def guardar_hallazgo(self, datos: Dict[str, str]) -> None:
        objetivo = simpledialog.askstring(
            "Guardar hallazgo", f"¿Dónde lo has encontrado? (web, IP, máquina del CTF…)\n{datos.get('cve', '')}",
            initialvalue=datos.get("objetivo", ""), parent=self.raiz)
        if objetivo is None:
            return
        self._pestanas.select(self.hallazgos)
        self.hallazgos.nuevo({**datos, "objetivo": objetivo.strip()})
        self.hallazgos.guardar()

    # ---------- base sin conexión ----------

    def abrir_base(self) -> None:
        if self._dialogo_base is not None and self._dialogo_base.winfo_exists():
            self._dialogo_base.lift()
            self._dialogo_base.focus_set()
            return
        self._dialogo_base = DialogoBase(self.raiz, self.servicios, self._base_cambiada, self._pausar_actualizador)

    def refrescar_nvd(self) -> None:
        """El indicador de la barra de estado. Mira la base, así que se lee en segundo plano."""
        nvd = self.servicios.nvd
        self.servicios.en_segundo_plano(lambda: leer_indicador(nvd), self._pintar_nvd, self._nvd_fallido)

    def _pintar_nvd(self, datos: Tuple[str, str]) -> None:
        texto, aviso = datos
        self._indicador.configure(text=texto)
        self._aviso_nvd.configure(text=aviso)

    def _nvd_fallido(self, error: Exception) -> None:
        self._indicador.configure(text="NVD: no se puede leer la base sin conexión")
        self._aviso_nvd.configure(text=str(error))

    def _base_cambiada(self) -> None:
        """Tras cambiar el modo, la casilla, descargar o borrar: indicador y actualización automática al día."""
        if self._dialogo_base is None or not self._dialogo_base.en_marcha:
            self._gestionar_actualizador()
        self.refrescar_nvd()

    def _pausar_actualizador(self) -> Optional[Thread]:
        """El diálogo espera a que se suelte el bloqueo fuera del hilo de Tk."""
        anterior, self._actualizador = self._actualizador, None
        return anterior.solicitar_parada() if anterior is not None else None

    def _actualizar_solo(self) -> bool:
        return modulo_ajustes.leer(ruta_ajustes()).actualizar_solo

    def _gestionar_actualizador(self) -> None:
        """Pone al día la base cada 2 horas si existe y el ajuste está activo; si no, lo para."""
        base = getattr(self.servicios, "base_local", None)
        if base is None or not base.ruta.is_file() or not self._actualizar_solo():
            self._parar_actualizador()
            return
        if self._actualizador is not None:
            return
        avisar = self.servicios.avisar
        self._actualizador = Actualizador(base, actualizar_solo=self._actualizar_solo,
                                          al_paso=lambda p: avisar(lambda: self._paso_automatico(p)),
                                          al_acabar=lambda i: avisar(lambda: self._fin_automatico(i)),
                                          al_fallar=lambda e: avisar(lambda: self._fallo_automatico(e)))
        self._actualizador.iniciar()

    def _parar_actualizador(self) -> None:
        if self._actualizador is not None:
            self._actualizador.parar()
            self._actualizador = None

    def _paso_automatico(self, paso: Paso) -> None:
        cuanto = f" {100 * paso.hecho // paso.total} %" if paso.total else "…"
        self._indicador.configure(text=f"NVD: actualizando la base{cuanto}")

    def _fin_automatico(self, informe: InformeDescarga) -> None:
        if informe.avisos:
            self.estado(" ".join(informe.avisos))
        self.refrescar_nvd()

    def _fallo_automatico(self, error: Exception) -> None:
        """Sin red, la base sigue como estaba: basta un aviso en la barra, sin ventanas de error."""
        self.estado(f"No se ha podido poner al día la base sin conexión: {error}")
        self.refrescar_nvd()

    # ---------- menús y avisos ----------

    def _cambiar_tema(self) -> None:
        nuevo = self._tema_elegido.get()
        try:
            actuales = modulo_ajustes.leer(ruta_ajustes())
            modulo_ajustes.guardar(ruta_ajustes(), replace(actuales, tema=nuevo))
        except OSError as e:
            messagebox.showerror("Vulnipedia", f"No se ha podido guardar el ajuste.\n{e}", parent=self.raiz)
            return
        messagebox.showinfo("Vulnipedia", f"Aspecto «{TEMAS[nuevo]}» guardado. Se verá al volver a abrir la app.",
                            parent=self.raiz)

    def _version_nueva(self, version: str) -> None:
        self._aviso.configure(text=f"Hay una versión nueva ({version}): descárgala aquí")

    def _pedir_clave(self) -> None:
        actual = "(ya hay una guardada)" if self.servicios.nvd.tiene_clave else "(ninguna)"
        clave = simpledialog.askstring(
            "Clave de la API de NVD",
            f"Con una clave gratuita, NVD responde unas 10 veces más rápido.\nClave actual: {actual}\n"
            "Déjala vacía para quitarla.", parent=self.raiz, show="•")
        if clave is None:
            return
        try:
            self.servicios.cambiar_clave_api(clave)
        except OSError as e:
            messagebox.showerror("Vulnipedia", f"No se ha podido guardar la clave: {e}", parent=self.raiz)
            return
        self.estado("Clave guardada." if clave.strip() else "Clave quitada.")

    def _acerca_de(self) -> None:
        messagebox.showinfo("Acerca de Vulnipedia", ACERCA_DE.format(version=__version__), parent=self.raiz)


def abrir(servicios: Optional[Servicios] = None) -> int:
    try:
        raiz = tk.Tk()
    except tk.TclError as e:
        print(f"No se puede abrir la ventana (¿hay escritorio gráfico?): {e}", file=sys.stderr)
        return 1
    try:
        VentanaPrincipal(raiz, servicios or Servicios.por_defecto())
    except Exception as e:       # noqa: BLE001 - se enseña el error en vez de cerrar sin decir nada
        messagebox.showerror("Vulnipedia", f"No se ha podido abrir la app: {e}", parent=raiz)
        raiz.destroy()
        return 1
    raiz.mainloop()
    return 0
