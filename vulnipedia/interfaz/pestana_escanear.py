"""Pestaña «Escanear»: lanza nmap (y WhatWeb) o abre un escaneo, y enseña los CVE por equipo, puerto y web."""
import sqlite3
import tkinter as tk
from itertools import islice
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Callable, Dict, Iterator, List, Optional, Protocol, Tuple

from .. import analisis, inventario, whatweb
from ..analisis import AnalisisServicio
from ..filtro import Resultado
from ..modelos import Producto
from ..nmap_xml import Host, Informe, Puerto
from ..servicios import Servicios
from .detalle import URL_NVD, pintar_detalle
from . import tema
from .estilos import MARGEN, EscritorTexto, abrir_enlace, gravedad_es, texto_en_pestana as _texto
from .lanzador import BarraEscaneo
from ..riesgo import Riesgo, evaluar
from .ficha_servicio import pintar_ficha
from .flujo_escaneo import FlujoEscaneo
from .orden_escaneo import OrdenEscaneo
from .comparar_vista import ComparacionEscaneos, con_revisiones, guardar, pintar_vacio, preparar_colores_cambios
from .riesgo_vista import (FiltroRiesgo, aplicar_filtro, pintar_recomendaciones, preparar_colores,
                           recomendaciones, vaciar_arbol)
from .resumen_gravedad import ResumenGravedad
from .filas_cve import COLUMNAS, etiquetas_fila, insertar_cves, texto_fila, pedir_nota, pintar_revision, preparar_etiquetas, valores_servicio
from ..revisiones import Clave, Revision

LOTE = 200
Fila = Tuple[Host, Optional[Puerto], Optional[Resultado]]


class Ventana(Protocol):
    def estado(self, mensaje: str) -> None: ...
    def ir_a_buscar(self) -> None: ...
    def ir_a_wiki(self, cwe_id: str) -> None: ...
    def ver_en_buscar(self, producto: Producto, version: str) -> None: ...
    def guardar_hallazgo(self, datos: Dict[str, str]) -> None: ...


def _contar_abiertos(equipo: Host) -> str:
    cuantos = sum(p.estado == "open" and not inventario.es_tecnologia(p) for p in equipo.puertos)
    return "1 puerto abierto" if cuantos == 1 else f"{cuantos} puertos abiertos"


def _producto_y_version(p: Puerto) -> str:
    return " ".join(x for x in (p.producto, p.version) if x) or "Sin identificar"


class PestanaEscanear(FlujoEscaneo, ComparacionEscaneos, OrdenEscaneo, ttk.Frame):
    _columnas_orden = COLUMNAS

    def __init__(self, padre: tk.Misc, servicios: Servicios, ventana: Ventana):
        super().__init__(padre, padding=MARGEN)
        self.servicios = servicios
        self.ventana = ventana
        self._informe: Optional[Informe] = None
        self._ruta: Optional[Path] = None
        self._filas: Dict[str, Fila] = {}
        self._iid_servicio: Dict[Tuple[str, int, str], str] = {}
        self._analisis: inventario.Analisis = {}
        self._riesgos: Dict[str, Riesgo] = {}          # fila del puerto → su riesgo
        self._posiciones: Dict[str, Tuple[str, int]] = {}   # fila del puerto → (equipo, posición), para el filtro
        self._revisiones: Dict[Clave, Revision] = {}   # (equipo, puerto, protocolo, CVE) → tu revisión
        self._original: Dict[str, int] = {}            # fila → sitio en el que se insertó, para ordenar
        self._encadenado = False           # WhatWeb justo después de nmap
        self._tanda = 0                    # cambia con cada informe: los análisis de uno anterior se ignoran
        self._parar = False
        self._construir()

    # ---------- construcción ----------

    def _construir(self) -> None:
        self._barra = BarraEscaneo(self, self.servicios, self._linea_nmap, self._empieza_nmap, self._termina_nmap,
                                   al_elegir_historial=self._abrir_ruta, al_terminar_web=self._termina_solo_web)
        self._barra.pack(fill="x")
        self._abrir = ttk.Button(self._barra.acciones, text="Abrir escaneo…", command=self.abrir)
        self._abrir.pack(side="left")
        self._exportar = ttk.Button(self._barra.acciones, text="Exportar informe…", command=self.exportar,
                                    state="disabled")
        self._exportar.pack(side="left", padx=(4, 0))
        self._comparar = ttk.Button(self._barra.acciones, text="Comparar con…", command=self.comparar_con,
                                    state="disabled")
        self._comparar.pack(side="left", padx=(4, 0))
        self._resumen = ResumenGravedad(self)
        self._resumen.pack(fill="x", pady=(MARGEN, 0))
        aviso = ttk.Label(self, text=inventario.AVISO, style="Tenue.TLabel")
        aviso.pack(fill="x", pady=(4, MARGEN))
        aviso.bind("<Configure>", lambda e: aviso.configure(wraplength=max(1, e.width - 4)))
        self._filtro = FiltroRiesgo(self, lambda _nivel: self._filtrar())
        self._filtro.pack(fill="x", pady=(0, MARGEN))
        panel = ttk.PanedWindow(self, orient="vertical")
        panel.pack(fill="both", expand=True)
        panel.add(self._construir_arbol(panel), weight=3)
        self._fichas = ttk.Notebook(panel)
        panel.add(self._fichas, weight=2)
        self._detalle = _texto(self._fichas, "Detalle")
        self._salida = _texto(self._fichas, "Salida de nmap")
        self._consejos = _texto(self._fichas, "Recomendaciones")
        self._cambios = _texto(self._fichas, "Cambios")
        preparar_colores_cambios(self._cambios)
        pintar_vacio(self._cambios)
        preparar_colores(self._consejos)
        preparar_colores(self._detalle)
        pintar_recomendaciones(self._consejos, [])
        with EscritorTexto(self._detalle) as t:
            t.escribir("Escanear con nmap y ver sus CVE\n", "titulo")
            t.escribir("Escribe una IP, una red (192.168.1.0/24) o un nombre de equipo, elige un perfil o escribe "
                       "tus propias opciones de nmap y pulsa «Escanear». También puedes abrir un XML (-oX).\n")
            t.escribir("Con «Analizar también las webs», WhatWeb mira qué hay dentro de cada web (WordPress, PHP, "
                       "jQuery…). Escribe una URL (http://…) para analizar solo esa web, sin nmap.\n")
            t.escribir("Para cada servicio con versión, Vulnipedia busca sus CVE en NVD y marca los explotados.")

    def _construir_arbol(self, padre: tk.Misc) -> ttk.Frame:
        marco = ttk.Frame(padre)
        self._arbol = ttk.Treeview(marco, columns=[c for c, _, _ in COLUMNAS[1:]], height=8,
                                   show="tree headings", selectmode="browse")
        for nombre, titulo, ancho in COLUMNAS:
            self._arbol.heading(nombre, text=titulo, anchor="w", command=lambda n=nombre: self._ordenar(n))
            self._arbol.column(nombre, width=ancho, minwidth=50, stretch=nombre in ("#0", "version"))
        p = tema.actual()
        self._arbol.tag_configure("equipo", background=p.bloques["equipos"][0], foreground=p.acento)
        self._arbol.tag_configure("otro", foreground=p.tenue)
        tema.colorear_gravedad(self._arbol)
        preparar_etiquetas(self._arbol)
        barra = ttk.Scrollbar(marco, orient="vertical", command=self._arbol.yview)
        self._arbol.configure(yscrollcommand=barra.set)
        barra.pack(side="right", fill="y")
        self._arbol.pack(fill="both", expand=True)
        self._arbol.bind("<<TreeviewSelect>>", lambda _e: self._seleccionado())
        self._arbol.bind("<Double-1>", lambda _e: self._doble_clic())
        return marco

    # ---------- abrir y exportar ----------

    def _lanzar(self, tarea: Callable, al_acabar: Callable, fase: str,
                al_fallar: Optional[Callable[[Exception], None]] = None) -> None:
        self._abrir.state(["disabled"])
        self._exportar.state(["disabled"])
        self._comparar.state(["disabled"])
        self._barra.bloquear(True)
        self._barra.ocupado(fase)
        self.servicios.en_segundo_plano(tarea, al_acabar, al_fallar or self._fallo)

    def _liberar(self) -> None:
        """Vuelve a dejar abrir y exportar, salvo mientras nmap está escaneando."""
        self._barra.bloquear(False)
        libre = not self._barra.en_marcha
        self._abrir.state(["!disabled"] if libre else ["disabled"])
        listo = ["!disabled"] if libre and self._informe is not None else ["disabled"]
        self._exportar.state(listo)
        self._comparar.state(listo)

    def _fallo(self, error: Exception) -> None:
        self._liberar()
        self._barra.ocupado("No se ha podido procesar el archivo.", 0)
        messagebox.showerror("Vulnipedia", f"No se ha podido procesar el archivo.\n{error}", parent=self)

    def abrir(self) -> None:
        ruta = filedialog.askopenfilename(parent=self, title="Abrir un escaneo",
                                          filetypes=(("Escaneo de nmap o de WhatWeb", ("*.xml", "*.web.json")),
                                                     ("Todos los archivos", "*")))
        if ruta:
            self._abrir_ruta(Path(ruta))

    def _abrir_ruta(self, archivo: Path) -> None:
        if self._barra.en_marcha or self._barra._bloqueada:
            self.ventana.estado("Espera a que termine lo que está en marcha…")
            return
        self._lanzar(lambda: whatweb.leer_escaneo(archivo), lambda datos: self._mostrar(archivo, datos),
                     "Leyendo el escaneo…")

    def exportar(self) -> None:
        informe, origen = self._informe, self._ruta
        hechos = con_revisiones(self._analisis, self._revisiones)
        if informe is None or origen is None:
            return
        ruta = filedialog.asksaveasfilename(
            parent=self, title="Exportar informe", defaultextension=".md", initialfile=origen.stem + ".md",
            filetypes=(("Markdown", "*.md"), ("HTML (se puede imprimir a PDF)", "*.html"), ("CSV", "*.csv"),
                       ("JSON", "*.json")))
        if not ruta:
            return

        def guardado(_resultado: None) -> None:
            self._liberar()
            self._barra.ocupado("Informe guardado.", 100)
            self.ventana.estado(f"Informe guardado en {ruta}")

        nombre_cwe = self.servicios.wiki.nombre
        self._lanzar(lambda: guardar(informe, origen, Path(ruta), hechos, nombre_cwe), guardado,
                     "Guardando el informe…")

    # ---------- equipos y puertos ----------

    def _mostrar(self, ruta: Path, informe: Informe, desde_escaneo: bool = False) -> None:
        self._ruta, self._informe = ruta, informe
        self._tanda += 1                  # los análisis del informe anterior ya no pintan nada
        self._barra.trabajo_cancelable(None)
        vaciar_arbol(self._arbol, self._posiciones)
        self._analisis, self._riesgos, self._posiciones, self._original = {}, {}, {}, {}
        self._quitar_orden()
        pintar_recomendaciones(self._consejos, [])
        pintar_vacio(self._cambios)
        datos = inventario.resumen(informe)
        self._resumen.mostrar(datos, None)
        self._filas.clear()
        self._iid_servicio.clear()
        self._revisiones = self.servicios.revisiones_de(h.direccion for h in informe.hosts)
        with EscritorTexto(self._detalle) as t:
            t.escribir(datos.contador + "\n", "titulo")
            t.escribir(f"{ruta.name} · {informe.inicio or 'sin fecha'}\n", "subtitulo")
            t.escribir((informe.orden or "") + "\n", "codigo")
            t.escribir(informe.resumen or "")
        if not desde_escaneo:                       # tras un escaneo se deja la salida real de nmap
            self._salida_de_informe(ruta, informe)
        self._fichas.select(0)
        self._rellenar(self._insertar(informe), self._tanda)

    def _salida_de_informe(self, ruta: Path, informe: Informe) -> None:
        with EscritorTexto(self._salida) as t:
            t.escribir(f"{ruta.name}\n", "titulo")
            t.escribir(f"{informe.inicio or 'Sin fecha'}\n", "subtitulo")
            t.escribir("Orden de nmap\n", "seccion")
            t.escribir((informe.orden or "Sin datos") + "\n", "codigo")
            t.escribir("Resumen del XML\n", "seccion")
            t.escribir(informe.resumen or "Sin resumen")

    def _insertar(self, informe: Informe) -> Iterator[None]:
        for equipo in informe.hosts:
            if equipo.estado != "up":
                continue
            padre = self._arbol.insert("", "end", text=inventario.titulo_equipo(equipo), open=True,
                                       values=("", "", _contar_abiertos(equipo)), tags=("equipo",))
            self._filas[padre] = (equipo, None, None)
            self._recordar_sitio(padre)
            yield
            for p in inventario.puertos_ordenados(equipo):
                abierto = p.estado == "open"
                valores = ("", p.servicio or "—", _producto_y_version(p), inventario.estado_puerto(p),
                           analisis.BUSCANDO if abierto else "", "", "", "", "", "")
                fila = self._arbol.insert(padre, "end", text=inventario.nombre_puerto(p), values=valores,
                                          tags=() if abierto else ("otro",))
                self._filas[fila] = (equipo, p, None)
                self._recordar_sitio(fila)
                self._iid_servicio[inventario.clave_servicio(equipo, p)] = fila
                self._posiciones[fila] = (padre, len(self._posiciones))
                aplicar_filtro(self._arbol, fila, None, self._posiciones, self._filtro.valor.get())
                yield

    def _rellenar(self, filas: Iterator[None], tanda: int) -> None:
        """Cede el control a la ventana entre lotes de filas de un informe largo."""
        if tanda != self._tanda:
            return                                    # ya se está enseñando otro informe
        if len(list(islice(filas, LOTE))) == LOTE:
            self.after(1, self._rellenar, filas, tanda)
            return
        self._liberar()
        self._reordenar()                             # filas llegadas tras pulsar una cabecera
        if self._filas and not self._arbol.selection():
            primera = next(iter(self._filas))
            self._arbol.selection_set(primera)
            self._arbol.focus(primera)
        if self._informe is not None and analisis.servicios_abiertos(self._informe):
            self._analizar(self._informe)
        else:
            self._resumen.mostrar(inventario.resumen(self._informe), analisis.resumen([]))
            self._barra.ocupado("Ningún puerto abierto: no hay servicios en los que buscar CVE.", 100)

    # ---------- CVE de cada servicio ----------

    def _analizar(self, informe: Informe) -> None:
        tanda = self._tanda
        self._parar = False
        avisar = self.servicios.avisar

        def tarea() -> Tuple[List[AnalisisServicio], str]:
            return analisis.analizar(
                informe, self.servicios.nvd, self.servicios.marcar_kev, backports=self.servicios.marcar_backports,
                progreso=lambda m: avisar(lambda: self._progreso(tanda, m)),
                cancelado=lambda: self._parar or tanda != self._tanda,
                al_servicio=lambda a: avisar(lambda: self._servicio_listo(tanda, a)))

        self._barra.trabajo_cancelable(self._detener)
        self._barra.ocupado("Buscando los CVE de cada servicio en NVD…")
        self.servicios.en_segundo_plano(tarea, lambda r: self._analisis_listo(tanda, r),
                                        lambda e: self._analisis_fallido(tanda, e))

    def cerrar(self) -> None:
        self._parar = True
        self._barra.cerrar()

    def _detener(self) -> None:
        self._parar = True

    def _progreso(self, tanda: int, mensaje: str) -> None:
        if tanda == self._tanda:
            self._barra.ocupado(mensaje)

    def _servicio_listo(self, tanda: int, a: AnalisisServicio) -> None:
        iid = self._iid_servicio.get((a.host, a.puerto.numero, a.puerto.protocolo))
        if tanda != self._tanda or iid is None:
            return
        self._analisis[(a.host, a.puerto.numero, a.puerto.protocolo)] = a
        for columna, valor in valores_servicio(a).items():
            self._arbol.set(iid, columna, valor)
        self._arbol.item(iid, tags=(a.peor_gravedad,) if a.peor_gravedad else ())   # plegado: se abre al pulsar
        self._riesgos[iid] = evaluar(a)
        self._arbol.set(iid, "riesgo", self._riesgos[iid].nivel.upper())
        equipo = self._filas[iid][0]
        for hija, r in insertar_cves(self._arbol, iid, a, self.servicios.wiki.nombre, self._revisiones):
            self._filas[hija] = (equipo, a.puerto, r)
            self._recordar_sitio(hija)
        self._resumen.mostrar(inventario.resumen(self._informe), analisis.resumen(list(self._analisis.values())))
        aplicar_filtro(self._arbol, iid, self._riesgos.get(iid), self._posiciones, self._filtro.valor.get())
        self._reordenar(iid)
        if self._arbol.selection() == (iid,):
            self._seleccionado()

    def _analisis_listo(self, tanda: int, resultado: Tuple[List[AnalisisServicio], str]) -> None:
        if tanda != self._tanda:
            return
        self._barra.trabajo_cancelable(None)
        hechos, aviso_kev = resultado
        cuentas = analisis.resumen(hechos)
        total = sum(v for k, v in cuentas.items() if k not in ("KEV", "MSF", "EDB"))
        parado = " (búsqueda cancelada: faltan servicios)" if self._parar else ""
        self._barra.ocupado(f"{total} CVE en {len(hechos)} servicios · {cuentas['KEV']} explotados · "
                            f"{cuentas['MSF']} con exploit en Metasploit · {cuentas['EDB']} en Exploit-DB{parado}. "
                            f"{aviso_kev}".strip(), 100)
        self._marcar_sin_buscar()

    def _marcar_sin_buscar(self) -> None:
        for iid in self._iid_servicio.values():
            if self._arbol.set(iid, "cve") == analisis.BUSCANDO:
                self._arbol.set(iid, "cve", "sin buscar")
        self._resumen.mostrar(inventario.resumen(self._informe), analisis.resumen(list(self._analisis.values())))
        pintar_recomendaciones(self._consejos, recomendaciones(self._filas, self._riesgos, self._informe.hosts))

    def _filtrar(self) -> None:
        for iid in self._posiciones:
            aplicar_filtro(self._arbol, iid, self._riesgos.get(iid), self._posiciones, self._filtro.valor.get())
        self._reordenar_equipos()
        if not self._arbol.selection():          # la fila elegida se ha ocultado: su ficha ya no vale
            pintar_recomendaciones(self._detalle, [])

    def _analisis_fallido(self, tanda: int, error: Exception) -> None:
        if tanda == self._tanda:
            self._barra.trabajo_cancelable(None)
            self._barra.ocupado(f"No se han podido buscar los CVE: {error}", 0)
            self._marcar_sin_buscar()

    # ---------- fichas ----------

    def _seleccionado(self) -> None:
        seleccion = self._arbol.selection()
        if not seleccion or seleccion[0] not in self._filas:
            return
        equipo, puerto, resultado = self._filas[seleccion[0]]
        self._fichas.select(0)
        if resultado is not None and puerto is not None:
            clave = (equipo.direccion, puerto.numero, puerto.protocolo, resultado.cve.id)
            pintar_detalle(self._detalle, resultado, self.servicios, self.ventana.ir_a_wiki,
                           lambda r: self._guardar(equipo, puerto, r),
                           lambda t: pintar_revision(t, self._revisiones.get(clave),
                                                     lambda e: self._revisar(seleccion[0], clave, estado=e),
                                                     lambda: self._revisar(seleccion[0], clave, nota=True)))
            return
        with EscritorTexto(self._detalle) as t:
            t.escribir(inventario.titulo_equipo(equipo) + "\n", "titulo")
            if puerto is None:
                t.escribir(f"{_contar_abiertos(equipo)} · {len(equipo.puertos)} en el XML\n", "subtitulo")
                if equipo.puertos:
                    t.escribir("Selecciona un puerto para ver el servicio, su versión y sus CVE.")
                return
            pintar_ficha(t, equipo, puerto, self._analisis.get(inventario.clave_servicio(equipo, puerto)),
                         self.ventana, self._riesgos.get(seleccion[0]))

    def _revisar(self, iid: str, clave: Clave, estado: Optional[str] = None, nota: bool = False) -> None:
        """Cambia el estado o la nota de un CVE en un puerto, lo guarda y repinta su fila y su ficha."""
        if self.servicios.revisiones is None:
            messagebox.showerror("Vulnipedia", "La base de revisiones no se ha podido abrir.", parent=self)
            return
        actual = self._revisiones.get(clave)
        texto = actual.nota if actual else ""
        if nota:
            nuevo = pedir_nota(self, texto)
            if nuevo is None:
                return
            texto = nuevo
        try:
            guardada = self.servicios.revisiones.guardar(*clave, estado if estado is not None else
                                                         (actual.estado if actual else ""), texto)
        except (ValueError, OSError, sqlite3.Error) as e:
            messagebox.showerror("Vulnipedia", f"No se ha podido guardar la revisión: {e}", parent=self)
            return
        self._revisiones = {k: v for k, v in self._revisiones.items() if k != clave}
        if guardada is not None:
            self._revisiones[clave] = guardada
        resultado = self._filas[iid][2]
        self._arbol.item(iid, text=texto_fila(resultado.cve, guardada),
                         tags=etiquetas_fila(resultado, guardada, bool(resultado.cve.backport)))
        self._seleccionado()

    def _guardar(self, equipo: Host, puerto: Puerto, r: Resultado) -> None:
        cve = r.cve
        self.ventana.guardar_hallazgo({
            "objetivo": inventario.destino(equipo, puerto), "producto": puerto.producto,
            "version": puerto.version, "cve": cve.id, "cwe": cve.cwes[0] if cve.cwes else "",
            "gravedad": gravedad_es(cve.gravedad)})

    def _doble_clic(self) -> None:
        seleccion = self._arbol.selection()
        fila = self._filas.get(seleccion[0]) if seleccion else None
        if fila is not None and fila[2] is not None:
            abrir_enlace(URL_NVD.format(fila[2].cve.id))
