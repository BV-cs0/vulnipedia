"""Pestaña «Buscar»: producto + versión → los CVE que le afectan."""
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Callable, Dict, List, Optional, Protocol, Tuple

from .filas_cve import texto_epss, texto_msf
from ..cpe import Cpe, producto_de_texto
from ..filtro import Resultado
from ..interpretar import (interpretar, limpiar, opciones_de_version, separar_version, sugerencias,
                           texto_version)
from ..modelos import Cve, Producto, Rama
from ..nvd import BusquedaProductos, es_id_cve
from ..servicios import Busqueda, Servicios
from ..versiones import clave
from .detalle import pintar_detalle
from .estilos import MARGEN, gravedad_es, preparar_texto
from .tema import colorear_gravedad

TODOS = "Todos los tipos"
CONSULTA_DIRECTA = "Consulta directa"
COLUMNAS = (("kev", "KEV", 44), ("msf", "MSF", 44), ("edb", "EDB", 44), ("epss", "EPSS", 58), ("cvss", "CVSS", 52), ("gravedad", "Gravedad", 80), ("cve", "CVE", 140),
            ("tipo", "Tipo", 220), ("afecta", "Versiones afectadas", 190), ("publicado", "Publicado", 92),
            ("resumen", "Resumen", 440))


class Ventana(Protocol):
    def estado(self, mensaje: str) -> None: ...
    def ir_a_wiki(self, cwe_id: str) -> None: ...
    def guardar_hallazgo(self, datos: Dict[str, str]) -> None: ...


class PestanaBuscar(ttk.Frame):
    def __init__(self, padre: tk.Misc, servicios: Servicios, ventana: Ventana):
        super().__init__(padre, padding=MARGEN)
        self.servicios = servicios
        self.ventana = ventana
        self._productos: List[Producto] = []
        self._producto: Optional[Producto] = None
        self._versiones: List[Cpe] = []
        self._busqueda: Optional[Busqueda] = None
        self._resultados: List[Resultado] = []
        self._ocupado = False
        self._orden = ("", False)
        self._construir()

    # ---------- construcción ----------

    def _construir(self) -> None:
        self._construir_controles()
        self._resumen = ttk.Label(self, text="Escribe un producto y su versión (por ejemplo «Drupal 8» o «Drupal 8.5.0») "
                                  "y pulsa «Buscar producto».",
                                  style="Titulo.TLabel")
        self._resumen.pack(fill="x", pady=(MARGEN, 4))
        panel = ttk.PanedWindow(self, orient="vertical")
        panel.pack(fill="both", expand=True)
        panel.add(self._construir_tabla(panel), weight=3)
        panel.add(self._construir_detalle(panel), weight=2)

    def _construir_controles(self) -> None:
        caja = ttk.Frame(self)
        caja.pack(fill="x")
        caja.columnconfigure(1, weight=1)
        self._texto_producto = tk.StringVar()
        ttk.Label(caja, text="Producto:").grid(row=0, column=0, sticky="w")
        entrada = ttk.Entry(caja, textvariable=self._texto_producto)
        entrada.grid(row=0, column=1, sticky="ew", padx=MARGEN)
        entrada.bind("<Return>", lambda _e: self.buscar_producto())
        self._boton_producto = ttk.Button(caja, text="Buscar producto", command=self.buscar_producto)
        self._boton_producto.grid(row=0, column=2, sticky="ew")
        self._combo_producto = ttk.Combobox(caja, state="readonly", width=48)
        self._combo_producto.grid(row=0, column=3, sticky="ew", padx=(MARGEN, 0))
        self._combo_producto.bind("<<ComboboxSelected>>", lambda _e: self._producto_elegido())

        self._texto_version = tk.StringVar()
        ttk.Label(caja, text="Versión:").grid(row=1, column=0, sticky="w", pady=(MARGEN, 0))
        self._combo_version = ttk.Combobox(caja, textvariable=self._texto_version)
        self._combo_version.grid(row=1, column=1, sticky="ew", padx=MARGEN, pady=(MARGEN, 0))
        self._combo_version.bind("<KeyRelease>", lambda _e: self._filtrar_versiones())
        self._combo_version.bind("<Return>", lambda _e: self.buscar_cves())
        self._boton_cves = ttk.Button(caja, text="Buscar CVE", command=self.buscar_cves)
        self._boton_cves.grid(row=1, column=2, sticky="ew", pady=(MARGEN, 0))
        ttk.Button(caja, text="Actualizar datos", command=lambda: self.buscar_cves(refrescar=True)).grid(
            row=1, column=3, sticky="w", padx=(MARGEN, 0), pady=(MARGEN, 0))
        self._construir_filtros(caja)

    def _construir_filtros(self, caja: ttk.Frame) -> None:
        fila = ttk.Frame(caja)
        fila.grid(row=2, column=0, columnspan=4, sticky="ew", pady=(MARGEN, 0))
        ttk.Label(fila, text="Tipo:").pack(side="left")
        self._combo_tipo = ttk.Combobox(fila, state="readonly", width=44, values=(TODOS,))
        self._combo_tipo.set(TODOS)
        self._combo_tipo.pack(side="left", padx=MARGEN)
        self._combo_tipo.bind("<<ComboboxSelected>>", lambda _e: self._pintar_tabla())
        self._solo_kev = tk.BooleanVar(value=False)
        self._dudosos = tk.BooleanVar(value=False)
        ttk.Checkbutton(fila, text="Solo explotadas (KEV)", variable=self._solo_kev,
                        command=self._pintar_tabla).pack(side="left", padx=MARGEN)
        ttk.Checkbutton(fila, text="Mostrar dudosos", variable=self._dudosos,
                        command=self._pintar_tabla).pack(side="left", padx=MARGEN)
        self._texto_cve = tk.StringVar()
        ttk.Button(fila, text="Ir a CVE", command=self.ir_a_cve).pack(side="right")
        entrada = ttk.Entry(fila, textvariable=self._texto_cve, width=18)
        entrada.pack(side="right", padx=MARGEN)
        entrada.bind("<Return>", lambda _e: self.ir_a_cve())
        ttk.Label(fila, text="CVE:").pack(side="right")

    def _construir_tabla(self, padre: tk.Misc) -> ttk.Frame:
        marco = ttk.Frame(padre)
        self._tabla = ttk.Treeview(marco, columns=[c for c, _, _ in COLUMNAS], show="headings",
                                   selectmode="browse")
        for nombre, titulo, ancho in COLUMNAS:
            self._tabla.heading(nombre, text=titulo, command=lambda n=nombre: self._ordenar(n))
            self._tabla.column(nombre, width=ancho, minwidth=40, stretch=(nombre == "resumen"),
                               anchor="center" if nombre in ("kev", "msf", "edb", "epss", "cvss") else "w")
        colorear_gravedad(self._tabla)
        barra = ttk.Scrollbar(marco, orient="vertical", command=self._tabla.yview)
        self._tabla.configure(yscrollcommand=barra.set)
        self._tabla.pack(side="left", fill="both", expand=True)
        barra.pack(side="right", fill="y")
        self._tabla.bind("<<TreeviewSelect>>", lambda _e: self._mostrar_seleccionado())
        return marco

    def _construir_detalle(self, padre: tk.Misc) -> ttk.Frame:
        marco = ttk.Frame(padre)
        self._detalle = tk.Text(marco, height=12)
        barra = ttk.Scrollbar(marco, orient="vertical", command=self._detalle.yview)
        self._detalle.configure(yscrollcommand=barra.set)
        self._detalle.pack(side="left", fill="both", expand=True)
        barra.pack(side="right", fill="y")
        preparar_texto(self._detalle)
        return marco

    # ---------- tareas en segundo plano ----------

    def _lanzar(self, tarea: Callable, al_acabar: Callable, mensaje: str) -> bool:
        """Lanza la tarea si no hay otra en marcha. Devuelve si la ha lanzado."""
        if self._ocupado:
            self.ventana.estado("Espera a que termine la consulta en marcha…")
            return False
        self._ocupado = True
        for control in (self._boton_producto, self._boton_cves, self._combo_producto):
            control.state(["disabled"])
        self.ventana.estado(mensaje)

        def fin(resultado: object) -> None:
            self._liberar()
            al_acabar(resultado)

        def fallo(error: Exception) -> None:
            self._liberar()
            self.ventana.estado(f"Error: {error}")
            messagebox.showerror("Vulnipedia", str(error), parent=self)

        self.servicios.en_segundo_plano(tarea, fin, fallo)
        return True

    def _liberar(self) -> None:
        self._ocupado = False
        self._boton_producto.state(["!disabled"])
        self._boton_cves.state(["!disabled"])
        self._combo_producto.state(["!disabled", "readonly"])

    def _progreso(self, mensaje: str) -> None:
        """Lo llaman los hilos: el mensaje se pasa a la ventana por la cola."""
        self.servicios.avisar(lambda: self.ventana.estado(mensaje))

    # ---------- producto ----------

    def buscar_producto(self) -> None:
        texto = self._texto_producto.get().strip()
        if not texto:
            self.ventana.estado("Escribe primero el nombre de un producto.")
            return
        if self._ocupado:
            self.ventana.estado("Espera a que termine la consulta en marcha…")
            return
        busqueda, version = separar_version(texto)
        if version:
            self._texto_version.set(version)     # «drupal 8» → Versión: 8, y al cargar se busca sola
        elif self._busqueda is not None:
            self._texto_version.set("")          # la versión de la búsqueda anterior no vale para otro producto
        directo = producto_de_texto(busqueda)
        if directo is not None:
            self._mostrar_productos(BusquedaProductos((Producto(directo, directo.producto, 0),), 1, 1))
            return
        self._lanzar(lambda: self.servicios.nvd.buscar_productos(busqueda, progreso=self._progreso),
                     self._mostrar_productos, f"Buscando «{busqueda}»…")

    def buscar_desde_fuera(self, producto: Producto, version: str) -> None:
        """Desde Escanear («Ver en Buscar»): pone producto y versión y lanza la búsqueda sola."""
        if self._ocupado:
            self.ventana.estado("Espera a que termine la consulta en marcha…")
            return
        self._texto_producto.set(f"{producto.cpe.fabricante}:{producto.cpe.producto}")
        self._texto_version.set(version)
        self._mostrar_productos(BusquedaProductos((producto,), 1, 1))

    def _mostrar_productos(self, busqueda: BusquedaProductos) -> None:
        productos = list(busqueda.productos)
        self._productos = productos
        if not productos:
            self._combo_producto.configure(values=())
            self._combo_producto.set("")
            self.ventana.estado("NVD no tiene ningún producto con ese nombre. Prueba con otra palabra.")
            return
        textos = [f"{p.titulo} — {p.cpe.fabricante}:{p.cpe.producto}" + (f" ({p.entradas})" if p.entradas else "")
                  for p in productos]
        self._combo_producto.configure(values=textos)
        self._combo_producto.current(0)
        recorte = (f" NVD tiene {busqueda.total} coincidencias y solo se han leído {busqueda.leidas}: si no ves "
                   "el tuyo, escribe algo más concreto o «fabricante:producto»." if busqueda.recortada else "")
        self.ventana.estado(f"{len(productos)} productos encontrados. Elige el tuyo en la lista.{recorte}")
        self._producto_elegido()

    def _producto_elegido(self) -> None:
        indice = self._combo_producto.current()
        if indice < 0 or indice >= len(self._productos):
            return
        producto = self._productos[indice]
        lanzada = self._lanzar(lambda: self.servicios.nvd.versiones(producto.cpe, progreso=self._progreso),
                               lambda versiones: self._mostrar_versiones(producto, versiones),
                               f"Descargando las versiones de {producto.titulo}…")
        if lanzada:
            self._producto = producto           # solo cambia si de verdad se van a pedir sus versiones
            self._versiones = []
            self._filtrar_versiones()

    def _mostrar_versiones(self, producto: Producto, versiones: List[Cpe]) -> None:
        if producto != self._producto:
            return                              # llegan tarde: ya se ha elegido otro producto
        self._versiones = [v for v in versiones if v.clave_producto == producto.cpe.clave_producto]
        self._filtrar_versiones()
        escrita = self._texto_version.get().strip()
        if escrita and interpretar(escrita, self._versiones, producto) is not None:
            self.buscar_cves()                  # ya hay versión: no hace falta pulsar «Buscar CVE»
            return
        self.ventana.estado(f"{producto.titulo}: {len(self._versiones)} versiones en NVD. Escribe la tuya "
                            "(8.5.0) o una rama (8.x) y pulsa «Buscar CVE».")

    def _filtrar_versiones(self) -> None:
        opciones = opciones_de_version(self._versiones, self._texto_version.get(), self._producto)
        self._combo_version.configure(values=opciones)

    # ---------- CVE ----------

    def buscar_cves(self, refrescar: bool = False) -> None:
        if self._producto is None:
            self.ventana.estado("Busca y elige primero un producto.")
            return
        texto = self._texto_version.get().strip()
        objetivo = interpretar(texto, self._versiones, self._producto)
        if objetivo is None:
            self._version_desconocida(limpiar(texto, self._producto))
            return
        producto = self._producto.titulo
        version = objetivo.texto if isinstance(objetivo, Rama) else texto_version(objetivo)
        self._lanzar(lambda: self.servicios.buscar_cves(objetivo, producto, version, refrescar, self._progreso),
                     self._mostrar_busqueda, f"Buscando los CVE de {producto} {version}…")

    def _version_desconocida(self, texto: str) -> None:
        if not texto:
            self.ventana.estado("Escribe o elige una versión (por ejemplo 8.5.0) o una rama (por ejemplo 8.x).")
            return
        pista = ", ".join(sugerencias(texto, self._versiones))
        self.ventana.estado(f"La versión «{texto}» no está en el diccionario de NVD."
                            + (f" Prueba con: {pista}." if pista else ""))

    def _mostrar_busqueda(self, busqueda: Busqueda) -> None:
        self._busqueda = busqueda
        tipos = sorted({cwe for cve in busqueda.cves for cwe in cve.cwes}, key=lambda c: clave(c))
        nombres = [f"{c} · {self.servicios.wiki.nombre(c)}".rstrip(" ·") for c in tipos]
        self._combo_tipo.configure(values=(TODOS, *nombres))
        self._combo_tipo.set(TODOS)
        self._pintar_tabla()
        mensaje = busqueda.aviso_kev or "Listo."
        self.ventana.estado(mensaje)

    def ir_a_cve(self) -> None:
        texto = self._texto_cve.get().strip().upper()
        if not es_id_cve(texto):
            self.ventana.estado("Escribe un identificador como CVE-2018-7600.")
            return
        self._lanzar(lambda: self.servicios.buscar_cve(texto), self._mostrar_cve_suelto, f"Buscando {texto}…")

    def _mostrar_cve_suelto(self, encontrado: Tuple[Optional[Cve], str]) -> None:
        cve, aviso = encontrado
        if cve is None:
            self.ventana.estado("NVD no tiene ese CVE.")
            return
        self._busqueda = None
        self._resultados = [Resultado(cve, CONSULTA_DIRECTA, "")]
        self._resumen.configure(text=f"{cve.id}" + (" · explotado (KEV)" if cve.kev else ""))
        self._rellenar(self._resultados)
        self._tabla.selection_set(cve.id)
        self.ventana.estado(aviso or "Listo.")

    # ---------- tabla y detalle ----------

    def _cwe_elegido(self) -> Optional[str]:
        valor = self._combo_tipo.get()
        return None if not valor or valor == TODOS else valor.split(" ")[0]

    def _pintar_tabla(self) -> None:
        if self._busqueda is None:
            return
        self._resultados = self._busqueda.resultados(self._dudosos.get(), self._solo_kev.get(), self._cwe_elegido())
        todos = self._busqueda.resultados(self._dudosos.get())
        explotados = sum(1 for r in todos if r.cve.kev)
        sujeto = (f"alguna versión de {self._busqueda.titulo}" if self._busqueda.es_rama
                  else self._busqueda.titulo)
        self._resumen.configure(
            text=f"{len(todos)} CVE afectan a {sujeto} · {explotados} explotados (KEV)"
            + (f" · mostrando {len(self._resultados)}" if len(self._resultados) != len(todos) else "")
            + self._consejo_rama())
        self._orden = ("", False)
        self._rellenar(self._resultados)

    def _consejo_rama(self) -> str:
        """En una rama, cómo afinar: «para tu versión exacta escribe, por ejemplo, 8.9.20»."""
        objetivo = self._busqueda.objetivo if self._busqueda else None
        if not isinstance(objetivo, Rama):
            return ""
        de_la_rama = [v.version for v in self._versiones if v.version.startswith(objetivo.prefijo + ".")]
        return f" · para tu versión exacta escribe, por ejemplo, {de_la_rama[-1]}" if de_la_rama else ""

    def _fila(self, r: Resultado) -> tuple:
        cve = r.cve
        tipos = ", ".join(f"{c} {self.servicios.wiki.nombre(c)}".strip() for c in cve.cwes) or "—"
        resumen = cve.descripcion.replace("\n", " ")
        return ("Sí" if cve.kev else "", texto_msf(cve), str(len(cve.exploitdb)) if cve.exploitdb else "",
                texto_epss(cve), f"{cve.cvss:.1f}" if cve.cvss is not None else "—",
                gravedad_es(cve.gravedad), cve.id, tipos, r.motivo or "—", cve.publicado,
                resumen[:120] + ("…" if len(resumen) > 120 else ""))

    def _rellenar(self, resultados: List[Resultado]) -> None:
        self._tabla.delete(*self._tabla.get_children())
        for r in resultados:
            self._tabla.insert("", "end", iid=r.cve.id, values=self._fila(r), tags=(r.cve.gravedad,))
        if resultados:
            self._tabla.selection_set(resultados[0].cve.id)
        else:
            self._pintar_vacio("Ningún CVE con estos filtros." if self._busqueda else "")

    def _ordenar(self, columna: str) -> None:
        """Primer clic: de mayor a menor en números y fechas, alfabético en texto. Segundo clic: al revés."""
        claves = {"kev": lambda r: r.cve.kev, "msf": lambda r: (r.cve.exploit_publico, bool(r.cve.metasploit)),
                  "edb": lambda r: len(r.cve.exploitdb), "epss": lambda r: r.cve.epss or -1,
                  "cvss": lambda r: r.cve.cvss or -1,
                  "gravedad": lambda r: r.cve.cvss or -1, "cve": lambda r: clave(r.cve.id),
                  "tipo": lambda r: r.cve.cwes, "afecta": lambda r: r.motivo,
                  "publicado": lambda r: r.cve.publicado,
                  "resumen": lambda r: r.cve.descripcion}
        descendente = columna in ("kev", "msf", "edb", "epss", "cvss", "gravedad", "publicado")
        if self._orden[0] == columna:
            descendente = not self._orden[1]
        self._resultados = sorted(self._resultados, key=claves[columna], reverse=descendente)
        self._orden = (columna, descendente)
        self._rellenar(self._resultados)

    def _seleccionado(self) -> Optional[Resultado]:
        seleccion = self._tabla.selection()
        return next((r for r in self._resultados if seleccion and r.cve.id == seleccion[0]), None)

    def _mostrar_seleccionado(self) -> None:
        resultado = self._seleccionado()
        if resultado is not None:
            pintar_detalle(self._detalle, resultado, self.servicios, self.ventana.ir_a_wiki, self._guardar)

    def _pintar_vacio(self, mensaje: str) -> None:
        self._detalle.configure(state="normal")
        self._detalle.delete("1.0", "end")
        self._detalle.insert("end", mensaje)
        self._detalle.configure(state="disabled")

    def _guardar(self, resultado: Resultado) -> None:
        cve = resultado.cve
        busqueda = self._busqueda
        self.ventana.guardar_hallazgo({
            "producto": busqueda.producto if busqueda else "",
            "version": busqueda.version if busqueda else "",
            "cve": cve.id, "cwe": cve.cwes[0] if cve.cwes else "",
            "gravedad": gravedad_es(cve.gravedad)})
