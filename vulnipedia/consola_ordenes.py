"""Consultas y mantenimiento desde la terminal, con los mismos servicios que la ventana."""
import argparse
import json
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from . import ajustes, analisis, consola_escaneo, descarga_local, exportar, interpretar, whatweb
from .analisis import AnalisisServicio
from .auditoria import datos_auditoria, fecha_local
from .base_local import BaseLocal
from .consola_salida import Salida
from .cpe import Cpe, producto_de_texto
from .filtro import DUDOSO, Resultado, clave_orden, filtrar
from .informe_pdf import DatosAuditoria
from .inventario import Analisis, nombre_puerto
from .modelos import Cve, Producto, Rama
from .nmap_xml import Informe
from .servicios import Servicios, ruta_ajustes

UMBRALES = {nombre: analisis.GRAVEDADES[:n]
            for n, nombre in enumerate(("critica", "alta", "media", "baja"), 1)}


def _visible(cve: Cve, args: argparse.Namespace) -> bool:
    return (not args.solo_kev or cve.kev) and (
        args.min_cvss is None or (cve.cvss is not None and cve.cvss >= args.min_cvss))


@dataclass(frozen=True)
class Balance:
    codigo: int
    fallar_si: Optional[str]
    cumple: bool
    kev_disponible: bool
    errores: Tuple[str, ...]
    avisos: Tuple[str, ...]

    def terminar(self, terminal: Salida, **datos: object) -> int:
        for mensaje in (*self.avisos, *self.errores):
            terminal.progreso(mensaje)
        if self.cumple:
            terminal.progreso(f"Se cumple --fallar-si {self.fallar_si} antes de aplicar los filtros.")
        terminal.escribir({**datos, **asdict(self)}, documento=True)
        return self.codigo


def _evaluar(args: argparse.Namespace, servicios: Servicios, cves: Iterable[Cve], aviso: str,
             errores: Tuple[str, ...] = (), fallo_kev: bool = False) -> Balance:
    """Evalúa los CVE sin filtrar. Un hallazgo tiene prioridad sobre un análisis incompleto."""
    criterio = args.fallar_si
    disponible = not fallo_kev and servicios.kev.cargado
    cumple = False
    if criterio == "kev":
        cumple = any(c.kev for c in cves)
        if not disponible:
            errores += ("No se ha podido comprobar el catálogo KEV en todas las consultas.",)
    elif criterio:
        cumple = any(c.gravedad in UMBRALES[criterio] for c in cves)
    avisos = tuple(a for a in (getattr(servicios.nvd, "aviso", ""), aviso) if a)
    return Balance(3 if cumple else 1 if errores else 0, criterio, cumple, disponible, errores, avisos)


def _producto(texto: str, servicios: Servicios, salida: Salida) -> Producto:
    directo = producto_de_texto(texto)
    if directo:
        return Producto(directo, texto, 0)
    if ":" in texto:
        raise ValueError("Indica el producto como fabricante:producto.")
    productos = servicios.nvd.buscar_productos(texto, progreso=salida.progreso).productos
    if not productos:
        raise ValueError(f"No se ha encontrado «{texto}» en el diccionario de NVD.")
    if len(productos) == 1:
        return productos[0]
    nombre, version = interpretar.separar_version(texto)
    if version and " " in nombre:
        nombre = nombre.rsplit(None, 1)[0]
    for termino in (texto, nombre):
        exactos = [p for p in productos if termino.casefold() in
                   (p.titulo.casefold(), p.cpe.producto.replace("_", " ").casefold())]
        if len(exactos) == 1:
            return exactos[0]
    ejemplos = ", ".join(p.cpe.clave_producto for p in productos[:5])
    raise ValueError(f"Hay varios productos. Escribe la clave exacta, por ejemplo {ejemplos}.")


def _buscar(args: argparse.Namespace, servicios: Servicios, salida: Salida) -> int:
    producto = _producto(args.producto.strip(), servicios, salida)
    versiones = servicios.nvd.versiones(producto.cpe, progreso=salida.progreso)
    objetivo = interpretar.interpretar(args.version_producto, versiones, producto)
    if objetivo is None:
        sugerencias = interpretar.sugerencias(args.version_producto, versiones)
        pista = " Prueba con " + ", ".join(sugerencias) + "." if sugerencias else ""
        raise ValueError(f"No se encuentra la versión «{args.version_producto}» de {producto.titulo}.{pista}")
    version = objetivo.texto if isinstance(objetivo, Rama) else interpretar.texto_version(objetivo)
    consulta = servicios.buscar_cves(objetivo, producto.titulo, version, progreso=salida.progreso)
    todos = consulta.resultados(mostrar_dudosos=args.todas)
    balance = _evaluar(args, servicios, (r.cve for r in todos), consulta.aviso_kev)
    visibles = tuple(r for r in todos if _visible(r.cve, args))
    salida.escribir(consulta.titulo, f"({len(visibles)} CVE)", tono="titulo")
    if not salida.json:
        salida.tabla(visibles)
    return balance.terminar(salida, producto=producto.titulo, clave=producto.cpe.clave_producto,
                            version=version, rama=consulta.es_rama,
                            cves=[exportar._json_cve(r) for r in visibles] if salida.json else [])


def _cve(args: argparse.Namespace, servicios: Servicios, salida: Salida) -> int:
    identificador = args.identificador.strip().upper()
    salida.progreso(f"Consultando {identificador} en NVD…")
    cve, aviso = servicios.buscar_cve(identificador)
    if cve is None:
        raise ValueError(f"NVD no contiene {identificador}.")
    balance = _evaluar(args, servicios, (cve,), aviso)
    visible = _visible(cve, args)
    if visible and not salida.json:
        salida.ficha(cve)
    elif not visible:
        salida.escribir("La ficha queda fuera de los filtros.")
    return balance.terminar(salida, cve=asdict(cve) if visible and salida.json else None)


def _analizar(informe: Informe, args: argparse.Namespace, servicios: Servicios,
              salida: Salida) -> Tuple[List[AnalisisServicio], Balance]:
    # El analizador recuerda cada versión, pero normalmente descarta los dudosos.
    # Conservamos solo esos resultados cuando se piden, sin repetir la consulta a NVD.
    pendientes: Optional[List[Cve]] = None
    dudosos: Dict[Cpe, Tuple[Resultado, ...]] = {}
    fallo_kev = False

    def marcar(cves: List[Cve]) -> Tuple[List[Cve], str]:
        nonlocal pendientes, fallo_kev
        marcados, aviso = servicios.marcar_kev(cves)
        fallo_kev = fallo_kev or not servicios.kev.cargado
        pendientes = marcados if args.todas else None
        return marcados, aviso

    def recordar(hecho: AnalisisServicio) -> None:
        nonlocal pendientes
        if pendientes is not None and hecho.cpe is not None:
            todos = filtrar(pendientes, hecho.cpe, mostrar_dudosos=True)
            dudosos[hecho.cpe] = tuple(r for r in todos if r.estado == DUDOSO)
        pendientes = None

    hechos, aviso = analisis.analizar(informe, servicios.nvd, marcar, progreso=salida.progreso,
                                      al_servicio=recordar, backports=servicios.marcar_backports)
    if dudosos:
        parches = analisis.Analizador(servicios.nvd, servicios.marcar_kev, servicios.marcar_backports)
        hechos = [_con_dudosos(a, dudosos, parches) for a in hechos]
        if parches.aviso_kev and parches.aviso_kev not in aviso:
            aviso = f"{aviso} {parches.aviso_kev}".strip()
    errores = getattr(args, "errores_previos", ())
    errores += tuple(f"{a.host} {nombre_puerto(a.puerto)}: {a.mensaje or 'Error en la consulta de CVE.'}"
                     for a in hechos if a.estado == analisis.ERROR)
    if len(hechos) < len(analisis.servicios_abiertos(informe)):
        errores += ("El análisis no cubre todos los servicios abiertos.",)
    cves = (r.cve for a in hechos for r in a.resultados)
    return hechos, _evaluar(args, servicios, cves, aviso, errores, fallo_kev)


def _con_dudosos(hecho: AnalisisServicio, dudosos: Dict[Cpe, Tuple[Resultado, ...]],
                 parches: analisis.Analizador) -> AnalisisServicio:
    if hecho.cpe is None or not dudosos.get(hecho.cpe):
        return hecho
    abiertos, corregidos = parches._separar_parcheados(hecho.puerto, dudosos[hecho.cpe])
    return replace(hecho, resultados=tuple(sorted(hecho.resultados + abiertos, key=clave_orden)),
                   corregidos=hecho.corregidos + corregidos, estado=analisis.CON_CVE if abiertos else hecho.estado)


def _filtrado(hecho: AnalisisServicio, args: argparse.Namespace) -> AnalisisServicio:
    visibles = tuple(r for r in hecho.resultados if _visible(r.cve, args))
    estado = "CVE ocultos por los filtros" if hecho.resultados and not visibles else hecho.estado
    return replace(hecho, resultados=visibles, estado=estado,
                   corregidos=tuple(r for r in hecho.corregidos if _visible(r.cve, args)))


def _auditoria(args: argparse.Namespace, servicios: Servicios) -> DatosAuditoria:
    guardados = ajustes.leer(ruta_ajustes())
    organizacion = guardados.organizacion if args.organizacion is None else args.organizacion
    auditor = guardados.auditor if args.auditor is None else args.auditor
    return datos_auditoria(servicios.nvd, organizacion, auditor)


def _conservar_original(origen: Path, destino: Path) -> None:
    originales = (origen, whatweb.ruta_web_de(origen)) if origen.suffix.lower() == ".xml" else (origen,)
    for ruta in originales:
        if destino.resolve() == ruta.resolve() or (ruta.exists() and destino.exists() and destino.samefile(ruta)):
            raise ValueError("Elige otro destino para conservar los archivos originales del inventario.")


def _inventario(args: argparse.Namespace, servicios: Servicios, salida: Salida) -> int:
    ruta = args.archivo
    if ruta.suffix.lower() != ".xml" and not ruta.name.endswith(whatweb.EXTENSION):
        raise ValueError("El inventario debe ser un archivo .xml o .web.json.")
    if args.salida:
        _conservar_original(ruta, args.salida)
    informe = whatweb.leer_escaneo(ruta)
    if ruta.name.endswith(whatweb.EXTENSION) and not informe.hosts:
        raise ValueError("El archivo de WhatWeb no contiene ninguna web válida.")
    hechos, balance = _analizar(informe, args, servicios, salida)
    completo: Analisis = {(a.host, a.puerto.numero, a.puerto.protocolo): a for a in hechos}
    if args.salida:
        datos = _auditoria(args, servicios) if args.salida.suffix.lower() == ".pdf" else None
        exportar.exportar(args.salida, informe, completo, servicios.wiki.nombre, datos)
        salida.progreso(f"Informe guardado en {args.salida}")
    visibles = {clave: _filtrado(a, args) for clave, a in completo.items()}
    if not salida.json:
        salida.inventario(informe, visibles)
    documento = json.loads(exportar.a_json(informe, visibles)) if salida.json else {}
    return balance.terminar(salida, **documento, archivo=str(ruta),
                            salida=str(args.salida) if args.salida else None)


def _base(base: BaseLocal, borrar: bool, salida: Salida) -> int:
    if borrar:
        base.borrar()
        salida.escribir("Base local eliminada.")
    estado = base.estado()
    salida.escribir("Base sin conexión", estado.estado if estado.existe else "sin descargar", tono="titulo")
    for nombre, valor in (("CVE", estado.cves), ("Productos", estado.productos), ("EPSS", estado.epss),
                          ("Actualizada", fecha_local(estado.actualizada) or "—"),
                          ("Tamaño", f"{estado.tamano_bytes} bytes")):
        salida.escribir(nombre, valor, anchos=(12,))
    salida.escribir({"codigo": 0, "borrada": borrar, **asdict(estado)}, documento=True)
    return 0


def _actualizar(base: BaseLocal, completa: bool, salida: Salida) -> int:
    # La descarga es síncrona. Ctrl+C desenrolla sus transacciones y su bloqueo antes de llegar a main.
    try:
        informe = descarga_local.actualizar(base, completa=completa, progreso=salida.paso)
    except descarga_local.ErrorActualizacion as error:
        raise RuntimeError(f"No se ha podido actualizar la base. {error}") from error
    for aviso in informe.avisos:
        salida.progreso(aviso)
    codigo = 1 if informe.avisos else 0
    salida.escribir(f"{informe.ficheros} ficheros, {informe.cves_nuevos} CVE incorporados o actualizados, "
                    f"{informe.cves_borrados} eliminados.")
    salida.escribir({"codigo": codigo, **asdict(informe)}, documento=True)
    return codigo


def ejecutar(args: argparse.Namespace, servicios: Servicios, salida: Salida) -> int:
    if args.orden == "buscar":
        return _buscar(args, servicios, salida)
    if args.orden == "cve":
        return _cve(args, servicios, salida)
    if args.orden == "analizar":
        return _inventario(args, servicios, salida)
    if args.orden == "escanear":
        return consola_escaneo.escanear(args, salida, lambda a: _inventario(a, servicios, salida))
    if args.orden == "wiki":
        entrada = servicios.wiki.entrada(args.identificador)
        if entrada is None:
            raise ValueError(f"No hay entrada para «{args.identificador}» en la wiki.")
        if not salida.json:
            salida.wiki(entrada)
        salida.escribir({"codigo": 0, **asdict(entrada)}, documento=True)
        return 0
    base = servicios.base_local
    if base is None:
        raise ValueError("La base sin conexión no está configurada.")
    if args.orden == "base":
        return _base(base, args.borrar, salida)
    if args.orden == "actualizar":
        return _actualizar(base, args.completa, salida)
    raise ValueError("Orden desconocida.")
