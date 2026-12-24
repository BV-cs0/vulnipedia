"""Ficha de un puerto en la pestaña Escanear."""
from typing import Dict, Optional, Protocol

from .. import inventario
from ..analisis import AnalisisServicio
from ..cpe import desde_uri
from ..modelos import Producto
from ..nmap_xml import Host, Puerto
from ..riesgo import Riesgo
from .estilos import EscritorTexto

MAX_LINEAS_SCRIPT = 12


class Ventana(Protocol):
    def ir_a_buscar(self) -> None: ...
    def ver_en_buscar(self, producto: Producto, version: str) -> None: ...
    def guardar_hallazgo(self, datos: Dict[str, str]) -> None: ...


def _pintar_riesgo(t: EscritorTexto, riesgo: Riesgo) -> None:
    t.escribir("Riesgo: ", "seccion")
    t.escribir(riesgo.nivel.upper(), "seccion", f"riesgo-{riesgo.nivel}")
    t.escribir(("  ·  " + "; ".join(riesgo.motivos) if riesgo.motivos else "") + "\n")
    if riesgo.consejos:
        t.escribir("Qué hacer\n", "seccion")
        for consejo in riesgo.consejos:
            t.escribir(f"→ {consejo}\n")


def _pintar_scripts(t: EscritorTexto, p: Puerto) -> None:
    if not p.scripts:
        return
    t.escribir("Lo que ha comprobado nmap (scripts)\n", "seccion")
    for script, salida in p.scripts:
        lineas = salida.splitlines()
        recorte = "\n…" if len(lineas) > MAX_LINEAS_SCRIPT else ""
        t.escribir(f"{script}\n", "negrita")
        t.escribir("\n".join(lineas[:MAX_LINEAS_SCRIPT]) + recorte + "\n", "codigo")


def pintar_ficha(t: EscritorTexto, equipo: Host, p: Puerto, a: Optional[AnalisisServicio],
                 ventana: Ventana, riesgo: Optional[Riesgo] = None) -> None:
    """La ficha de un puerto: riesgo y qué hacer, servicio, versión, CVE, scripts y CPE de nmap."""
    t.escribir(f"{inventario.nombre_puerto(p)} · {p.servicio or 'Sin servicio'} · "
               f"{inventario.estado_puerto(p)}\n", "subtitulo")
    if riesgo is not None:
        _pintar_riesgo(t, riesgo)
    t.escribir("Producto y versión\n", "seccion")
    t.escribir(f"{p.producto or 'Producto sin identificar'} · {p.version or 'Sin versión'}\n")
    if p.extra:
        t.escribir(("En la web " if inventario.es_tecnologia(p) else "") + p.extra + "\n")
    if a is not None:
        t.escribir("CVE\n", "seccion")
        resumen = f"{len(a.resultados)} CVE, {a.explotados} explotados (KEV)" if a.resultados else a.estado
        t.escribir(resumen[:1].upper() + resumen[1:] + (f". {a.mensaje}" if a.mensaje else "") + "\n")
        if a.cpe is not None:
            t.escribir(f"Consultado en NVD como {a.cpe.nombre()}\n", "codigo")
    _pintar_scripts(t, p)
    t.escribir("CPE deducido de WhatWeb\n" if inventario.es_tecnologia(p) else "CPE de nmap\n", "seccion")
    if not p.cpes:
        t.escribir("El XML no incluye ningún CPE para este puerto.\n")
    for uri in p.cpes:
        t.escribir(uri + "\n", "codigo")
        cpe = desde_uri(uri)
        if cpe:
            t.escribir(f"{cpe.fabricante} · {cpe.producto} · {cpe.version_completa}\n")
    t.escribir("\n")
    if a is not None and a.producto is not None and a.version:
        producto, version = a.producto, a.version
        t.enlace("Ver en Buscar", lambda: ventana.ver_en_buscar(producto, version))
    else:
        t.enlace("Buscar a mano", ventana.ir_a_buscar)
    t.escribir("     ")
    datos = {"objetivo": inventario.destino(equipo, p), "producto": p.producto, "version": p.version}
    t.enlace("Guardar como hallazgo", lambda: ventana.guardar_hallazgo(datos))
