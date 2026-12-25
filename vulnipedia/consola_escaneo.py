"""La orden «vulnipedia escanear»: el mismo flujo que la pestaña Escanear, sin ventana.

nmap (-sV) sobre los objetivos que indica la persona → si se pide --whatweb, WhatWeb sobre las webs que ha visto
nmap → análisis de CVE e informe. Con URL como objetivo, solo WhatWeb. Se usan las mismas validaciones que en la
ventana (objetivos, opciones prohibidas) y la orden se pasa como lista, nunca por una consola. No lanza exploits.
"""
import argparse
from collections import deque
from contextlib import suppress
from pathlib import Path
from typing import Callable, Deque, List, Optional, Sequence

from . import nmap, whatweb
from .consola_salida import Salida
from .nmap_xml import leer_archivo

PERFILES = dict(zip(("rapido", "estandar", "completo", "discreto"), nmap.PERFILES.values()))
INSTALAR_NMAP = "nmap no está instalado (en Debian, Ubuntu o Parrot: «sudo apt install nmap»)."
SIN_VERSIONES = "Sin -sV, nmap no saca versiones: no se podrán buscar CVE."

Analizar = Callable[[argparse.Namespace], int]


def _ejecutar(orden: Sequence[str], salida: Salida, programa: str,
              ultimas: Optional[Deque[str]] = None) -> int:
    """Lanza el programa y espera. Ctrl+C lo para (y lo mata si no para en 3 s) antes de salir con 130."""
    hecho: List[int] = []

    def linea(texto: str) -> None:
        if ultimas is not None:
            ultimas.append(texto)
        avance = nmap.progreso_de_linea(texto) if programa == "nmap" else None
        if avance is not None:
            with suppress(OSError):  # Una tubería cerrada no debe interrumpir la lectura.
                salida.progreso(f"{programa}: {avance[0]} {avance[1]:.0f} %")

    escaneo = nmap.Escaneo(orden, linea, hecho.append)
    try:
        while escaneo.en_marcha:
            escaneo.esperar(0.5)
    except KeyboardInterrupt:
        escaneo.cancelar()
        escaneo.esperar(nmap.ESPERA_CANCELAR + 1)
        raise
    return hecho[0] if hecho else 1


def _nmap(objetivos: Sequence[str], opciones: List[str], salida: Salida, errores: List[str]) -> Path:
    ejecutable = nmap.localizar_nmap()
    if not ejecutable:
        raise RuntimeError(INSTALAR_NMAP)
    if not nmap.detecta_versiones(opciones):
        salida.progreso(SIN_VERSIONES)
    xml = nmap.ruta_nueva_xml()
    salida.progreso(f"Escaneando {' '.join(objetivos)} con nmap…")
    ultimas: Deque[str] = deque(maxlen=12)
    orden = nmap.construir_orden([ejecutable], objetivos, opciones, xml)
    codigo = _ejecutar(orden, salida, "nmap", ultimas)
    if codigo != 0:
        motivo = f"nmap ha fallado (código {codigo})."
        if ultimas:
            motivo += " " + " | ".join(ultimas)
        if not xml.is_file() or not xml.stat().st_size:
            raise RuntimeError(motivo)
        try:
            leer_archivo(xml)
        except (OSError, ValueError) as error:
            raise RuntimeError(f"{motivo} {error}") from error
        errores.append(motivo)
    return xml


def _whatweb(urls: Sequence[str], opciones: List[str], destino: Path, salida: Salida,
             errores: List[str]) -> bool:
    """Conserva lo que se pudo leer aunque WhatWeb haya fallado."""
    ejecutable = whatweb.localizar_whatweb()
    if not ejecutable:
        errores.append(whatweb.INSTALAR)
        return False
    salida.progreso(f"Analizando {len(urls)} web(s) con WhatWeb…")
    try:
        validas = whatweb.validar_urls(" ".join(urls))
        orden = whatweb.construir_orden([ejecutable], validas, opciones, destino)
        codigo = _ejecutar(orden, salida, "WhatWeb")
        if codigo != 0:
            errores.append(f"WhatWeb ha fallado (código {codigo}).")
        if destino.is_file() and whatweb.leer_json(destino)[0]:
            return True
        errores.append("WhatWeb no ha dejado datos válidos.")
    except (OSError, ValueError, RecursionError) as error:
        errores.append(f"No se ha podido completar el análisis de WhatWeb. {error}")
    return False


def escanear(args: argparse.Namespace, salida: Salida, analizar: Analizar) -> int:
    """Escanea y luego analiza el resultado con `analizar` (la orden «analizar» sobre el archivo nuevo)."""
    errores: List[str] = []
    texto = " ".join(args.objetivos)
    opciones_web = whatweb.leer_opciones(args.opciones_whatweb or "")
    if whatweb.es_url(texto):
        urls = whatweb.validar_urls(texto)
        archivo = nmap.ruta_nueva_xml(extension=whatweb.EXTENSION)
        if not _whatweb(urls, opciones_web, archivo, salida, errores):
            raise RuntimeError(" ".join(errores))
    else:
        objetivos = nmap.validar_objetivos(texto)
        opciones = nmap.leer_opciones(args.opciones if args.opciones is not None else PERFILES[args.perfil])
        archivo = _nmap(objetivos, opciones, salida, errores)
        if args.whatweb:
            urls = whatweb.urls_de_informe(leer_archivo(archivo))
            if urls:
                _whatweb(urls, opciones_web, whatweb.ruta_web_de(archivo), salida, errores)
            else:
                salida.progreso("nmap no ha visto ninguna web abierta: WhatWeb no se lanza.")
    salida.progreso(f"Escaneo guardado en {archivo}")
    return analizar(argparse.Namespace(**vars(args), archivo=archivo, errores_previos=tuple(errores)))

