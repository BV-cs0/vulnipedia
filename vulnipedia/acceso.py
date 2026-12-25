"""Crea el acceso de Vulnipedia en el menú de aplicaciones de Linux (archivo .desktop)."""
import os
import re
import sys
from pathlib import Path
from typing import Mapping, Optional

from .rutas import carpeta_datos

PLANTILLA = """[Desktop Entry]
Type=Application
Name=Vulnipedia
Comment=CVE de un producto y versión, explotados (KEV) y wiki de CWE en español
Exec={exec}
Path=/
Icon=security-high
Terminal=false
Categories=Security;Network;Utility;
Keywords=CVE;CWE;NVD;KEV;vulnerabilidades;pentesting;
"""


def _comillas(texto: str) -> str:
    """Comillas para Exec= según la especificación de los .desktop: primero el escapado dentro de las
    comillas («"», «`», «$», «\\»), luego el de cadena (cada «\\» se dobla) y «%» como «%%»."""
    dentro = re.sub(r'([\\"`$])', r"\\\1", texto)
    return '"' + dentro.replace("\\", "\\\\").replace("%", "%%") + '"'


def contenido_desktop(python: str = sys.executable, congelado: bool = getattr(sys, "frozen", False)) -> str:
    """Con el ejecutable de una sola pieza (PyInstaller), sys.executable ya es Vulnipedia: sin «-m»."""
    orden = _comillas(python) if congelado else f"{_comillas(python)} -m vulnipedia"
    return PLANTILLA.format(exec=orden)


def ruta_desktop(entorno: Optional[Mapping[str, str]] = None) -> Path:
    applications = carpeta_datos(entorno or os.environ, "linux").parent / "applications"
    return applications / "vulnipedia.desktop"


def crear_acceso(plataforma: Optional[str] = None, entorno: Optional[Mapping[str, str]] = None) -> Path:
    """Escribe el .desktop y devuelve dónde. Lanza OSError fuera de Linux."""
    if not (plataforma or sys.platform).startswith("linux"):
        raise OSError("El acceso del menú solo se puede crear en Linux.")
    ruta = ruta_desktop(entorno)
    ruta.parent.mkdir(parents=True, exist_ok=True)
    ruta.write_text(contenido_desktop(), encoding="utf-8")
    return ruta
