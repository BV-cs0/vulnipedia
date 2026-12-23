"""Punto de entrada: `vulnipedia` o `python -m vulnipedia`."""
import argparse
import sys
from typing import List, Optional

from . import __version__


def _argumentos() -> argparse.ArgumentParser:
    analizador = argparse.ArgumentParser(
        prog="vulnipedia",
        description="Busca los CVE de un producto y versión, marca los explotados (CISA KEV) y explica cada CWE.")
    analizador.add_argument("--version", action="version", version=f"Vulnipedia {__version__}")
    analizador.add_argument("--crear-acceso", action="store_true",
                            help="crea el acceso en el menú de aplicaciones (solo Linux)")
    return analizador


def main(argv: Optional[List[str]] = None) -> int:
    opciones = _argumentos().parse_args(argv)
    if opciones.crear_acceso:
        from .acceso import crear_acceso
        try:
            ruta = crear_acceso()
        except OSError as e:
            print(f"No se ha podido crear el acceso: {e}", file=sys.stderr)
            return 1
        print(f"Acceso creado en {ruta}")
        return 0
    try:
        from .interfaz.ventana import abrir
    except ImportError as e:
        print("Falta tkinter. En Debian/Ubuntu: sudo apt install python3-tk · "
              f"Fedora: sudo dnf install python3-tkinter · Arch: sudo pacman -S tk ({e})", file=sys.stderr)
        return 1
    return abrir()


if __name__ == "__main__":
    sys.exit(main())
