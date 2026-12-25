"""Punto de entrada del ejecutable de una sola pieza (PyInstaller): lo mismo que «python -m vulnipedia»."""
import sys

from vulnipedia.consola import main

if __name__ == "__main__":
    sys.exit(main())
