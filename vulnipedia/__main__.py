"""Punto de entrada para el ejecutable y para python -m vulnipedia."""
import sys

from .consola import main


if __name__ == "__main__":
    sys.exit(main())
