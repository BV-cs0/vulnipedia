"""Dónde guarda Vulnipedia la caché, los datos y los ajustes (rutas XDG en Linux, AppData en Windows)."""
import os
import sys
from pathlib import Path
from typing import Mapping, Optional

NOMBRE = "vulnipedia"


def _base(variable_xdg: str, por_defecto: str, variable_windows: str,
          entorno: Mapping[str, str], plataforma: str) -> Path:
    if plataforma.startswith("win"):
        raiz = entorno.get(variable_windows)
        if raiz:
            return Path(raiz) / NOMBRE
    raiz = entorno.get(variable_xdg)
    if raiz and os.path.isabs(raiz):
        return Path(raiz) / NOMBRE
    return Path.home() / por_defecto / NOMBRE


def carpeta_cache(entorno: Optional[Mapping[str, str]] = None, plataforma: str = sys.platform) -> Path:
    return _base("XDG_CACHE_HOME", ".cache", "LOCALAPPDATA", entorno or os.environ, plataforma)


def carpeta_datos(entorno: Optional[Mapping[str, str]] = None, plataforma: str = sys.platform) -> Path:
    return _base("XDG_DATA_HOME", os.path.join(".local", "share"), "APPDATA", entorno or os.environ, plataforma)


def carpeta_ajustes(entorno: Optional[Mapping[str, str]] = None, plataforma: str = sys.platform) -> Path:
    return _base("XDG_CONFIG_HOME", ".config", "APPDATA", entorno or os.environ, plataforma)
