"""Ajustes de la app (la clave opcional de la API de NVD y el tema), en un JSON solo legible por ti."""
import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path

from .fuente_nvd import MODOS


@dataclass(frozen=True)
class Ajustes:
    clave_api_nvd: str = ""
    tema: str = "terminal"           # «terminal» (oscuro, verde) o «claro»
    modo_nvd: str = "auto"
    actualizar_solo: bool = True
    auditor: str = ""
    organizacion: str = ""


def leer(ruta: Path) -> Ajustes:
    """Los ajustes guardados; si no hay archivo o está roto, los de por defecto."""
    try:
        datos = json.loads(Path(ruta).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return Ajustes()
    if not isinstance(datos, dict):
        return Ajustes()
    tema = str(datos.get("tema", "terminal"))
    modo = datos.get("modo_nvd")
    return Ajustes(clave_api_nvd=str(datos.get("clave_api_nvd", "")).strip(),
                   tema=tema if tema in ("terminal", "claro") else "terminal",
                   modo_nvd=modo if modo in MODOS else "auto",
                   actualizar_solo=datos.get("actualizar_solo") is not False,
                   auditor=datos["auditor"].strip() if isinstance(datos.get("auditor"), str) else "",
                   organizacion=datos["organizacion"].strip() if isinstance(datos.get("organizacion"), str) else "")


def guardar(ruta: Path, ajustes: Ajustes) -> None:
    """Guarda con permisos 0600: la clave de la API no debe poder leerla otro usuario del equipo."""
    ruta = Path(ruta)
    ruta.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(ruta, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as f:
        json.dump(asdict(ajustes), f, ensure_ascii=False, indent=2)
    if os.name == "posix":
        os.chmod(ruta, 0o600)       # por si el archivo ya existía con otros permisos
