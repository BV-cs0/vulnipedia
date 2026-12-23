"""Comprueba en segundo plano si hay una versión de Vulnipedia más nueva. Solo avisa: no descarga nada."""
import re
import threading
import urllib.error
import urllib.request
from typing import Callable, Optional, Tuple

from . import __version__

# GitHub redirige esta página a la de la última versión publicada (…/releases/tag/v0.1.0). Se mira esa
# redirección y no la API de GitHub, que sin cuenta solo deja 60 consultas por hora desde una conexión.
URL_ULTIMA = "https://github.com/BV-cs0/vulnipedia/releases/latest"
URL_DESCARGA = "https://github.com/BV-cs0/vulnipedia/releases/latest"
TIEMPO_LIMITE = 4
_RE_ETIQUETA = re.compile(r"/releases/tag/[vV]?(\d[^/?#]*)$")


def _version_a_tupla(version: str) -> Tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", version)) or (0,)


def hay_version_nueva(actual: str, ultima: str) -> bool:
    return _version_a_tupla(ultima) > _version_a_tupla(actual)


def version_de_url(url: str) -> Optional[str]:
    """«…/releases/tag/v0.2.0» → «0.2.0». None si la dirección no es la de una versión."""
    m = _RE_ETIQUETA.search(url or "")
    return m.group(1) if m else None


class _SinSeguirRedireccion(urllib.request.HTTPRedirectHandler):
    """No sigue la redirección: solo interesa a dónde apunta."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401 - firma de urllib
        return None


def leer_ultima_version() -> Optional[str]:
    """La última versión publicada en GitHub, o None si no se sabe. Lanza error si no hay red."""
    abridor = urllib.request.build_opener(_SinSeguirRedireccion)
    peticion = urllib.request.Request(URL_ULTIMA, method="HEAD", headers={"User-Agent": "Vulnipedia"})
    try:
        abridor.open(peticion, timeout=TIEMPO_LIMITE).close()
    except urllib.error.HTTPError as e:
        if 300 <= e.code < 400:
            return version_de_url(e.headers.get("Location", ""))
        raise
    return None


def comprobar_en_segundo_plano(avisar: Callable[[str], None],
                               leer: Callable[[], Optional[str]] = leer_ultima_version) -> threading.Thread:
    """En un hilo aparte: si GitHub tiene una versión más nueva, llama a `avisar(version)`.
    Si falla (sin internet, GitHub caído...), no hace nada: no es motivo para molestar."""

    def tarea() -> None:
        try:
            ultima = leer()
        except Exception:       # noqa: BLE001 - el aviso de versión nunca debe romper la app
            return
        if ultima and hay_version_nueva(__version__, ultima):
            avisar(ultima)

    hilo = threading.Thread(target=tarea, daemon=True)
    hilo.start()
    return hilo
