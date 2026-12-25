"""Descargas HTTPS con tope de tamaño, comunes a NVD y KEV."""
import http.client
import os
import stat
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable, Optional

from . import __version__

MAX_BYTES = 200 * 1024 * 1024       # ninguna respuesta legítima de NVD o de la CISA se acerca a esto
SERVIDORES_DESCARGA = frozenset({"nvd.nist.gov", "epss.empiricalsecurity.com"})
SUFIJO_TEMPORAL = ".descarga"
_UN_DIA = 24 * 3600

# Errores de red que merece la pena reintentar (conexión cortada, respuesta a medias, tiempo agotado).
ERRORES_RED = (OSError, http.client.HTTPException)


class RespuestaDemasiadoGrande(ValueError):
    """La respuesta supera MAX_BYTES."""


def abrir(peticion: urllib.request.Request, tiempo_limite: float) -> bytes:
    with urllib.request.urlopen(peticion, timeout=tiempo_limite) as respuesta:  # nosec: URLs fijas https
        datos = respuesta.read(MAX_BYTES + 1)
    if len(datos) > MAX_BYTES:
        raise RespuestaDemasiadoGrande("La respuesta es demasiado grande.")
    return datos


def es_url_permitida(url: str) -> bool:
    """Solo `https://` a los servidores de los ficheros públicos (puerto 443 y sin usuario)."""
    try:
        partes = urllib.parse.urlsplit(url)
        puerto = partes.port
    except ValueError:
        return False
    return (partes.scheme == "https" and partes.hostname in SERVIDORES_DESCARGA
            and puerto in (None, 443) and not partes.username and not partes.password)


def _exigir_permitida(url: str) -> None:
    if not es_url_permitida(url):
        raise ValueError("Se ha rechazado una dirección de descarga que no es HTTPS a NVD o a EPSS.")


class _SoloServidoresPermitidos(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: urllib.request.Request, fp: object, code: int, msg: str,
                         headers: object, newurl: str) -> Optional[urllib.request.Request]:
        _exigir_permitida(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def abrir_descarga(url: str, tiempo_limite: float) -> http.client.HTTPResponse:
    """Abre una descarga de NVD o EPSS. Las redirecciones y la dirección final pasan el mismo filtro."""
    _exigir_permitida(url)
    peticion = urllib.request.Request(url, headers={"User-Agent": f"Vulnipedia/{__version__}"})
    respuesta = urllib.request.build_opener(_SoloServidoresPermitidos()).open(peticion, timeout=tiempo_limite)
    try:
        _exigir_permitida(respuesta.geturl())
    except ValueError:
        respuesta.close()
        raise
    return respuesta


def carpeta_privada(carpeta: Path) -> Path:
    """Crea la carpeta (y le pone permisos 0700 en Linux) si hace falta."""
    carpeta.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix" and stat.S_IMODE(carpeta.stat().st_mode) != 0o700:
        os.chmod(carpeta, 0o700)
    return carpeta


def limpiar_huerfanos(carpeta: Path, ahora: float) -> None:
    """Borra restos `*.descarga` de más de un día (de un proceso que murió). Sin seguir enlaces."""
    for ruta in carpeta.glob("*" + SUFIJO_TEMPORAL):
        try:
            info = os.lstat(ruta)
            if stat.S_ISREG(info.st_mode) and ahora - info.st_mtime > _UN_DIA:
                ruta.unlink()
        except OSError:
            continue        # otro proceso lo está usando o ya lo ha borrado: no impide la descarga


def descargar_a_archivo(url: str, destino: Path, tiempo_limite: float = 60,
                        max_bytes: int = 300 << 20,
                        progreso: Optional[Callable[[int, Optional[int]], None]] = None,
                        cancelado: Optional[Callable[[], bool]] = None) -> int:
    """Publica solo una descarga completa. Conserva el destino anterior ante cualquier corte."""
    carpeta_privada(destino.parent)
    temporal = None
    leidos = 0
    try:
        if cancelado and cancelado():
            raise InterruptedError("Descarga cancelada.")
        with abrir_descarga(url, tiempo_limite) as respuesta, tempfile.NamedTemporaryFile(
                dir=destino.parent, delete=False, suffix=SUFIJO_TEMPORAL) as salida:
            temporal = Path(salida.name)
            longitud = respuesta.headers.get("Content-Length", "")
            total = int(longitud) if longitud.isdecimal() else None
            while True:
                if cancelado and cancelado():
                    raise InterruptedError("Descarga cancelada.")
                datos = respuesta.read(1 << 20)
                if not datos:
                    break
                leidos += len(datos)
                if leidos > max_bytes:
                    raise RespuestaDemasiadoGrande("El fichero supera el tamaño permitido.")
                salida.write(datos)
                if progreso:
                    progreso(leidos, total)
            if total is not None and leidos != total:
                raise OSError("La descarga ha llegado incompleta.")
        os.replace(temporal, destino)
        return leidos
    finally:
        if temporal is not None:
            temporal.unlink(missing_ok=True)
