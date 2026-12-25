"""Bloqueo entre procesos con un fichero `.lock` y el cerrojo del sistema operativo.

Lo comparten la actualización de la base y su borrado. El sistema suelta el cerrojo solo si el proceso
muere, así que nunca queda una marca vieja que haya que caducar a mano. El fichero `.lock` no se borra:
borrarlo mientras otro proceso lo tiene abierto permitiría dos dueños a la vez.
"""
import os
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

if os.name == "nt":
    import msvcrt
else:
    import fcntl


class Ocupado(Exception):
    """Otro proceso (u otra parte de este) tiene el bloqueo."""


def ruta_bloqueo(ruta_base: Path) -> Path:
    """`nvd-local.db` → `nvd-local.db.lock`."""
    return Path(str(ruta_base) + ".lock")


def _cerrar(descriptor: int) -> None:
    if os.name == "nt":
        os.lseek(descriptor, 0, os.SEEK_SET)
        msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
    else:
        fcntl.flock(descriptor, fcntl.LOCK_UN)


def _tomar(descriptor: int) -> None:
    """Sin esperar: si está cogido, `Ocupado`."""
    try:
        if os.name == "nt":
            os.lseek(descriptor, 0, os.SEEK_SET)
            msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
        else:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as error:
        raise Ocupado("El bloqueo está ocupado.") from error


@contextmanager
def bloqueo(ruta_base: Path) -> Iterator[None]:
    """Toma el bloqueo exclusivo de la base o lanza `Ocupado`. Lo suelta siempre al salir."""
    ruta = ruta_bloqueo(ruta_base)
    ruta.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    banderas = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(ruta, banderas, 0o600)
    try:
        _tomar(descriptor)
        try:
            yield
        finally:
            _cerrar(descriptor)
    finally:
        os.close(descriptor)
