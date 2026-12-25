"""Selección del origen para cada consulta, sin guardar una decisión que pueda caducar."""
from datetime import datetime, timedelta, timezone
from typing import Callable, List, Optional, Union

from .base_local import BaseLocal
from .cpe import Cpe
from .modelos import Cve, Rama
from .nvd import BusquedaProductos, ClienteNvd, ErrorNvd, Progreso

MODOS = ("auto", "sin_conexion", "en_linea")
CADUCIDAD = timedelta(days=7)
AVISO_DANADA = ("La base sin conexión está dañada: se consulta NVD en línea. "
                "Bórrala y descárgala de nuevo en Ajustes → Base sin conexión.")
_SIN_BASE = ("La base sin conexión no está descargada. "
             "Descárgala en Ajustes → Base sin conexión o con «vulnipedia actualizar».")


def _ahora() -> datetime:
    return datetime.now(timezone.utc)


def _fecha(texto: str) -> Optional[datetime]:
    try:
        fecha = datetime.fromisoformat(texto.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None
    return fecha.astimezone(timezone.utc) if fecha.tzinfo else fecha.replace(tzinfo=timezone.utc)


class FuenteNvd:
    def __init__(self, en_linea: ClienteNvd, local: Optional[BaseLocal], modo: str = "auto",
                 ahora: Callable[[], datetime] = _ahora) -> None:
        if modo not in MODOS:
            raise ValueError("El modo de consulta de NVD no es válido.")
        self._en_linea = en_linea
        self._local = local
        self._modo = modo
        self._ahora = ahora

    @property
    def tiene_clave(self) -> bool:
        return self._en_linea.tiene_clave

    @property
    def local(self) -> Optional[BaseLocal]:
        return self._local

    @property
    def modo(self) -> str:
        return self._modo

    def _local_lista(self) -> bool:
        """En modo auto, una base dañada cuenta como no descargada (se consulta en línea)."""
        if self.local is None:
            return False
        try:
            return self.local.lista
        except ErrorNvd:
            return False

    @property
    def usa_local(self) -> bool:
        return self.modo == "sin_conexion" or (self.modo == "auto" and self._local_lista())

    @property
    def aviso(self) -> str:
        """«» si todo va bien; si no, la base caducada (más de 7 días) o dañada, listo para enseñar."""
        if self.modo == "en_linea" or self.local is None:
            return ""
        try:
            estado = self.local.estado()
        except ErrorNvd as error:
            return AVISO_DANADA if self.modo == "auto" else str(error)
        actualizada = _fecha(estado.actualizada) if isinstance(estado.actualizada, str) else None
        if estado.estado != "completa" or actualizada is None:
            return ""
        if self._ahora() - actualizada > CADUCIDAD:
            return f"La base sin conexión es del {actualizada:%d/%m/%Y}: actualízala."
        return ""

    def con_modo(self, modo: str) -> "FuenteNvd":
        return FuenteNvd(self._en_linea, self.local, modo, self._ahora)

    def con_clave(self, clave: str) -> "FuenteNvd":
        return FuenteNvd(self._en_linea.con_clave(clave), self.local, self.modo, self._ahora)

    def _origen(self) -> Union[ClienteNvd, BaseLocal]:
        if not self.usa_local:
            return self._en_linea
        if self.local is None or (self.modo == "sin_conexion" and not self.local.lista):
            raise ErrorNvd(_SIN_BASE)
        return self.local

    def buscar_productos(self, texto: str, refrescar: bool = False,
                         progreso: Optional[Progreso] = None) -> BusquedaProductos:
        return self._origen().buscar_productos(texto, refrescar, progreso)

    def versiones(self, producto: Cpe, refrescar: bool = False,
                  progreso: Optional[Progreso] = None) -> List[Cpe]:
        return self._origen().versiones(producto, refrescar, progreso)

    def cves_de_version(self, cpe: Cpe, refrescar: bool = False,
                        progreso: Optional[Progreso] = None) -> List[Cve]:
        return self._origen().cves_de_version(cpe, refrescar, progreso)

    def cves_de_rama(self, rama: Rama, refrescar: bool = False,
                     progreso: Optional[Progreso] = None) -> List[Cve]:
        return self._origen().cves_de_rama(rama, refrescar, progreso)

    def cve(self, cve_id: str, refrescar: bool = False) -> Optional[Cve]:
        return self._origen().cve(cve_id, refrescar)
