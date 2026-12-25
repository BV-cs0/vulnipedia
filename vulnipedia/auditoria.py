"""Fuente y fecha del informe comunes a la consola y a la ventana."""
from datetime import datetime, timezone
from typing import Any

from .informe_pdf import DatosAuditoria
from .nvd import ErrorNvd


def fecha_local(iso: str, formato: str = "%d/%m/%Y %H:%M") -> str:
    """«2026-12-25T13:00:00+00:00» → «25/12/2026 14:00» en la hora del equipo. Vacío si no se entiende."""
    try:
        fecha = datetime.fromisoformat((iso or "").strip().replace("Z", "+00:00"))
        if fecha.tzinfo is None:
            fecha = fecha.replace(tzinfo=timezone.utc)
        return fecha.astimezone().strftime(formato)
    except (ValueError, OverflowError, OSError):
        return ""


def aviso_de(nvd: Any) -> str:
    """El aviso de la fuente (base caducada…), si la fuente ya lo ofrece."""
    aviso = getattr(nvd, "aviso", "")
    return aviso if isinstance(aviso, str) else ""


def fuente_de_datos(nvd: Any) -> str:
    """«NVD en línea» o «Base sin conexión (actualizada el 25/12/2026 14:00)». Lee la base: en segundo plano."""
    if getattr(nvd, "usa_local", False) is not True:
        return "NVD en línea"
    local = getattr(nvd, "local", None)
    try:
        fecha = fecha_local(local.estado().actualizada) if local is not None else ""
    except ErrorNvd:
        fecha = ""
    return f"Base sin conexión (actualizada el {fecha})" if fecha else "Base sin conexión"


def datos_auditoria(nvd: Any, organizacion: str, auditor: str) -> DatosAuditoria:
    return DatosAuditoria(organizacion=organizacion, auditor=auditor, fuente_datos=fuente_de_datos(nvd),
                          aviso_datos=aviso_de(nvd))
