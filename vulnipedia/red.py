"""Descargas HTTPS con tope de tamaño, comunes a NVD y KEV."""
import http.client
import urllib.request

MAX_BYTES = 200 * 1024 * 1024       # ninguna respuesta legítima de NVD o de la CISA se acerca a esto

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
