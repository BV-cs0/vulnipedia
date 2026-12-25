"""Caché en disco de las respuestas de NVD y CISA: un JSON por consulta, con fecha de caducidad."""
import hashlib
import json
import math
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Optional, Tuple

HORA = 3600
DIA = 24 * HORA


class Cache:
    def __init__(self, carpeta: Path, reloj: Callable[[], float] = time.time):
        self.carpeta = Path(carpeta)
        self._reloj = reloj

    def _ruta(self, clave: str) -> Path:
        return self.carpeta / (hashlib.sha256(clave.encode("utf-8")).hexdigest() + ".json")

    def leer(self, clave: str, vida_segundos: float) -> Optional[Any]:
        """Lo guardado con esa clave si tiene menos de `vida_segundos`; si no (o está roto), None."""
        copia = self.leer_cualquiera(clave)
        if copia is None or self._reloj() - copia[1] > vida_segundos:
            return None
        return copia[0]

    def leer_cualquiera(self, clave: str) -> Optional[Tuple[Any, float]]:
        """Datos y fecha Unix de descarga, aunque la copia haya caducado."""
        ruta = self._ruta(clave)
        try:
            with open(ruta, encoding="utf-8") as f:
                guardado = json.load(f)
        except (OSError, ValueError, RecursionError):
            return None
        if not isinstance(guardado, dict) or guardado.get("clave") != clave:
            return None
        try:
            fecha = float(guardado.get("guardado"))
        except (ValueError, TypeError, OverflowError):
            return None
        return (guardado.get("datos"), fecha) if math.isfinite(fecha) else None

    def guardar(self, clave: str, datos: Any) -> None:
        """Guarda de forma atómica (archivo temporal + renombrar) para no dejar un JSON a medias."""
        self.carpeta.mkdir(parents=True, exist_ok=True)
        contenido = {"clave": clave, "guardado": self._reloj(), "datos": datos}
        descriptor, temporal = tempfile.mkstemp(dir=self.carpeta, suffix=".tmp")
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as f:
                json.dump(contenido, f, ensure_ascii=False)
            os.replace(temporal, self._ruta(clave))
        except BaseException:
            Path(temporal).unlink(missing_ok=True)
            raise
