"""Caché en disco de las respuestas de NVD y CISA: un JSON por consulta, con fecha de caducidad."""
import hashlib
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Optional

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
        ruta = self._ruta(clave)
        try:
            with open(ruta, encoding="utf-8") as f:
                guardado = json.load(f)
        except (OSError, ValueError, RecursionError):
            return None
        if not isinstance(guardado, dict) or guardado.get("clave") != clave:
            return None
        if self._reloj() - float(guardado.get("guardado", 0)) > vida_segundos:
            return None
        return guardado.get("datos")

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
