"""Revisiones de CVE por equipo, puerto y protocolo."""
import os
import re
import sqlite3
import unicodedata
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, Iterable, Optional, Tuple

ESTADOS = ("", "Revisado", "Confirmado", "Falso positivo")
Clave = Tuple[str, int, str, str]
VERSION_ESQUEMA = 1

_ESQUEMA = """
CREATE TABLE IF NOT EXISTS revisiones (
    host TEXT NOT NULL,
    puerto INTEGER NOT NULL,
    protocolo TEXT NOT NULL,
    cve TEXT NOT NULL,
    estado TEXT NOT NULL,
    nota TEXT NOT NULL,
    fecha TEXT NOT NULL,
    PRIMARY KEY (host, puerto, protocolo, cve)
)"""
_POR_CLAVE = " WHERE host = ? AND puerto = ? AND protocolo = ? AND cve = ?"
_GUARDAR = """
INSERT INTO revisiones (host, puerto, protocolo, cve, estado, nota, fecha)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(host, puerto, protocolo, cve) DO UPDATE SET
    estado = excluded.estado, nota = excluded.nota, fecha = excluded.fecha
"""


@dataclass(frozen=True)
class Revision:
    host: str
    puerto: int
    protocolo: str
    cve: str
    estado: str
    nota: str
    fecha: str


def marca(estado: str) -> str:
    return {"Revisado": "✓", "Confirmado": "!", "Falso positivo": "✗"}.get(estado, "")


def _validar(clave: Clave, estado: str, nota: str) -> None:
    host, puerto, protocolo, cve = clave
    if not isinstance(host, str) or not host.strip() or len(host) > 255:
        raise ValueError("El equipo debe tener un nombre de 1 a 255 caracteres.")
    if type(puerto) is not int or not 0 <= puerto <= 65535:
        raise ValueError("El puerto debe ser un entero entre 0 y 65535.")
    if not isinstance(protocolo, str) or len(protocolo) > 40:
        raise ValueError("El protocolo debe ser un texto de hasta 40 caracteres.")
    if not isinstance(cve, str) or not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve):
        raise ValueError("Identificador CVE no válido.")
    if estado not in ESTADOS:
        raise ValueError("Estado de revisión no válido.")
    if not isinstance(nota, str) or len(nota) > 2000:
        raise ValueError("La nota debe ser un texto de hasta 2000 caracteres.")
    if any(unicodedata.category(c) == "Cc" and c not in "\n\t" for c in nota):
        raise ValueError("La nota contiene caracteres de control no permitidos.")


class Revisiones:
    def __init__(self, ruta: Path, reloj: Callable[[], datetime] = datetime.now) -> None:
        self.ruta = Path(ruta)
        self._reloj = reloj
        self.ruta.parent.mkdir(parents=True, exist_ok=True)
        nueva = not self.ruta.exists()
        with closing(sqlite3.connect(self.ruta)) as conexion, conexion:
            if nueva and os.name == "posix":
                os.chmod(self.ruta, 0o600)
            version = conexion.execute("PRAGMA user_version").fetchone()[0]
            if version < VERSION_ESQUEMA:
                conexion.execute(_ESQUEMA)
                conexion.execute(f"PRAGMA user_version = {VERSION_ESQUEMA:d}")

    def obtener(self, host: str, puerto: int, protocolo: str, cve: str) -> Optional[Revision]:
        clave = (host, puerto, protocolo, cve)
        with closing(sqlite3.connect(self.ruta)) as conexion:
            fila = conexion.execute("SELECT * FROM revisiones" + _POR_CLAVE, clave).fetchone()
        return Revision(*fila) if fila else None

    def guardar(self, host: str, puerto: int, protocolo: str, cve: str,
                estado: str, nota: str) -> Optional[Revision]:
        clave = (host, puerto, protocolo, cve)
        _validar(clave, estado, nota)
        if not estado and not nota:
            self.borrar(*clave)
            return None
        fecha = self._reloj().isoformat(timespec="seconds")
        valores = (*clave, estado, nota, fecha)
        with closing(sqlite3.connect(self.ruta)) as conexion, conexion:
            conexion.execute(_GUARDAR, valores)
        return Revision(*valores)

    def de_equipos(self, hosts: Iterable[str]) -> Dict[Clave, Revision]:
        equipos = list(dict.fromkeys(hosts))
        resultado: Dict[Clave, Revision] = {}
        with closing(sqlite3.connect(self.ruta)) as conexion:
            for inicio in range(0, len(equipos), 500):
                lote = equipos[inicio:inicio + 500]
                parametros = ", ".join("?" for _ in lote)
                sql = f"SELECT * FROM revisiones WHERE host IN ({parametros})"
                for fila in conexion.execute(sql, lote):
                    revision = Revision(*fila)
                    resultado[(revision.host, revision.puerto, revision.protocolo, revision.cve)] = revision
        return resultado

    def borrar(self, host: str, puerto: int, protocolo: str, cve: str) -> bool:
        clave = (host, puerto, protocolo, cve)
        with closing(sqlite3.connect(self.ruta)) as conexion, conexion:
            return conexion.execute("DELETE FROM revisiones" + _POR_CLAVE, clave).rowcount > 0
