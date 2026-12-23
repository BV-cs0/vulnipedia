"""Hallazgos guardados (lo que encontraste en un CTF, una auditoría o un programa de bug bounty)."""
import os
import sqlite3
from dataclasses import dataclass, fields
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional

ESTADOS = ("Por confirmar", "Confirmado", "Reportado", "Descartado")
CAMPOS_EDITABLES = ("objetivo", "producto", "version", "cve", "cwe", "gravedad", "estado", "notas")
VERSION_ESQUEMA = 1

_ESQUEMA = """
CREATE TABLE IF NOT EXISTS hallazgos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    creado TEXT NOT NULL,
    objetivo TEXT NOT NULL DEFAULT '',
    producto TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    cve TEXT NOT NULL DEFAULT '',
    cwe TEXT NOT NULL DEFAULT '',
    gravedad TEXT NOT NULL DEFAULT '',
    estado TEXT NOT NULL DEFAULT 'Por confirmar',
    notas TEXT NOT NULL DEFAULT ''
)"""


@dataclass(frozen=True)
class Hallazgo:
    id: int
    creado: str
    objetivo: str
    producto: str
    version: str
    cve: str
    cwe: str
    gravedad: str
    estado: str
    notas: str


def _limpiar(cambios: Dict[str, str]) -> Dict[str, str]:
    desconocidos = set(cambios) - set(CAMPOS_EDITABLES)
    if desconocidos:
        raise ValueError(f"Campos que no existen: {', '.join(sorted(desconocidos))}")
    limpios = {k: str(v if v is not None else "").strip() for k, v in cambios.items()}
    if "estado" in limpios and limpios["estado"] not in ESTADOS:
        raise ValueError(f"Estado no válido: {limpios['estado']}")
    return limpios


class Hallazgos:
    def __init__(self, ruta: Path, reloj: Callable[[], datetime] = datetime.now):
        self.ruta = Path(ruta)
        self._reloj = reloj
        self.ruta.parent.mkdir(parents=True, exist_ok=True)
        nueva = not self.ruta.exists()
        with self._conectar() as conexion:
            version = conexion.execute("PRAGMA user_version").fetchone()[0]
            if version < VERSION_ESQUEMA:
                conexion.execute(_ESQUEMA)
                conexion.execute(f"PRAGMA user_version = {VERSION_ESQUEMA:d}")
        if nueva and os.name == "posix":
            os.chmod(self.ruta, 0o600)      # objetivos y fallos encontrados: solo para ti

    def _conectar(self) -> sqlite3.Connection:
        conexion = sqlite3.connect(self.ruta)
        conexion.row_factory = sqlite3.Row
        return conexion

    def _consultar(self, sql: str, parametros: Iterable = ()) -> List[Hallazgo]:
        with self._conectar() as conexion:
            filas = conexion.execute(sql, tuple(parametros)).fetchall()
        nombres = [f.name for f in fields(Hallazgo)]
        return [Hallazgo(**{n: fila[n] for n in nombres}) for fila in filas]

    def crear(self, **datos: str) -> Hallazgo:
        limpios = _limpiar(datos)
        limpios.setdefault("estado", ESTADOS[0])
        columnas = ["creado", *limpios]
        valores = [self._reloj().isoformat(timespec="seconds"), *limpios.values()]
        marcas = ", ".join("?" for _ in columnas)
        with self._conectar() as conexion:
            cursor = conexion.execute(f"INSERT INTO hallazgos ({', '.join(columnas)}) VALUES ({marcas})", valores)
            nuevo_id = cursor.lastrowid
        return self.obtener(int(nuevo_id))     # type: ignore[return-value]

    def obtener(self, hallazgo_id: int) -> Optional[Hallazgo]:
        encontrados = self._consultar("SELECT * FROM hallazgos WHERE id = ?", (hallazgo_id,))
        return encontrados[0] if encontrados else None

    def listar(self, filtro_texto: str = "") -> List[Hallazgo]:
        """Los más recientes primero. El filtro busca en objetivo, producto, CVE, CWE y notas."""
        if not filtro_texto.strip():
            return self._consultar("SELECT * FROM hallazgos ORDER BY creado DESC, id DESC")
        patron = f"%{filtro_texto.strip()}%"
        sql = ("SELECT * FROM hallazgos WHERE objetivo LIKE ? OR producto LIKE ? OR cve LIKE ? "
               "OR cwe LIKE ? OR notas LIKE ? ORDER BY creado DESC, id DESC")
        return self._consultar(sql, (patron,) * 5)

    def actualizar(self, hallazgo_id: int, cambios: Dict[str, str]) -> Optional[Hallazgo]:
        limpios = _limpiar(cambios)
        if limpios:
            asignaciones = ", ".join(f"{k} = ?" for k in limpios)
            with self._conectar() as conexion:
                conexion.execute(f"UPDATE hallazgos SET {asignaciones} WHERE id = ?", [*limpios.values(), hallazgo_id])
        return self.obtener(hallazgo_id)

    def borrar(self, hallazgo_id: int) -> bool:
        with self._conectar() as conexion:
            return conexion.execute("DELETE FROM hallazgos WHERE id = ?", (hallazgo_id,)).rowcount > 0


def _celda(texto: str) -> str:
    return (texto or "—").replace("|", "\\|").replace("\n", " ")


def exportar_markdown(hallazgos: Iterable[Hallazgo], nombre_cwe: Callable[[str], str] = lambda _: "") -> str:
    """Un informe en Markdown con una sección por hallazgo."""
    partes = ["# Hallazgos", ""]
    for h in hallazgos:
        titulo = h.cve or h.cwe or "Hallazgo"
        cwe = f"{h.cwe} ({nombre_cwe(h.cwe)})" if h.cwe and nombre_cwe(h.cwe) else h.cwe
        partes += [f"## {titulo} en {h.objetivo or 'objetivo sin indicar'}", "",
                   "| Campo | Valor |", "|---|---|",
                   f"| Producto | {_celda(h.producto)} |", f"| Versión | {_celda(h.version)} |",
                   f"| CVE | {_celda(h.cve)} |", f"| CWE | {_celda(cwe)} |",
                   f"| Gravedad | {_celda(h.gravedad)} |", f"| Estado | {_celda(h.estado)} |",
                   f"| Fecha | {_celda(h.creado[:10])} |", ""]
        if h.notas.strip():
            partes += [h.notas.strip(), ""]
    return "\n".join(partes).rstrip() + "\n"
