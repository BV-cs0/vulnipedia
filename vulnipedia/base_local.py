"""Copia SQLite de los catálogos públicos. Cada consulta usa su propia instantánea."""
import json
import os
import re
import sqlite3
import unicodedata
import zlib
from contextlib import closing, contextmanager
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from . import filtro, versiones
from .bloqueo import Ocupado, bloqueo
from .cpe import COMODINES, Cpe, partir
from .epss import Epss
from .modelos import Coincidencia, Cve, Producto, Rama, cve_de_json
from .red import carpeta_privada
from .nvd import (PRODUCTOS_POR_BUSQUEDA, BusquedaProductos, ErrorNvd, Progreso, es_id_cve,
                  quitar_version, separar_version, titulo_ingles)

_ESQUEMA = """
PRAGMA journal_mode=WAL;
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS meta (clave TEXT PRIMARY KEY, valor TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cves (id TEXT PRIMARY KEY, publicado TEXT, modificado TEXT, datos BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS coincidencias (
    cve_id TEXT NOT NULL, producto TEXT NOT NULL, version TEXT NOT NULL, actualizacion TEXT NOT NULL,
    desde_incluida TEXT, desde_excluida TEXT, hasta_incluida TEXT, hasta_excluida TEXT);
CREATE INDEX IF NOT EXISTS coincidencias_producto ON coincidencias(producto);
CREATE INDEX IF NOT EXISTS coincidencias_cve ON coincidencias(cve_id);
CREATE TABLE IF NOT EXISTS productos (producto TEXT PRIMARY KEY, titulo TEXT NOT NULL, entradas INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS cpes (producto TEXT NOT NULL, version TEXT NOT NULL, actualizacion TEXT NOT NULL,
    PRIMARY KEY (producto, version, actualizacion)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS epss (cve TEXT PRIMARY KEY, probabilidad REAL NOT NULL, percentil REAL NOT NULL)
    WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS rechazados (id TEXT PRIMARY KEY, modificado TEXT NOT NULL) WITHOUT ROWID;
INSERT OR IGNORE INTO meta VALUES ('esquema','1'), ('estado','vacia');
COMMIT;
"""
_LIMITES = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
_CAMPOS = ("criteria", "vulnerable") + _LIMITES
_INVISIBLES = ("Cc", "Cf", "Cs")
MAX_TEXTO_BUSQUEDA = 200
MAX_PALABRAS_BUSQUEDA = 8
_DANADA = ("La base sin conexión está dañada. Bórrala en Ajustes → Base sin conexión "
           "y descárgala de nuevo.")


@dataclass(frozen=True)
class EstadoBase:
    existe: bool
    estado: str
    cves: int
    productos: int
    epss: int
    actualizada: str
    tamano_bytes: int


def mensaje_sqlite(error: BaseException) -> str:
    """Un error de SQLite explicado: disco lleno, base dañada, ocupada u otro."""
    texto = str(error).lower()
    if "full" in texto:
        return "No queda espacio en el disco para la base sin conexión. Libera espacio y vuelve a intentarlo."
    if any(marca in texto for marca in ("malformed", "not a database", "corrupt", "no such table")):
        return _DANADA
    if "locked" in texto or "busy" in texto:
        return "La base sin conexión está ocupada por otra ventana. Inténtalo dentro de un momento."
    return "No se puede leer la base sin conexión. Comprueba su estado en Ajustes."


def _quitar_invisibles(texto: str) -> str:
    return "".join(c for c in texto if unicodedata.category(c) not in _INVISIBLES)


def _limpiar(texto: str) -> str:
    return _quitar_invisibles(" ".join(texto.split()))


def _sanear(valor: Any) -> Any:
    """Copia con los textos sin caracteres de control, de formato ni sustitutos sueltos («Cs»)."""
    if isinstance(valor, str):
        return _quitar_invisibles(valor)
    if isinstance(valor, dict):
        return {_sanear(k): _sanear(v) for k, v in valor.items()}
    if isinstance(valor, list):
        return [_sanear(v) for v in valor]
    return valor


def _metrica(metricas: dict) -> dict:
    for nombre in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        lista = metricas.get(nombre)
        if lista:
            return {nombre: [_sanear(next((m for m in lista if m.get("type") == "Primary"), lista[0]))]}
    return {}


def _coincidencia(m: dict) -> dict:
    return {k: _sanear(m[k]) for k in _CAMPOS if k in m}


def _recortar(cve: dict) -> dict:
    datos = {k: cve[k] for k in ("id", "published", "lastModified") if k in cve}
    datos["weaknesses"] = _sanear(cve.get("weaknesses") or [])
    datos["descriptions"] = [{"lang": "en", "value": _limpiar(d["value"])}
                             for d in cve.get("descriptions") or () if d.get("lang") == "en"][:1]
    datos["metrics"] = _metrica(cve.get("metrics") or {})
    datos["references"] = [{"url": _limpiar(r.get("url", "")),
                            "tags": [_limpiar(t) for t in r.get("tags") or ()]}
                           for r in cve.get("references") or ()]
    datos["configurations"] = [
        {"nodes": [{"cpeMatch": [_coincidencia(m) for m in n.get("cpeMatch") or ()]}
                   for n in config.get("nodes") or ()]}
        for config in cve.get("configurations") or ()]
    return datos


def _filas(datos: dict) -> Iterator[tuple]:
    for config in datos["configurations"]:
        for nodo in config["nodes"]:
            for m in nodo["cpeMatch"]:
                if m.get("vulnerable") is True:
                    cpe = partir(m.get("criteria", ""))
                    if cpe:
                        yield (datos["id"], cpe.clave_producto, cpe.version, cpe.actualizacion,
                               *(m.get(k) for k in _LIMITES))


def _modificado_guardado(db: sqlite3.Connection, identificador: str) -> str:
    fila = db.execute("""SELECT max(modificado) FROM (SELECT modificado FROM cves WHERE id=?
                         UNION ALL SELECT modificado FROM rechazados WHERE id=?)""",
                      (identificador, identificador)).fetchone()
    return fila[0] or ""


def guardar_cve(db: sqlite3.Connection, cve: dict) -> Tuple[int, int]:
    """Devuelve altas y bajas reales, sin contar como altas las modificaciones.

    Solo se aplica si su `lastModified` es igual o posterior al ya guardado (también el de un rechazo):
    un fichero de año más viejo nunca deshace un cambio ni resucita un CVE rechazado."""
    identificador = cve["id"]
    if not es_id_cve(identificador) or identificador != identificador.strip().upper():
        raise ValueError("Identificador de CVE incorrecto.")
    modificado = cve.get("lastModified")
    modificado = modificado if isinstance(modificado, str) else ""
    if modificado < _modificado_guardado(db, identificador):
        return 0, 0
    parametros = (identificador,)
    db.execute("DELETE FROM coincidencias WHERE cve_id=?", parametros)
    if cve.get("vulnStatus") == "Rejected":
        db.execute("INSERT OR REPLACE INTO rechazados VALUES (?,?)", (identificador, modificado))
        return 0, db.execute("DELETE FROM cves WHERE id=?", parametros).rowcount
    db.execute("DELETE FROM rechazados WHERE id=?", parametros)
    datos = _recortar(cve)
    comprimido = zlib.compress(json.dumps(datos, separators=(",", ":")).encode())
    fila = (identificador, cve.get("published", "")[:10], modificado, comprimido)
    alta = db.execute("INSERT OR IGNORE INTO cves VALUES (?,?,?,?)", fila).rowcount
    if not alta:
        db.execute("UPDATE cves SET publicado=?, modificado=?, datos=? WHERE id=?", fila[1:] + parametros)
    db.executemany("INSERT INTO coincidencias VALUES (?,?,?,?,?,?,?,?)", _filas(datos))
    return alta, 0


def guardar_cpe(db: sqlite3.Connection, datos: dict) -> None:
    if datos.get("deprecated"):
        return
    cpe = partir(_quitar_invisibles(datos["cpeName"]))
    if not cpe:
        return
    titulo = quitar_version(titulo_ingles(datos), cpe.version) or cpe.producto
    db.execute("""INSERT INTO productos VALUES (?,?,1)
                  ON CONFLICT(producto) DO UPDATE SET entradas=entradas+1""",
               (cpe.clave_producto, _limpiar(titulo)))
    if cpe.version not in COMODINES:
        db.execute("INSERT OR IGNORE INTO cpes VALUES (?,?,?)",
                   (cpe.clave_producto, cpe.version, cpe.actualizacion))


def _coincide(objetivo: filtro.Objetivo, version: str, actualizacion: str, *limites: Optional[str]) -> bool:
    if isinstance(objetivo, Rama):
        if version in COMODINES:
            return filtro.se_solapa(Coincidencia("", True, *limites), objetivo)
        completa = version if actualizacion in COMODINES else version + actualizacion
        return versiones.en_rango(completa, objetivo.desde, hasta_excluida=objetivo.hasta)
    if version in COMODINES:
        return versiones.en_rango(objetivo.version_completa, *limites)
    return (versiones.comparar(version, objetivo.version) == 0
            and filtro._misma_actualizacion(replace(objetivo, actualizacion=actualizacion), objetivo))


def _tandas(ids: Sequence[str]) -> Iterator[Tuple[str, Sequence[str]]]:
    for inicio in range(0, len(ids), 800):
        grupo = ids[inicio:inicio + 800]
        yield ",".join("?" for _ in grupo), grupo


def _leer(datos: bytes) -> Cve:
    return cve_de_json(json.loads(zlib.decompress(datos)))


def _sin_versiones(palabras: Sequence[str]) -> List[str]:
    """«drupal 8» → «drupal»: un número de versión nunca filtra productos (ocultaría el núcleo de Drupal)."""
    nombres = [p for p in palabras if not re.fullmatch(r"\d+(?:\.\d+)*", p)]
    return nombres or list(palabras)


def _buscar(db: sqlite3.Connection, palabras: Sequence[str]) -> BusquedaProductos:
    if not palabras:
        return BusquedaProductos((), 0, 0)
    condicion = " AND ".join("instr(plegar(titulo || ' ' || substr(producto,3)), ?) > 0" for _ in palabras)
    consulta = f"""SELECT producto, titulo, entradas, sum(entradas) OVER () FROM productos
                   WHERE {condicion} ORDER BY entradas DESC, producto LIMIT ?"""
    productos = []
    total = 0
    for nombre, titulo, entradas, total in db.execute(consulta, (*palabras, PRODUCTOS_POR_BUSQUEDA)):
        cpe = partir("cpe:2.3:" + nombre)
        if cpe:
            productos.append(Producto(cpe, titulo, entradas))
    return BusquedaProductos(tuple(productos), sum(p.entradas for p in productos), total)


def _crear_fichero(ruta: Path) -> None:
    """La base nace con permisos 0600 antes de que SQLite la abra (y sus -wal/-shm heredan esos permisos)."""
    try:
        descriptor = os.open(ruta, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except FileExistsError:
        return
    os.close(descriptor)


class BaseLocal:
    def __init__(self, ruta: Path) -> None:
        self.ruta = Path(ruta)

    def _existe(self) -> bool:
        return self.ruta.is_file() and self.ruta.stat().st_size > 0

    @contextmanager
    def escritura(self) -> Iterator[sqlite3.Connection]:
        """Conexión en modo autocommit: las transacciones se abren con `BEGIN IMMEDIATE` explícito."""
        try:
            carpeta_privada(self.ruta.parent)
            _crear_fichero(self.ruta)
            db = sqlite3.connect(self.ruta, timeout=30, isolation_level=None)
        except (OSError, sqlite3.Error) as error:
            raise ErrorNvd(mensaje_sqlite(error)) from error
        with closing(db):
            try:
                db.executescript(_ESQUEMA)
                esquema = dict(db.execute("SELECT * FROM meta")).get("esquema")
            except sqlite3.Error as error:
                if db.in_transaction:
                    db.rollback()
                raise ErrorNvd(mensaje_sqlite(error)) from error
            if esquema != "1":
                raise ErrorNvd("El formato de la base sin conexión no es compatible.")
            yield db

    @contextmanager
    def _lectura(self) -> Iterator[sqlite3.Connection]:
        try:
            uri = self.ruta.resolve().as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True, timeout=30, isolation_level=None)) as db:
                db.execute("PRAGMA query_only=ON")
                db.execute("BEGIN")
                yield db
        except sqlite3.Error as error:
            raise ErrorNvd(mensaje_sqlite(error)) from error
        except (zlib.error, ValueError, OSError, KeyError, TypeError) as error:
            raise ErrorNvd(_DANADA) from error

    def metadatos(self) -> Dict[str, str]:
        if not self._existe():
            return {}
        with self._lectura() as db:
            return dict(db.execute("SELECT clave, valor FROM meta"))

    @property
    def lista(self) -> bool:
        """Lanza ErrorNvd si la base existe pero está dañada."""
        if not self._existe():
            return False
        with self._lectura() as db:
            return bool(db.execute("""SELECT 1 FROM meta WHERE clave='estado' AND valor='completa'
                                      AND EXISTS (SELECT 1 FROM cves)""").fetchone())

    def estado(self) -> EstadoBase:
        if not self._existe():
            return EstadoBase(False, "vacia", 0, 0, 0, "", 0)
        with self._lectura() as db:
            meta = dict(db.execute("SELECT * FROM meta"))
            cantidades = db.execute("""SELECT (SELECT count(*) FROM cves), (SELECT count(*) FROM productos),
                                              (SELECT count(*) FROM epss)""").fetchone()
            return EstadoBase(True, meta["estado"], *cantidades, meta.get("actualizada", ""),
                              self.ruta.stat().st_size)

    def buscar_productos(self, texto: str, refrescar: bool = False,
                         progreso: Optional[Progreso] = None) -> BusquedaProductos:
        texto = _limpiar(texto or "").casefold()
        if not texto:
            return BusquedaProductos((), 0, 0)
        if len(texto) > MAX_TEXTO_BUSQUEDA or len(texto.split()) > MAX_PALABRAS_BUSQUEDA:
            raise ErrorNvd(f"Acorta la búsqueda de productos: como mucho {MAX_TEXTO_BUSQUEDA} caracteres "
                           f"y {MAX_PALABRAS_BUSQUEDA} palabras.")
        with self._lectura() as db:
            db.create_function("plegar", 1, str.casefold, deterministic=True)
            resultado = _buscar(db, _sin_versiones(texto.split()))
            separado = separar_version(texto)
            if not resultado.productos and texto != separado:
                resultado = _buscar(db, _sin_versiones(separado.split()))
            return resultado

    def versiones(self, producto: Cpe, refrescar: bool = False,
                  progreso: Optional[Progreso] = None) -> List[Cpe]:
        with self._lectura() as db:
            filas = db.execute("SELECT version, actualizacion FROM cpes WHERE producto=?", (producto.clave_producto,))
            lista = [replace(producto, version=v, actualizacion=a) for v, a in filas]
        return sorted(lista, key=lambda c: (versiones.clave(c.version), c.actualizacion not in COMODINES,
                                            c.actualizacion))

    def _candidatos(self, objetivo: filtro.Objetivo, producto: str) -> List[Cve]:
        consulta = """SELECT cve_id, version, actualizacion, desde_incluida, desde_excluida,
                             hasta_incluida, hasta_excluida FROM coincidencias WHERE producto=?"""
        coincide = lru_cache(maxsize=16384)(_coincide)
        resultado = []
        with self._lectura() as db:
            ids = set()
            for fila in db.execute(consulta, (producto,)):
                if fila[0] not in ids and coincide(objetivo, *fila[1:]):
                    ids.add(fila[0])
            for marcas, grupo in _tandas(tuple(ids)):
                filas = db.execute(f"SELECT datos FROM cves WHERE id IN ({marcas})", grupo)
                resultado.extend(_leer(f[0]) for f in filas)
        return sorted(resultado, key=lambda c: (c.publicado, c.id))

    def cves_de_version(self, cpe: Cpe, refrescar: bool = False,
                        progreso: Optional[Progreso] = None) -> List[Cve]:
        return self._candidatos(cpe, cpe.clave_producto)

    def cves_de_rama(self, rama: Rama, refrescar: bool = False,
                     progreso: Optional[Progreso] = None) -> List[Cve]:
        return self._candidatos(rama, rama.producto.clave_producto)

    def cve(self, cve_id: str, refrescar: bool = False) -> Optional[Cve]:
        cve_id = (cve_id or "").strip().upper()
        if not es_id_cve(cve_id):
            raise ErrorNvd(f"«{cve_id}» no es un identificador de CVE (tiene que ser como CVE-2018-7600).")
        with self._lectura() as db:
            fila = db.execute("SELECT datos FROM cves WHERE id=?", (cve_id,)).fetchone()
            return _leer(fila[0]) if fila else None

    def epss(self, cve_ids: Sequence[str]) -> Dict[str, Epss]:
        resultado = {}
        with self._lectura() as db:
            meta = dict(db.execute("SELECT * FROM meta"))
            fecha = meta.get("epss_calculada") or meta.get("epss_fecha", "")[:10]
            for marcas, grupo in _tandas(cve_ids):
                filas = db.execute(f"SELECT * FROM epss WHERE cve IN ({marcas})", grupo)
                resultado.update({c: Epss(p, q, fecha) for c, p, q in filas})
        return resultado

    def borrar(self) -> None:
        """No lee la base (puede estar dañada): solo toma el mismo bloqueo que la actualización."""
        try:
            with bloqueo(self.ruta):
                for sufijo in ("", "-wal", "-shm"):
                    Path(str(self.ruta) + sufijo).unlink(missing_ok=True)
        except Ocupado as error:
            raise ErrorNvd("Espera a que termine la actualización antes de borrar la base.") from error
        except OSError as error:
            raise ErrorNvd("No se pudo borrar la base. Comprueba los permisos y cierra las demás ventanas.") from error
