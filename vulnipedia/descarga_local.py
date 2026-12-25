"""Actualización transaccional desde los ficheros públicos de NVD y FIRST.

El SHA-256 del `.meta` llega por el mismo canal que el fichero: solo detecta corrupción o cortes.
La confianza en el contenido es la del TLS de nvd.nist.gov (las redirecciones se limitan en `red`).
"""
import csv
import gzip
import io
import os
import re
import secrets
import shutil
import sqlite3
import tarfile
import time
import zlib
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple, Union
from urllib.error import HTTPError

from . import red
from .base_local import BaseLocal, guardar_cpe, guardar_cve, mensaje_sqlite
from .bloqueo import Ocupado, bloqueo
from .epss import epss_de_dato
from .lector_json import DemasiadoGrande, Tramo, Verificador, elementos_de_lista, lineas_acotadas
from .nvd import ErrorNvd
from .rutas import carpeta_cache

_CVE = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-"
_CPE = "https://nvd.nist.gov/feeds/json/cpe/2.0/nvdcpe-2.0"
_EPSS = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
_OCUPADA = "Ya se está actualizando la base en otra ventana o en segundo plano."
MAX_META = 4096                     # bytes de un .meta
TOPE_DESCARGA = 300 << 20           # comprimido, por fichero
TOPE_CVE = 3 << 29                  # descomprimido, por año o «modified»: 1,5 GB (2026 ya ocupaba 705 MB)
TOPE_CPE = 2 << 30                  # descomprimido, el .tar entero
TOPE_EPSS = 100 << 20
MAX_FILAS_EPSS = 1_000_000
MAX_LINEA_EPSS = 1024
MAX_MIEMBROS_CPE = 100
_RE_MIEMBRO = re.compile(r"nvdcpe-2\.0-chunks/nvdcpe-2\.0-chunk-\d{5}\.json")
_CARPETA_CPE = "nvdcpe-2.0-chunks"
_NUNCA = datetime.min.replace(tzinfo=timezone.utc)
Cancelar = Callable[[], bool]
LeerMeta = Callable[[str], Union[str, bytes, dict]]


class ErrorActualizacion(Exception):
    """La actualización no ha terminado. Se conservan los ficheros ya verificados."""


class _Cancelada(ErrorActualizacion):
    """Interrupción solicitada por el usuario."""


class _FirmaIncorrecta(ErrorActualizacion):
    """El contenido no coincide con el tamaño o el SHA-256 del .meta."""


@dataclass(frozen=True)
class Paso:
    texto: str
    hecho: int = 0
    total: Optional[int] = None


@dataclass(frozen=True)
class Informe:
    cves_nuevos: int = 0
    cves_borrados: int = 0
    ficheros: int = 0
    avisos: Tuple[str, ...] = ()


@dataclass(frozen=True)
class MetaFichero:
    firma: str
    tamano: int
    fecha: str          # lastModifiedDate tal como viene


def ahora_utc() -> datetime:
    return datetime.now(timezone.utc)


def fecha_utc(texto: str) -> datetime:
    try:
        fecha = datetime.fromisoformat(texto.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return _NUNCA
    return fecha.astimezone(timezone.utc) if fecha.tzinfo else fecha.replace(tzinfo=timezone.utc)


def _leer_meta(url: str) -> bytes:
    with red.abrir_descarga(url, 60) as respuesta:
        return respuesta.read(MAX_META + 1)


def _campos_meta(datos: Union[str, bytes, dict]) -> Dict[str, str]:
    if isinstance(datos, (str, bytes)) and len(datos) > MAX_META:
        raise ErrorActualizacion("Los metadatos de NVD son demasiado grandes.")
    if isinstance(datos, bytes):
        datos = datos.decode("utf-8-sig")
    if isinstance(datos, str):
        pares = (linea.split(":", 1) for linea in datos.splitlines() if ":" in linea)
        datos = {clave.strip(): valor.strip() for clave, valor in pares}
    return {str(clave): str(valor).strip() for clave, valor in datos.items()}


def leer_metadatos(datos: Union[str, bytes, dict], tope: int) -> MetaFichero:
    """Valida el .meta: SHA-256 de 64 hex, tamaño entero positivo con tope y fecha válida."""
    campos = _campos_meta(datos)
    firma, tamano, fecha = campos.get("sha256", "").lower(), campos.get("size", ""), campos.get("lastModifiedDate", "")
    if (not re.fullmatch("[0-9a-f]{64}", firma) or not re.fullmatch("[0-9]{1,12}", tamano)
            or not 0 < int(tamano) <= tope or fecha_utc(fecha) == _NUNCA):
        raise ErrorActualizacion("Los metadatos de NVD no indican un tamaño, SHA-256 y fecha válidos.")
    return MetaFichero(firma, int(tamano), fecha)


def _comprobar(cancelado: Cancelar) -> None:
    if cancelado():
        raise _Cancelada("Actualización cancelada.")


def _exigir_formato(cabecera: Dict[str, Any], formato: str) -> None:
    if cabecera.get("format") != formato or cabecera.get("version") != "2.0":
        raise ErrorActualizacion("El fichero de NVD no tiene el formato esperado (format o version).")


def _validar_miembro(miembro: tarfile.TarInfo, vistos: Set[str]) -> None:
    """Solo los trozos JSON esperados (y su carpeta); enlaces, rutas raras o duplicados abortan."""
    if len(vistos) >= MAX_MIEMBROS_CPE or miembro.name in vistos:
        raise ErrorActualizacion("El diccionario CPE tiene ficheros repetidos o demasiados ficheros.")
    vistos.add(miembro.name)
    carpeta = miembro.isdir() and miembro.name.rstrip("/") == _CARPETA_CPE
    if not carpeta and not (miembro.isreg() and _RE_MIEMBRO.fullmatch(miembro.name)):
        raise ErrorActualizacion("El diccionario CPE contiene un fichero inesperado.")


def _diccionario(db: sqlite3.Connection, flujo: io.BufferedReader, limite: int,
                 cancelado: Cancelar) -> Verificador:
    """Devuelve el verificador del contenido de los miembros (NVD firma su concatenación)."""
    db.execute("DELETE FROM productos")
    db.execute("DELETE FROM cpes")
    contenido = Verificador(io.BytesIO(), limite, lambda: _comprobar(cancelado))
    vistos: Set[str] = set()
    with tarfile.open(fileobj=flujo, mode="r|") as tar:
        for miembro in tar:
            _validar_miembro(miembro, vistos)
            if miembro.isdir():
                continue
            archivo = tar.extractfile(miembro)
            if archivo is None:
                raise ErrorActualizacion("No se puede leer un fragmento del diccionario CPE.")
            cabecera: Dict[str, Any] = {}
            crudo = io.BufferedReader(Tramo(contenido, archivo))
            with archivo, io.TextIOWrapper(crudo, encoding="utf-8") as texto:
                for entrada in elementos_de_lista(texto, "products", cabecera=cabecera):
                    guardar_cpe(db, entrada["cpe"])
            _exigir_formato(cabecera, "NVD_CPE")
    while flujo.read(1 << 20):          # tarfile se detiene en el final lógico; el resto también cuenta
        pass
    if not db.execute("SELECT 1 FROM productos LIMIT 1").fetchone():
        raise ErrorActualizacion("El diccionario CPE está vacío.")
    return contenido


def _puntuaciones(db: sqlite3.Connection, flujo: io.BufferedReader) -> None:
    db.execute("DELETE FROM epss")
    with io.TextIOWrapper(flujo, encoding="utf-8-sig", newline="") as texto:
        comentario = texto.readline(MAX_LINEA_EPSS + 1)
        if not comentario.startswith("#") or not comentario.endswith("\n"):
            raise ErrorActualizacion("El CSV de EPSS no tiene la cabecera esperada.")
        fecha = re.search(r"\bscore_date:(\d{4}-\d{2}-\d{2})", comentario)
        _anotar(db, "epss_calculada", fecha.group(1) if fecha else "")
        filas = csv.reader(lineas_acotadas(texto, MAX_FILAS_EPSS + 1, MAX_LINEA_EPSS), strict=True)
        if next(filas, None) != ["cve", "epss", "percentile"]:
            raise ErrorActualizacion("El CSV de EPSS no tiene las columnas esperadas.")
        for fila in filas:
            par = epss_de_dato(dict(zip(("cve", "epss", "percentile"), fila))) if len(fila) == 3 else None
            if par is None:
                raise ErrorActualizacion("Hay una puntuación EPSS incorrecta.")
            db.execute("INSERT OR REPLACE INTO epss VALUES (?,?,?)", (par[0], par[1].probabilidad, par[1].percentil))
    if not db.execute("SELECT 1 FROM epss LIMIT 1").fetchone():
        raise ErrorActualizacion("El fichero EPSS está vacío.")


def _vulnerabilidades(db: sqlite3.Connection, flujo: io.BufferedReader, clave: str) -> Tuple[int, int]:
    nuevos = borrados = entradas = 0
    cabecera: Dict[str, Any] = {}
    with io.TextIOWrapper(flujo, encoding="utf-8") as texto:
        lista = elementos_de_lista(texto, "vulnerabilities", cabecera=cabecera)
        for entradas, entrada in enumerate(lista, 1):
            alta, baja = guardar_cve(db, entrada["cve"])
            nuevos += alta
            borrados += baja
    _exigir_formato(cabecera, "NVD_CVE")
    if not entradas and clave != "modified":
        raise ErrorActualizacion("El fichero anual de CVE está vacío.")
    return nuevos, borrados


def _importar(db: sqlite3.Connection, ruta: Path, clave: str, meta: Optional[MetaFichero],
              cancelado: Cancelar) -> Tuple[int, int]:
    """Lee hasta el final y comprueba tamaño y SHA-256 antes de que se pueda hacer COMMIT."""
    resultado, miembros = (0, 0), None
    limite = TOPE_CPE if clave == "cpe" else TOPE_EPSS if meta is None else meta.tamano
    with gzip.open(ruta, "rb") as origen:
        verificador = Verificador(origen, limite, lambda: _comprobar(cancelado))
        with io.BufferedReader(verificador, 1 << 16) as flujo:
            if clave == "cpe":
                miembros = _diccionario(db, flujo, meta.tamano, cancelado)
            elif clave == "epss":
                _puntuaciones(db, flujo)
            else:
                resultado = _vulnerabilidades(db, flujo, clave)
    # NVD firma la concatenación de los trozos del CPE; se acepta también la firma del .tar entero.
    firmado = (meta.tamano, meta.firma) if meta else ()
    if meta and not verificador.coincide(*firmado) and not (miembros is not None and miembros.coincide(*firmado)):
        raise _FirmaIncorrecta("No coincide el tamaño o el SHA-256 del fichero de NVD.")
    return resultado


def _anotar(db: sqlite3.Connection, clave: str, valor: str) -> None:
    db.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (clave, valor))


@contextmanager
def _sesion(base: BaseLocal) -> Iterator[sqlite3.Connection]:
    try:
        with bloqueo(base.ruta), base.escritura() as db:
            with db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("DELETE FROM meta WHERE clave='actualizando'")   # marca de la versión anterior
                meta = dict(db.execute("SELECT * FROM meta"))
                if meta["estado"] != "completa":
                    if "feed:2002" not in meta and shutil.disk_usage(base.ruta.parent).free < 2 << 30:
                        raise ErrorActualizacion("Se necesitan al menos 2 GB libres para descargar la base.")
                    _anotar(db, "estado", "a_medias")
            try:
                yield db
            finally:
                with suppress(sqlite3.Error):   # solo vacía el WAL; si alguien lee, se hará la próxima vez
                    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except Ocupado as error:
        raise ErrorActualizacion(_OCUPADA) from error


def _plan(meta: Dict[str, str], fecha: datetime, completa: bool) -> Iterator[Tuple[str, str]]:
    """Los cambios van tras los años. EPSS queda al final para que un corte allí no interrumpa NVD."""
    inicial = completa or meta["estado"] != "completa"
    semana = timedelta(days=7)
    if inicial or fecha - fecha_utc(meta.get("actualizada", "")) > semana:
        for anio in range(2002, fecha.year + 1):
            yield str(anio), f"CVE de {anio} ({anio - 2001} de {fecha.year - 2001})"
    if inicial or fecha - fecha_utc(meta.get("cpe_fecha", "")) > semana:
        yield "cpe", "diccionario CPE"
    yield "modified", "cambios recientes de NVD"
    if inicial or meta.get("epss_fecha", "")[:10] != fecha.date().isoformat():
        yield "epss", "puntuaciones EPSS"


def _es_de_red(error: Exception) -> bool:
    return isinstance(error, red.ERRORES_RED) and not isinstance(error, (gzip.BadGzipFile, HTTPError))


def _aviso(error: Exception) -> str:
    if isinstance(error, (ErrorActualizacion, DemasiadoGrande)):  # mensajes propios
        return str(error)
    if isinstance(error, red.RespuestaDemasiadoGrande):
        return "El fichero supera el tamaño permitido."
    if isinstance(error, HTTPError):
        return f"El servidor respondió con HTTP {error.code}."
    if _es_de_red(error):
        return "No se pudo descargar o guardar el fichero. Revisa la conexión y el disco."
    return "El fichero está incompleto o tiene un formato incorrecto."


_FALLOS_DE_FICHERO = (ErrorActualizacion, EOFError, tarfile.TarError, csv.Error, zlib.error, KeyError,
                      ValueError, TypeError, AttributeError, RecursionError, OverflowError, *red.ERRORES_RED)


@dataclass(frozen=True)
class _Actualizacion:
    fecha: datetime
    progreso: Callable[[Paso], None]
    cancelado: Cancelar
    descargar: Callable[..., int]
    leer_meta: LeerMeta
    carpeta: Path

    def _meta(self, clave: str, nombre: str, guardado: Dict[str, str]) -> MetaFichero:
        self.progreso(Paso(f"Comprobando {nombre}…"))
        prefijo = _CPE if clave == "cpe" else _CVE + clave
        meta = leer_metadatos(self.leer_meta(prefijo + ".meta"), TOPE_CPE if clave == "cpe" else TOPE_CVE)
        if fecha_utc(meta.fecha) < fecha_utc(guardado.get("fecha:" + clave, "")):
            raise ErrorActualizacion("El fichero de NVD es más antiguo que el ya importado.")
        return meta

    def fichero(self, db: sqlite3.Connection, clave: str, nombre: str, guardado: Dict[str, str],
                forzar: bool = False) -> Informe:
        _comprobar(self.cancelado)
        if clave == "epss":
            return self._importar(db, clave, nombre, None, _EPSS)
        url = _CPE + ".tar.gz" if clave == "cpe" else f"{_CVE}{clave}.json.gz"
        meta = self._meta(clave, nombre, guardado)
        if meta.firma == guardado.get("feed:" + clave) and not forzar:
            if clave == "cpe":
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    _anotar(db, "cpe_fecha", self.fecha.isoformat())
            return Informe()
        try:
            return self._importar(db, clave, nombre, meta, url)
        except (_FirmaIncorrecta, DemasiadoGrande):
            if clave != "modified":
                raise
            # NVD lo republica cada 2 h: puede haber cambiado entre el .meta y la descarga.
            return self._importar(db, clave, nombre, self._meta(clave, nombre, guardado), url)

    def _importar(self, db: sqlite3.Connection, clave: str, nombre: str, meta: Optional[MetaFichero],
                  url: str) -> Informe:
        def avance(hecho: int, total: Optional[int]) -> None:
            self.progreso(Paso(f"Descargando {nombre}…", hecho, total))

        _comprobar(self.cancelado)
        ruta = self.carpeta / f"{clave}-{os.getpid()}-{secrets.token_hex(4)}.descarga"
        try:
            avance(0, None)
            self.descargar(url, ruta, tiempo_limite=60, max_bytes=TOPE_DESCARGA,
                           progreso=avance, cancelado=self.cancelado)
            self.progreso(Paso(f"Importando {nombre}…"))
            with db:
                db.execute("BEGIN IMMEDIATE")
                altas, bajas = _importar(db, ruta, clave, meta, self.cancelado)
                _comprobar(self.cancelado)
                if meta:
                    _anotar(db, "feed:" + clave, meta.firma)
                    _anotar(db, "fecha:" + clave, meta.fecha)
                if clave in ("cpe", "epss"):
                    _anotar(db, clave + "_fecha", self.fecha.isoformat())
            return Informe(altas, bajas, 1)
        finally:
            ruta.unlink(missing_ok=True)

    def ejecutar(self, db: sqlite3.Connection, completa: bool) -> Informe:
        guardado = dict(db.execute("SELECT * FROM meta"))
        altas = bajas = ficheros = anios = 0
        avisos: List[str] = []
        completa_nvd = True
        for clave, nombre in _plan(guardado, self.fecha, completa):
            try:
                parcial = self.fichero(db, clave, nombre, guardado, forzar=clave == "modified" and anios > 0)
            except (_Cancelada, InterruptedError):
                raise
            except _FALLOS_DE_FICHERO as error:
                if isinstance(error, HTTPError) and error.code == 404 and clave == str(self.fecha.year):
                    continue
                if clave != "epss":
                    completa_nvd = False
                avisos.append(f"No se ha completado la importación de {nombre}. {_aviso(error)}")
                if _es_de_red(error):
                    break
                continue
            altas, bajas = altas + parcial.cves_nuevos, bajas + parcial.cves_borrados
            ficheros += parcial.ficheros
            anios += parcial.ficheros if clave.isdigit() else 0
        _comprobar(self.cancelado)
        if completa_nvd:
            with db:
                db.execute("BEGIN IMMEDIATE")
                for clave in ("comprobada", "actualizada"):
                    _anotar(db, clave, self.fecha.isoformat())
                _anotar(db, "estado", "completa")
        return Informe(altas, bajas, ficheros, tuple(avisos))


def actualizar(base: BaseLocal, completa: bool = False, progreso: Optional[Callable[[Paso], None]] = None,
               cancelado: Cancelar = lambda: False, descargar: Callable[..., int] = red.descargar_a_archivo,
               leer_meta: LeerMeta = _leer_meta, ahora: Callable[[], datetime] = ahora_utc) -> Informe:
    """Importa por fichero y adelanta las fechas de la base al completar NVD."""
    try:
        _comprobar(cancelado)
        with _sesion(base) as db:
            carpeta = red.carpeta_privada(carpeta_cache() / "descargas")
            red.limpiar_huerfanos(carpeta, time.time())
            return _Actualizacion(fecha_utc(ahora().isoformat()), progreso or (lambda paso: None), cancelado,
                                  descargar, leer_meta, carpeta).ejecutar(db, completa)
    except InterruptedError as error:
        raise ErrorActualizacion("Actualización cancelada.") from error
    except sqlite3.Error as error:
        raise ErrorActualizacion(mensaje_sqlite(error)) from error
    except ErrorNvd as error:
        raise ErrorActualizacion(str(error)) from error
    except red.ERRORES_RED as error:
        raise ErrorActualizacion("No se pudo descargar o guardar el fichero. Revisa la conexión y el disco.") from error
