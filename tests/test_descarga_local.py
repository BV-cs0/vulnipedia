import gzip
import hashlib
import io
import json
import os
import shutil
import sqlite3
import tarfile
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from unittest.mock import Mock, patch

from ayuda import DATOS
from vulnipedia import descarga_local
from vulnipedia.base_local import BaseLocal
from vulnipedia.bloqueo import bloqueo
from vulnipedia.cpe import Cpe
from vulnipedia.descarga_local import (TOPE_CPE, TOPE_CVE, ErrorActualizacion, Informe, MetaFichero,
                                       actualizar, leer_metadatos)

MUESTRAS = DATOS / "local"
DRUPAL = Cpe("a", "drupal", "drupal", "8.5.0")
FECHA_META = "2026-12-25T08:00:06-05:00"
FIRMA = "ab" * 32


def documento(vulnerabilidades: list, formato: str = "NVD_CVE") -> bytes:
    return json.dumps({"format": formato, "version": "2.0", "vulnerabilidades_antes": 1,
                       "vulnerabilities": vulnerabilidades}, ensure_ascii=False).encode("utf-8")


VACIO = documento([])


def anio_minimo(anio: int) -> bytes:
    """Un rechazo cuenta como entrada anual sin alterar el inventario de la muestra."""
    return documento([{"cve": {"id": f"CVE-{anio}-9999999", "vulnStatus": "Rejected"}}])


def cambios() -> bytes:
    """El «modified» de la muestra: CVE-2018-7600 corregido y CVE-2021-41773 rechazado."""
    lista = json.loads((MUESTRAS / "modified.json").read_text(encoding="utf-8"))["vulnerabilities"]
    for entrada in lista:
        entrada["cve"].setdefault("lastModified", "2026-12-25T00:00:00.000")
    return documento(lista)


def trozo_cpe(numero: int) -> bytes:
    datos = json.loads((MUESTRAS / f"cpe{numero}.json").read_text(encoding="utf-8"))
    return json.dumps({"format": "NVD_CPE", "version": "2.0", **datos}).encode("utf-8")


def tar(miembros: Optional[List[Tuple[tarfile.TarInfo, bytes]]] = None) -> Tuple[bytes, bytes]:
    """El .tar y la concatenación del contenido de sus miembros (lo que firma NVD)."""
    if miembros is None:
        miembros = []
        for numero in (1, 2):
            miembro = tarfile.TarInfo(f"nvdcpe-2.0-chunks/nvdcpe-2.0-chunk-{numero:05}.json")
            miembros.append((miembro, trozo_cpe(numero)))
    salida = io.BytesIO()
    with tarfile.open(fileobj=salida, mode="w") as archivo:
        for miembro, datos in miembros:
            miembro.size = len(datos) if miembro.isreg() else 0
            archivo.addfile(miembro, io.BytesIO(datos) if miembro.isreg() else None)
    return salida.getvalue(), b"".join(datos for miembro, datos in miembros if miembro.isreg())


class EntornoLocal(unittest.TestCase):
    def setUp(self) -> None:
        temporal = tempfile.TemporaryDirectory()
        self.addCleanup(temporal.cleanup)
        self.raiz = Path(temporal.name)
        self.base = BaseLocal(self.raiz / "base.db")
        self.fecha = datetime(2026, 12, 25, 12, tzinfo=timezone.utc)
        self.descargas: List[str] = []
        self.consultas: List[str] = []
        self.metas: Dict[str, List[bytes]] = {}
        self.corte = ""
        for parche in (patch("vulnipedia.descarga_local.carpeta_cache", return_value=self.raiz),
                       patch("vulnipedia.descarga_local.shutil.disk_usage", return_value=Mock(free=4 << 30))):
            parche.start()
            self.addCleanup(parche.stop)
        for anio in range(2002, self.fecha.year + 1):
            datos = (MUESTRAS / "2018.json").read_bytes() if anio == 2018 else anio_minimo(anio)
            self.preparar(f"nvdcve-2.0-{anio}", datos)
        self.preparar("nvdcve-2.0-modified", VACIO)
        empaquetado, contenido = tar()
        self.preparar("nvdcpe-2.0", empaquetado, ".tar.gz", contenido)
        (self.raiz / "epss_scores-current.csv.gz").write_bytes(gzip.compress((MUESTRAS / "epss.csv").read_bytes()))

    def preparar(self, nombre: str, datos: bytes, sufijo: str = ".json.gz", contenido: Optional[bytes] = None,
                 fecha: str = FECHA_META, firma: str = "") -> None:
        (self.raiz / (nombre + sufijo)).write_bytes(gzip.compress(datos))
        contenido = datos if contenido is None else contenido
        firma = firma or hashlib.sha256(contenido).hexdigest().upper()
        meta = f"lastModifiedDate:{fecha}\r\nsize:{len(contenido)}\r\nsha256:{firma}\r\n"
        (self.raiz / (nombre + ".meta")).write_bytes(meta.encode())

    def meta(self, url: str) -> bytes:
        self.consultas.append(url)
        nombre = url.rsplit("/", 1)[1]
        pendientes = self.metas.get(nombre)
        return pendientes.pop(0) if pendientes else (self.raiz / nombre).read_bytes()

    def descargar(self, url: str, destino: Path, **opciones: object) -> int:
        nombre = url.rsplit("/", 1)[1]
        self.descargas.append(nombre)
        if self.corte and self.corte in nombre:
            raise OSError("Sin conexión")
        shutil.copyfile(self.raiz / nombre, destino)
        return destino.stat().st_size

    def actualizar(self, **opciones: object) -> Informe:
        return actualizar(self.base, descargar=self.descargar, leer_meta=self.meta, ahora=lambda: self.fecha,
                          **opciones)


class PruebasDescarga(EntornoLocal):
    def test_sha_incorrecto_revierte_el_anio(self) -> None:
        self.preparar("nvdcve-2.0-2018", (MUESTRAS / "2018.json").read_bytes(), firma="0" * 64)
        self.assertIn("SHA-256", self.actualizar().avisos[0])
        self.assertEqual(self.base.estado().cves, 0)
        self.assertNotIn("feed:2018", self.base.metadatos())
        self.assertEqual(list((self.raiz / "descargas").iterdir()), [])

    def test_continua_tras_corte(self) -> None:
        self.corte = "2019"
        self.assertIn("conexión", self.actualizar().avisos[0])
        self.assertEqual(self.base.estado().estado, "a_medias")
        self.assertEqual(self.base.estado().cves, 9)
        self.assertFalse(self.base.lista)
        self.descargas.clear()
        self.corte = ""
        self.actualizar()
        self.assertEqual(self.descargas[0], "nvdcve-2.0-2019.json.gz")
        self.assertTrue(self.base.lista)

    def test_fichero_roto_no_para_la_ronda(self) -> None:
        self.preparar("nvdcve-2.0-2003", documento([], formato="OTRO"))
        informe = self.actualizar()
        self.assertEqual(len(informe.avisos), 1)
        self.assertIn("formato esperado", informe.avisos[0])
        self.assertIn("nvdcpe-2.0.tar.gz", self.descargas)
        self.assertEqual(self.base.estado().cves, 9)
        self.assertEqual(self.base.estado().estado, "a_medias")
        self.assertNotIn("actualizada", self.base.metadatos())

    def test_cambios_y_rechazados(self) -> None:
        self.assertEqual(self.actualizar(), Informe(9, 0, 28))
        self.preparar("nvdcve-2.0-modified", cambios())
        self.assertIsNone(self.base.cve("CVE-2024-33396"))
        self.assertEqual(self.actualizar(), Informe(0, 1, 1))
        self.assertIsNone(self.base.cve("CVE-2021-41773"))
        self.assertEqual(self.base.cve("CVE-2018-7600").descripcion, "Corrección de la muestra")
        self.assertFalse(self.base.cves_de_version(DRUPAL))
        self.assertEqual(self.actualizar(), Informe())
        self.consultas.clear()
        self.fecha += timedelta(days=8)
        self.preparar("nvdcve-2.0-2027", anio_minimo(2027))
        self.assertEqual(self.actualizar().ficheros, 3)          # 2027, «modified» y EPSS
        self.assertIn("feed:2027", self.base.metadatos())
        self.assertTrue(any("2002.meta" in url for url in self.consultas))
        self.assertTrue(any("nvdcpe" in url for url in self.consultas))

    def test_un_anio_viejo_no_deshace_cambios_ni_resucita_rechazados(self) -> None:
        self.actualizar()
        self.preparar("nvdcve-2.0-modified", cambios())
        self.actualizar()
        anio = json.loads((MUESTRAS / "2018.json").read_text(encoding="utf-8"))
        self.preparar("nvdcve-2.0-2018", json.dumps(anio, indent=1).encode("utf-8"))   # otra firma
        self.descargas.clear()
        self.assertEqual(self.actualizar(completa=True).avisos, ())
        self.assertEqual(self.descargas[-2:], ["nvdcve-2.0-modified.json.gz", "epss_scores-current.csv.gz"])
        self.assertIn("nvdcve-2.0-2018.json.gz", self.descargas)
        self.assertIsNone(self.base.cve("CVE-2021-41773"))
        self.assertEqual(self.base.cve("CVE-2018-7600").descripcion, "Corrección de la muestra")

    def test_reintenta_una_vez_si_modified_cambia_entre_meta_y_descarga(self) -> None:
        self.actualizar()
        self.preparar("nvdcve-2.0-modified", cambios())
        viejo = f"lastModifiedDate:{FECHA_META}\nsize:{len(cambios())}\nsha256:{'1' * 64}\n".encode()
        self.metas["nvdcve-2.0-modified.meta"] = [viejo]
        self.consultas.clear()
        self.assertEqual(self.actualizar(), Informe(0, 1, 1))
        self.assertEqual(sum(url.endswith("modified.meta") for url in self.consultas), 2)
        self.metas["nvdcve-2.0-modified.meta"] = [viejo, viejo]
        self.preparar("nvdcve-2.0-modified", VACIO)
        self.assertIn("SHA-256", self.actualizar().avisos[0])

    def test_meta_mas_antiguo_que_lo_importado(self) -> None:
        self.actualizar()
        self.preparar("nvdcve-2.0-2018", VACIO, fecha="2026-12-01T08:00:06-05:00")
        informe = self.actualizar(completa=True)
        self.assertIn("más antiguo", informe.avisos[0])
        self.assertEqual(self.base.estado().cves, 9)

    def test_epss_roto_conserva_puntuaciones_y_fecha(self) -> None:
        self.actualizar()
        antes = self.base.metadatos()
        self.fecha += timedelta(days=1)
        for roto in (b"#modelo\ncve,epss,percentile\n", b"#m\ncve,epss,percentile\nCVE-2018-7600,0.5," + b"9" * 2000,
                     b"#m\nnombre,otra\n", b"#m\ncve,epss,percentile\nCVE-2018-7600,2,0.1\n"):
            with self.subTest(roto=roto[:40]):
                (self.raiz / "epss_scores-current.csv.gz").write_bytes(gzip.compress(roto))
                self.assertTrue(self.actualizar().avisos)
                self.assertEqual(self.base.estado().epss, 2)
                self.assertEqual(self.base.metadatos()["epss_fecha"], antes["epss_fecha"])
                self.assertTrue(self.base.lista)

    def test_epss_con_demasiadas_filas(self) -> None:
        with patch.object(descarga_local, "MAX_FILAS_EPSS", 1):
            self.assertIn("demasiadas", self.actualizar().avisos[0])
        self.assertEqual(self.base.estado().epss, 0)

    def test_tar_con_firma_erronea_conserva_diccionario(self) -> None:
        self.actualizar()
        anterior = self.base.metadatos()["feed:cpe"]
        empaquetado, contenido = tar()
        self.preparar("nvdcpe-2.0", empaquetado, ".tar.gz", contenido, firma="0" * 64)
        informe = self.actualizar(completa=True)
        self.assertIn("SHA-256", informe.avisos[0])
        self.assertEqual(self.base.metadatos()["feed:cpe"], anterior)
        self.assertEqual(len(self.base.versiones(DRUPAL)), 2)

    def test_tar_firmado_entero_o_por_contenido(self) -> None:
        empaquetado, contenido = tar()
        for firmado in (empaquetado, contenido):
            with self.subTest(entero=firmado is empaquetado):
                self.preparar("nvdcpe-2.0", empaquetado, ".tar.gz", firmado)
                self.assertEqual(self.actualizar(completa=True).avisos, ())
                self.assertEqual(self.base.estado().productos, 3)

    def test_tar_con_miembros_no_permitidos(self) -> None:
        def regular(nombre: str) -> tarfile.TarInfo:
            return tarfile.TarInfo(nombre)

        enlace = tarfile.TarInfo("nvdcpe-2.0-chunks/nvdcpe-2.0-chunk-00003.json")
        enlace.type, enlace.linkname = tarfile.SYMTYPE, "/etc/passwd"
        bueno = "nvdcpe-2.0-chunks/nvdcpe-2.0-chunk-00001.json"
        malos = {"nombre": [(regular("../nvdcpe-2.0-chunk-00001.json"), trozo_cpe(1))],
                 "ruta": [(regular("/" + bueno), trozo_cpe(1))],
                 "enlace": [(regular(bueno), trozo_cpe(1)), (enlace, b"")],
                 "repetido": [(regular(bueno), trozo_cpe(1)), (regular(bueno), trozo_cpe(2))]}
        for caso, miembros in malos.items():
            with self.subTest(caso=caso):
                empaquetado, contenido = tar(miembros)
                self.preparar("nvdcpe-2.0", empaquetado, ".tar.gz", contenido)
                self.assertIn("diccionario CPE", self.actualizar(completa=True).avisos[0])
                self.assertEqual(self.base.estado().productos, 0)

    def test_tar_con_demasiados_miembros_o_carpeta(self) -> None:
        carpeta = tarfile.TarInfo("nvdcpe-2.0-chunks")
        carpeta.type = tarfile.DIRTYPE
        miembros = [(carpeta, b""), (tarfile.TarInfo("nvdcpe-2.0-chunks/nvdcpe-2.0-chunk-00001.json"), trozo_cpe(1))]
        empaquetado, contenido = tar(miembros)
        self.preparar("nvdcpe-2.0", empaquetado, ".tar.gz", contenido)
        self.assertEqual(self.actualizar().avisos, ())
        empaquetado, contenido = tar()                                  # dos trozos: otra firma
        self.preparar("nvdcpe-2.0", empaquetado, ".tar.gz", contenido)
        with patch.object(descarga_local, "MAX_MIEMBROS_CPE", 1):
            self.assertIn("demasiados", self.actualizar(completa=True).avisos[0])

    def test_bomba_de_descompresion(self) -> None:
        grande = documento([]) + b" " * 100_000
        (self.raiz / "nvdcve-2.0-2005.json.gz").write_bytes(gzip.compress(grande))
        meta = f"lastModifiedDate:{FECHA_META}\nsize:100\nsha256:{'2' * 64}\n"
        (self.raiz / "nvdcve-2.0-2005.meta").write_text(meta, encoding="ascii")
        self.assertIn("supera el previsto", self.actualizar().avisos[0])

    def test_marca_antigua_en_meta_no_bloquea(self) -> None:
        self.actualizar()
        with self.base.escritura() as db:
            db.execute("INSERT INTO meta VALUES ('actualizando','123@2026-12-25T11:00:00+00:00')")
        self.assertEqual(self.actualizar(), Informe())
        self.assertNotIn("actualizando", self.base.metadatos())

    def test_bloqueo_y_cancelacion(self) -> None:
        parar = False

        def progreso(paso: object) -> None:
            nonlocal parar
            with self.assertRaisesRegex(ErrorActualizacion, "Ya se está actualizando"):
                self.actualizar()
            parar = True

        with self.assertRaisesRegex(ErrorActualizacion, "cancelada"):
            self.actualizar(progreso=progreso, cancelado=lambda: parar)
        self.assertFalse(self.descargas)
        self.assertEqual(self.actualizar().ficheros, 28)            # el bloqueo se ha soltado

    def test_bloqueo_de_otro_proceso(self) -> None:
        with bloqueo(self.base.ruta):
            with self.assertRaisesRegex(ErrorActualizacion, "Ya se está actualizando"):
                self.actualizar()
        self.assertFalse(self.descargas)

    def test_espacio(self) -> None:
        with patch("vulnipedia.descarga_local.shutil.disk_usage", return_value=Mock(free=100)):
            with self.assertRaisesRegex(ErrorActualizacion, "2 GB"):
                self.actualizar()
        self.assertFalse(self.descargas)

    def test_disco_lleno(self) -> None:
        lleno = sqlite3.OperationalError("database or disk is full")
        with patch("vulnipedia.descarga_local.guardar_cve", side_effect=lleno):
            with self.assertRaisesRegex(ErrorActualizacion, "espacio en el disco"):
                self.actualizar()

    def test_wal_vacio_y_temporales(self) -> None:
        carpeta = self.raiz / "descargas"
        carpeta.mkdir()
        viejo, reciente, ajeno = carpeta / "viejo.descarga", carpeta / "reciente.descarga", carpeta / "otro.txt"
        for ruta in (viejo, reciente, ajeno):
            ruta.write_bytes(b"x")
        antes = time.time() - 2 * 86400
        os.utime(viejo, (antes, antes))
        os.utime(ajeno, (antes, antes))
        self.actualizar()
        self.assertEqual(sorted(p.name for p in carpeta.iterdir()), ["otro.txt", "reciente.descarga"])
        wal = Path(str(self.base.ruta) + "-wal")
        self.assertTrue(not wal.exists() or wal.stat().st_size == 0)

    @unittest.skipUnless(os.name == "posix", "permisos de Linux")
    def test_permisos(self) -> None:
        self.actualizar()
        self.assertEqual(self.base.ruta.stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.raiz / "descargas").stat().st_mode & 0o777, 0o700)


class PruebasMetadatos(unittest.TestCase):
    def test_validos(self) -> None:
        texto = f"lastModifiedDate:{FECHA_META}\r\nsize:58879672\r\nzipSize:1\r\nsha256:{FIRMA.upper()}\r\n"
        esperado = MetaFichero(FIRMA, 58879672, FECHA_META)
        self.assertEqual(leer_metadatos(texto.encode(), TOPE_CVE), esperado)
        self.assertEqual(leer_metadatos({"sha256": FIRMA, "size": "58879672", "lastModifiedDate": FECHA_META},
                                        TOPE_CVE), esperado)

    def test_incorrectos(self) -> None:
        bien = {"lastModifiedDate": FECHA_META, "size": "10", "sha256": FIRMA}
        malos = [dict(bien, sha256="x" * 64), dict(bien, size="0"), dict(bien, size="-1"), dict(bien, size="1e3"),
                 dict(bien, size=str(TOPE_CVE + 1)), dict(bien, lastModifiedDate="ayer"),
                 {k: v for k, v in bien.items() if k != "lastModifiedDate"}]
        for malo in malos:
            with self.subTest(malo=malo), self.assertRaises(ErrorActualizacion):
                leer_metadatos(malo, TOPE_CVE)
        self.assertEqual(leer_metadatos(dict(bien, size=str(TOPE_CVE + 1)), TOPE_CPE).tamano, TOPE_CVE + 1)
        with self.assertRaisesRegex(ErrorActualizacion, "demasiado grandes"):
            leer_metadatos(b"a:b\n" * 1100, TOPE_CVE)


if __name__ == "__main__":
    unittest.main()
