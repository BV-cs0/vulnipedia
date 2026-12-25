"""Aceptación del modo sin conexión (encargo A), solo por la API pública de la especificación 0.3.0.

Sin red: se sustituye `OpenerDirector.open` (por donde pasa todo urllib) y la descarga a disco se inyecta.
Los .json.gz, los .meta y el .tar.gz de CPE se generan en la propia prueba.
"""
import copy
import gzip
import hashlib
import io
import json
import os
import shutil
import tarfile
import tempfile
import unittest
import urllib.error
from collections import namedtuple
from datetime import datetime
from email.message import Message
from pathlib import Path
from unittest import mock

from ayuda import DATOS
from vulnipedia.base_local import BaseLocal
from vulnipedia.cache import Cache
from vulnipedia.cpe import Cpe
from vulnipedia.descarga_local import actualizar
from vulnipedia.fuente_nvd import FuenteNvd
from vulnipedia.lector_json import elementos_de_lista
from vulnipedia.modelos import Rama, cve_de_json
from vulnipedia.nvd import ClienteNvd, ErrorNvd

ACEPTACION = DATOS / "aceptacion"
FEEDS = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-"
URL_CPE = "https://nvd.nist.gov/feeds/json/cpe/2.0/nvdcpe-2.0"
URL_EPSS = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
DRUPAL = Cpe("a", "drupal", "drupal")
APACHE = Cpe("a", "apache", "http_server")
OPENSSL = Cpe("a", "openssl", "openssl")
_Disco = namedtuple("_Disco", "total used free")


def cves_reales() -> dict:
    datos = json.loads((ACEPTACION / "cves_reales.json").read_text(encoding="utf-8"))
    return {v["cve"]["id"]: v["cve"] for v in datos["vulnerabilities"]}


def con_version(cpe: Cpe, version: str) -> Cpe:
    return Cpe(cpe.parte, cpe.fabricante, cpe.producto, version)


class _Respuesta(io.BytesIO):
    status = code = 200

    def __init__(self, url: str, datos: bytes):
        super().__init__(datos)
        self.url = url
        self.headers = Message()
        self.headers["Content-Length"] = str(len(datos))

    def getheader(self, nombre, por_defecto=None):
        return self.headers.get(nombre, por_defecto)

    def info(self):
        return self.headers

    def geturl(self):
        return self.url

    def getcode(self):
        return self.status


class Servidor:
    """Los ficheros públicos de NVD y EPSS, en memoria."""

    def __init__(self):
        self.ficheros = {}
        self.pedidas = []

    def leer(self, url: str) -> bytes:
        self.pedidas.append(url)
        if url not in self.ficheros:
            raise urllib.error.HTTPError(url, 404, "no existe", Message(), io.BytesIO(b""))
        return self.ficheros[url]

    def meta(self, url_meta: str, contenido: bytes, comprimido: bytes, sha: str = "", tamano: int = -1) -> None:
        sha = sha or hashlib.sha256(contenido).hexdigest().upper()
        tamano = len(contenido) if tamano < 0 else tamano
        lineas = ("lastModifiedDate:2026-12-25T08:00:06-05:00", f"size:{tamano}",
                  f"zipSize:{len(comprimido)}", f"gzSize:{len(comprimido)}", f"sha256:{sha}", "")
        self.ficheros[url_meta] = "\r\n".join(lineas).encode("ascii")

    def feed(self, nombre, cves, sha: str = "", tamano: int = -1) -> None:
        documento = {"resultsPerPage": len(cves), "format": "NVD_CVE", "version": "2.0",
                     "timestamp": "2026-12-25T08:00:00", "vulnerabilities": [{"cve": c} for c in cves]}
        contenido = json.dumps(documento, ensure_ascii=False).encode("utf-8")
        comprimido = gzip.compress(contenido)
        self.ficheros[f"{FEEDS}{nombre}.json.gz"] = comprimido
        self.meta(f"{FEEDS}{nombre}.meta", contenido, comprimido, sha, tamano)

    def cpe(self) -> None:
        trozos = json.loads((ACEPTACION / "productos_cpe.json").read_text(encoding="utf-8"))
        tar = io.BytesIO()
        with tarfile.open(fileobj=tar, mode="w") as archivo:
            for numero, productos in enumerate(trozos, 1):
                contenido = json.dumps({"format": "NVD_CPE", "version": "2.0", "products": productos},
                                       ensure_ascii=False).encode("utf-8")
                miembro = tarfile.TarInfo(f"nvdcpe-2.0-chunks/nvdcpe-2.0-chunk-{numero:05d}.json")
                miembro.size = len(contenido)
                archivo.addfile(miembro, io.BytesIO(contenido))
        comprimido = gzip.compress(tar.getvalue())
        self.ficheros[URL_CPE + ".tar.gz"] = comprimido
        self.meta(URL_CPE + ".meta", tar.getvalue(), comprimido)

    def epss(self) -> None:
        texto = ("#model_version:v2026.06.15,score_date:2026-12-25T12:00:20Z\ncve,epss,percentile\n"
                 "CVE-2018-7600,0.94470,0.99990\nCVE-2021-41773,0.94000,0.99900\nCVE-2014-0160,0.94300,0.99950\n")
        self.ficheros[URL_EPSS] = gzip.compress(texto.encode("utf-8"))

    def completo(self) -> "Servidor":
        reales = cves_reales()
        for anio in range(2002, datetime.now().year + 1):
            entradas = [c for i, c in reales.items() if i.startswith(f"CVE-{anio}-")]
            self.feed(anio, entradas or [{"id": f"CVE-{anio}-9999999", "vulnStatus": "Rejected"}])
        self.feed("modified", [])
        self.cpe()
        self.epss()
        return self


class ConServidor(unittest.TestCase):
    def setUp(self):
        self.carpeta = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.carpeta, ignore_errors=True)
        self.servidor = Servidor().completo()
        entorno = {n: str(self.carpeta / n) for n in ("APPDATA", "LOCALAPPDATA", "XDG_DATA_HOME",
                                                      "XDG_CACHE_HOME", "XDG_CONFIG_HOME")}

        def abrir_falso(_opener, peticion, *_args, **_kwargs):
            url = getattr(peticion, "full_url", peticion)
            return _Respuesta(url, self.servidor.leer(url))

        for parche in (mock.patch.dict(os.environ, entorno),
                       mock.patch("urllib.request.OpenerDirector.open", abrir_falso),
                       mock.patch("shutil.disk_usage", return_value=_Disco(10**12, 0, 10**12))):
            parche.start()
            self.addCleanup(parche.stop)
        self.base = BaseLocal(self.carpeta / "nvd-local.db")

    def descargar(self, url, destino, *_args, **_kwargs) -> int:
        datos = self.servidor.leer(url)
        Path(destino).parent.mkdir(parents=True, exist_ok=True)
        Path(destino).write_bytes(datos)
        return len(datos)

    def actualizar(self, **kwargs):
        return actualizar(self.base, descargar=self.descargar, **kwargs)

    def ids(self, producto: Cpe, version: str) -> list:
        return [c.id for c in self.base.cves_de_version(con_version(producto, version))]


class PruebasLector(unittest.TestCase):
    OBJETOS = [{"a": "llaves {}{ y corchetes ][ ]", "b": 'comillas " y barra \\ final \\'},
               {"c": "},{\"x\": [", "d": "señal ñ € 漢字 😀", "e": [[1, {"f": "]}"}], []]},
               {}]

    def leer(self, texto, trozo, clave="lista"):
        return list(elementos_de_lista(io.StringIO(texto), clave, trozo=trozo))

    def documentos(self):
        documento = {"antes": {"n": 1, "t": "[{"}, "lista": self.OBJETOS, "despues": 2}
        return (json.dumps(documento, ensure_ascii=False), json.dumps(documento, indent=2),
                json.dumps(documento, separators=(",", ":"), ensure_ascii=False))

    def test_trozos_diminutos(self):
        for texto in self.documentos():
            for trozo in (1, 2, 3, 7, 13, 1 << 20):
                with self.subTest(trozo=trozo, inicio=texto[:20]):
                    self.assertEqual(self.leer(texto, trozo), self.OBJETOS)

    def test_trozo_por_defecto_y_lista_vacia(self):
        self.assertEqual(list(elementos_de_lista(io.StringIO(self.documentos()[0]), "lista")), self.OBJETOS)
        for texto in ('{"lista":[]}', '{"lista": [\n  ]\n}'):
            for trozo in (1, 7, 100):
                self.assertEqual(self.leer(texto, trozo), [])

    def test_truncado_da_value_error_se_corte_donde_se_corte(self):
        texto = '{"lista": [{"a": "]}\\""}, {"b": [1, {"c": 2}]}]}'
        for corte in range(texto.rindex("]")):
            with self.subTest(corte=corte), self.assertRaises(ValueError):
                self.leer(texto[:corte], 3)

    def test_falta_la_lista_o_esta_roto(self):
        for texto in ('{"otra": []}', '{"lista": [{"a": }]}', "no es json", ""):
            with self.subTest(texto=texto), self.assertRaises(ValueError):
                self.leer(texto, 5)

    def test_va_entregando_sin_leer_todo(self):
        flujo = io.StringIO(json.dumps({"lista": [{"n": i} for i in range(5000)]}))
        elementos = elementos_de_lista(flujo, "lista", trozo=64)
        self.assertEqual(next(elementos), {"n": 0})
        self.assertLess(flujo.tell(), 1024)


class PruebasImportacion(ConServidor):
    def test_antes_de_descargar_no_esta_lista(self):
        self.assertFalse(self.base.lista)

    def test_descarga_completa(self):
        informe = self.actualizar()
        self.assertTrue(self.base.lista)
        estado = self.base.estado()
        self.assertEqual(estado.estado, "completa")
        self.assertEqual(estado.cves, 3)                  # el rechazado de la muestra no se guarda
        self.assertIsNone(self.base.cve("CVE-2024-33396"))
        self.assertEqual(informe.cves_nuevos, 3)

    def test_cves_por_version(self):
        self.actualizar()
        self.assertIn("CVE-2018-7600", self.ids(DRUPAL, "8.5.0"))
        self.assertNotIn("CVE-2018-7600", self.ids(DRUPAL, "8.5.1"))
        self.assertIn("CVE-2021-41773", self.ids(APACHE, "2.4.49"))
        self.assertNotIn("CVE-2021-41773", self.ids(APACHE, "2.4.48"))
        self.assertIn("CVE-2014-0160", self.ids(OPENSSL, "1.0.1f"))
        self.assertNotIn("CVE-2014-0160", self.ids(OPENSSL, "1.0.1g"))

    def test_sin_repetidos_y_por_rama(self):
        self.actualizar()
        ids = self.ids(DRUPAL, "8.5.0")
        self.assertEqual(len(ids), len(set(ids)))
        self.assertIn("CVE-2018-7600", [c.id for c in self.base.cves_de_rama(Rama(DRUPAL, "8"))])
        self.assertEqual(self.base.cves_de_rama(Rama(DRUPAL, "9")), [])

    def test_el_cve_guardado_conserva_lo_que_usa_la_app(self):
        self.actualizar()
        for id_cve in ("CVE-2014-0160", "CVE-2018-7600", "CVE-2021-41773"):
            with self.subTest(id_cve):
                original, guardado = cve_de_json(cves_reales()[id_cve]), self.base.cve(id_cve)
                for campo in ("id", "publicado", "descripcion", "cvss", "gravedad", "vector", "version_cvss",
                              "cwes", "coincidencias", "referencias"):
                    self.assertEqual(getattr(guardado, campo), getattr(original, campo), campo)

    def test_cve_desconocido_o_mal_escrito(self):
        self.actualizar()
        self.assertIsNone(self.base.cve("CVE-2019-0001"))
        with self.assertRaises(ErrorNvd):
            self.base.cve("CVE-' OR 1=1 --")

    def test_productos_y_versiones(self):
        self.actualizar()
        for texto in ("drupal", "DRUPAL", "drupal 8", "drupal8"):
            with self.subTest(texto):
                productos = self.base.buscar_productos(texto).productos
                self.assertTrue(productos)
                self.assertEqual(productos[0].cpe.clave_producto, "a:drupal:drupal")
        claves = [p.cpe.clave_producto for p in self.base.buscar_productos("drupal").productos]
        self.assertIn("a:acme:drupal_tema", claves)
        self.assertNotIn("a:viejo:drupal_antiguo", claves)          # solo tiene entradas obsoletas
        self.assertEqual(self.base.buscar_productos("nada_que_ver").productos, ())
        versiones = [c.version for c in self.base.versiones(DRUPAL)]
        self.assertEqual(set(versiones), {"7.57", "8.0.0", "8.5.0", "8.5.1", "8.6.0"})

    def test_texto_con_comodines_sql_no_rompe_nada(self):
        self.actualizar()
        for texto in ("%", "'; DROP TABLE productos; --", "_"):
            self.base.buscar_productos(texto)
        self.assertTrue(self.base.buscar_productos("drupal").productos)

    def test_epss(self):
        self.actualizar()
        puntuaciones = self.base.epss(["CVE-2018-7600", "CVE-2019-0001"])
        self.assertEqual(list(puntuaciones), ["CVE-2018-7600"])
        self.assertAlmostEqual(puntuaciones["CVE-2018-7600"].probabilidad, 0.9447)
        self.assertAlmostEqual(puntuaciones["CVE-2018-7600"].percentil, 0.9999)

    def test_borrar(self):
        self.actualizar()
        self.base.borrar()
        self.assertFalse((self.carpeta / "nvd-local.db").exists())
        self.assertFalse(self.base.lista)


class PruebasIntegridad(ConServidor):
    def comprobar_fichero_malo(self, **malo):
        reales = cves_reales()
        self.servidor.feed(2018, [reales["CVE-2018-7600"]], **malo)
        informe = self.actualizar()
        self.assertTrue(informe.avisos)
        self.assertIsNone(self.base.cve("CVE-2018-7600"))
        self.assertNotIn("CVE-2018-7600", self.ids(DRUPAL, "8.5.0"))
        self.assertFalse(self.base.lista)
        self.servidor.feed(2018, [reales["CVE-2018-7600"]])          # arreglado: se continúa
        self.actualizar()
        self.assertTrue(self.base.lista)
        self.assertIn("CVE-2018-7600", self.ids(DRUPAL, "8.5.0"))

    def test_sha256_incorrecto_no_importa_nada_de_ese_fichero(self):
        self.comprobar_fichero_malo(sha="0" * 64)

    def test_tamano_incorrecto_no_importa_nada_de_ese_fichero(self):
        self.comprobar_fichero_malo(tamano=1)


class PruebasCambios(ConServidor):
    def cambios(self, **malo):
        reales = cves_reales()
        rechazado = dict(reales["CVE-2018-7600"], vulnStatus="Rejected")
        cambiado = copy.deepcopy(reales["CVE-2021-41773"])
        cambiado["descriptions"] = [{"lang": "en", "value": "Descripción cambiada"}]
        self.servidor.feed("modified", [rechazado, cambiado], **malo)

    def test_rechazado_se_borra_y_el_cambiado_se_sustituye(self):
        self.actualizar()
        self.cambios()
        informe = self.actualizar()
        self.assertEqual(informe.cves_borrados, 1)
        self.assertIsNone(self.base.cve("CVE-2018-7600"))
        self.assertNotIn("CVE-2018-7600", self.ids(DRUPAL, "8.5.0"))
        self.assertEqual(self.base.cve("CVE-2021-41773").descripcion, "Descripción cambiada")
        self.assertEqual(self.ids(APACHE, "2.4.49").count("CVE-2021-41773"), 1)
        self.assertTrue(self.base.lista)

    def test_cambios_con_sha256_incorrecto_no_tocan_la_base(self):
        self.actualizar()
        self.cambios(sha="0" * 64)
        informe = self.actualizar()
        self.assertTrue(informe.avisos)
        self.assertIsNotNone(self.base.cve("CVE-2018-7600"))
        self.assertNotEqual(self.base.cve("CVE-2021-41773").descripcion, "Descripción cambiada")

    def test_sin_cambios_no_vuelve_a_descargar(self):
        self.actualizar()
        self.servidor.pedidas.clear()
        self.actualizar()
        self.assertEqual([u for u in self.servidor.pedidas if u.endswith((".json.gz", ".tar.gz"))], [])


class PruebasFuente(ConServidor):
    def fuente(self, local, modo="sin_conexion"):
        return FuenteNvd(ClienteNvd(Cache(self.carpeta / "cache")), local, modo)

    def test_sin_conexion_sin_base_da_error_nvd(self):
        for local in (self.base, None):
            fuente = self.fuente(local)
            for consulta in (lambda: fuente.buscar_productos("drupal"), lambda: fuente.versiones(DRUPAL),
                             lambda: fuente.cves_de_version(con_version(DRUPAL, "8.5.0")),
                             lambda: fuente.cve("CVE-2018-7600")):
                with self.assertRaisesRegex(ErrorNvd, "sin conexión"):
                    consulta()
        self.assertEqual(self.servidor.pedidas, [])

    def test_con_base_lista_responde_sin_red(self):
        self.actualizar()
        self.servidor.pedidas.clear()
        for modo in ("sin_conexion", "auto"):
            fuente = self.fuente(self.base, modo)
            self.assertTrue(fuente.usa_local)
            ids = [c.id for c in fuente.cves_de_version(con_version(DRUPAL, "8.5.0"))]
            self.assertIn("CVE-2018-7600", ids)
        self.assertEqual(self.servidor.pedidas, [])

    def test_auto_sin_base_y_en_linea_no_usan_la_local(self):
        self.assertFalse(self.fuente(self.base, "auto").usa_local)
        self.actualizar()
        fuente = self.fuente(self.base, "en_linea")
        self.assertFalse(fuente.usa_local)
        self.assertTrue(fuente.con_modo("sin_conexion").usa_local)
        self.assertEqual(fuente.modo, "en_linea")                 # con_modo no muta
        self.assertTrue(fuente.con_clave("abc").tiene_clave)


if __name__ == "__main__":
    unittest.main()
