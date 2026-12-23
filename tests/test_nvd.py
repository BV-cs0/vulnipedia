import http.client
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlparse

from ayuda import Reloj, RedFalsa, cargar, error_http
from vulnipedia.cache import Cache
from vulnipedia.cpe import Cpe
from vulnipedia.modelos import cve_de_json
from vulnipedia.nvd import ClienteNvd, ErrorNvd, agrupar_productos, es_id_cve, lista_de_versiones

DRUPAL = Cpe("a", "drupal", "drupal")


class BaseNvd(unittest.TestCase):
    def setUp(self):
        self.carpeta = tempfile.TemporaryDirectory()
        self.addCleanup(self.carpeta.cleanup)
        self.reloj = Reloj()

    def cliente(self, respuestas, clave=""):
        self.red = RedFalsa(respuestas)
        return ClienteNvd(Cache(Path(self.carpeta.name)), clave, self.red, self.reloj, self.reloj.dormir)


class PruebasUrls(BaseNvd):
    def test_is_vulnerable_va_sin_igual_y_cpe_codificado(self):
        cliente = self.cliente([cargar("nvd_cves_drupal_8.5.0.json")])
        cliente.cves_de_version(Cpe("a", "drupal", "drupal", "8.5.0"))
        url = self.red.urls[0]
        self.assertIn("&isVulnerable", url)
        self.assertNotIn("isVulnerable=", url)
        consulta = parse_qs(urlparse(url).query, keep_blank_values=True)
        self.assertEqual(consulta["cpeName"], ["cpe:2.3:a:drupal:drupal:8.5.0:*:*:*:*:*:*:*"])
        self.assertNotIn("cpe:2.3:a:drupal", url)       # los «:» van codificados

    def test_texto_de_busqueda_codificado(self):
        cliente = self.cliente([{"products": [], "totalResults": 0}])
        self.assertEqual(cliente.buscar_productos("drupal & <x>").productos, ())
        self.assertIn("keywordSearch=drupal+%26+%3Cx%3E", self.red.urls[0])

    def test_nombre_pegado_al_numero_se_reintenta_separado(self):
        productos = cargar("nvd_cpes_drupal.json")
        cliente = self.cliente([{"products": [], "totalResults": 0}, productos])
        busqueda = cliente.buscar_productos("drupal8")
        self.assertIn("keywordSearch=drupal8&", self.red.urls[0])
        self.assertIn("keywordSearch=drupal+8&", self.red.urls[1])
        self.assertEqual(busqueda.productos[0].cpe.clave_producto, "a:drupal:drupal")

    def test_nombre_con_numero_que_existe_no_se_separa(self):
        cliente = self.cliente([cargar("nvd_cpes_drupal.json")])
        cliente.buscar_productos("drupal8")
        self.assertEqual(len(self.red.urls), 1)

    def test_clave_en_cabecera_y_no_en_url_ni_en_cache(self):
        cliente = self.cliente([cargar("nvd_cves_drupal_8.5.0.json")], clave="secreta-123")
        cliente.cves_de_version(Cpe("a", "drupal", "drupal", "8.5.0"))
        peticion = self.red.peticiones[0]
        self.assertEqual(peticion.get_header("Apikey"), "secreta-123")
        self.assertNotIn("secreta", peticion.full_url)
        for archivo in Path(self.carpeta.name).iterdir():
            self.assertNotIn("secreta", archivo.read_text(encoding="utf-8"))
        self.assertTrue(cliente.tiene_clave)
        self.assertFalse(cliente.con_clave("").tiene_clave)


class PruebasPeticiones(BaseNvd):
    def test_paginacion(self):
        datos = cargar("nvd_cves_drupal_8.5.0.json")
        todas = datos["vulnerabilities"]
        paginas = [{"totalResults": len(todas), "vulnerabilities": todas[:4]},
                   {"totalResults": len(todas), "vulnerabilities": todas[4:]}]
        cves = self.cliente(paginas).cves_de_version(Cpe("a", "drupal", "drupal", "8.5.0"))
        self.assertEqual(len(cves), len(todas))
        self.assertIn("startIndex=0", self.red.urls[0])
        self.assertIn("startIndex=4", self.red.urls[1])

    def test_espera_seis_segundos_sin_clave(self):
        cliente = self.cliente([{"products": []}, {"products": []}])
        cliente.buscar_productos("uno")
        cliente.buscar_productos("dos")
        self.assertEqual(self.reloj.esperas, [6.0])

    def test_espera_corta_con_clave(self):
        cliente = self.cliente([{"products": []}, {"products": []}], clave="x")
        cliente.buscar_productos("uno")
        cliente.buscar_productos("dos")
        self.assertAlmostEqual(self.reloj.esperas[0], 0.6)

    def test_reintenta_ante_503(self):
        cliente = self.cliente([error_http(503), error_http(503), {"products": [], "totalResults": 0}])
        self.assertEqual(cliente.buscar_productos("drupal").productos, ())
        self.assertEqual(len(self.red.peticiones), 3)
        self.assertIn(6, self.reloj.esperas)
        self.assertIn(12, self.reloj.esperas)

    def test_se_rinde_tras_los_reintentos(self):
        cliente = self.cliente([error_http(503)] * 4)
        with self.assertRaises(ErrorNvd) as contexto:
            cliente.buscar_productos("drupal")
        self.assertIn("Prueba de nuevo", str(contexto.exception))

    def test_sin_conexion(self):
        cliente = self.cliente([urllib.error.URLError("sin red")] * 4)
        with self.assertRaises(ErrorNvd) as contexto:
            cliente.buscar_productos("drupal")
        self.assertIn("No se puede conectar", str(contexto.exception))

    def test_reintenta_si_la_respuesta_llega_cortada(self):
        cliente = self.cliente([http.client.IncompleteRead(b"{"), {"products": [], "totalResults": 0}])
        self.assertEqual(cliente.buscar_productos("drupal").productos, ())
        self.assertEqual(len(self.red.peticiones), 2)

    def test_clave_no_valida(self):
        cliente = self.cliente([error_http(404, {"message": "Invalid apiKey."})], clave="mala")
        with self.assertRaises(ErrorNvd) as contexto:
            cliente.buscar_productos("drupal")
        self.assertIn("clave de la API no es válida", str(contexto.exception))

    def test_respuesta_que_no_es_un_objeto(self):
        cliente = self.cliente([[1, 2, 3]])
        with self.assertRaises(ErrorNvd):
            cliente.buscar_productos("drupal")
        self.assertEqual(list(Path(self.carpeta.name).iterdir()), [])      # no se guarda en caché

    def test_fallo_al_guardar_la_cache_no_tumba_la_consulta(self):
        cliente = self.cliente([{"products": [], "totalResults": 0}])
        with mock.patch.object(Cache, "guardar", side_effect=OSError("disco lleno")):
            self.assertEqual(cliente.buscar_productos("drupal").productos, ())

    def test_busqueda_recortada(self):
        datos = cargar("nvd_cpes_drupal.json")
        cliente = self.cliente([{**datos, "totalResults": 11206}])
        busqueda = cliente.buscar_productos("drupal")
        self.assertTrue(busqueda.recortada)
        self.assertEqual((busqueda.leidas, busqueda.total), (16, 11206))

    def test_cves_repetidos_o_rotos_se_descartan(self):
        datos = cargar("nvd_cves_drupal_8.5.0.json")
        uno = datos["vulnerabilities"][0]
        pagina = {"totalResults": 5, "vulnerabilities": [uno, uno, {"cve": {"descriptions": 3}}, {"cve": {}}, "x"]}
        cves = self.cliente([pagina]).cves_de_version(Cpe("a", "drupal", "drupal", "8.5.0"))
        self.assertEqual([c.id for c in cves], [uno["cve"]["id"]])

    def test_error_400_no_se_reintenta(self):
        cliente = self.cliente([error_http(400)])
        with self.assertRaises(ErrorNvd):
            cliente.buscar_productos("drupal")
        self.assertEqual(len(self.red.peticiones), 1)

    def test_cache_evita_repetir_y_refrescar_la_salta(self):
        cliente = self.cliente([{"products": []}, {"products": []}])
        cliente.buscar_productos("drupal")
        cliente.buscar_productos("drupal")
        self.assertEqual(len(self.red.peticiones), 1)
        cliente.buscar_productos("drupal", refrescar=True)
        self.assertEqual(len(self.red.peticiones), 2)

    def test_cves_de_rama(self):
        from vulnipedia.modelos import Rama
        cliente = self.cliente([cargar("nvd_cves_drupal_rama8.json")])
        cves = cliente.cves_de_rama(Rama(DRUPAL, "8"))
        self.assertIn("CVE-2018-7600", [c.id for c in cves])
        consulta = parse_qs(urlparse(self.red.urls[0]).query)
        self.assertEqual(consulta["virtualMatchString"], ["cpe:2.3:a:drupal:drupal"])
        self.assertEqual((consulta["versionStart"], consulta["versionEnd"]), (["8"], ["9"]))
        self.assertEqual(consulta["versionEndType"], ["excluding"])

    def test_cve_suelto(self):
        datos = cargar("nvd_cves_drupal_8.5.0.json")
        primero = {"totalResults": 1, "vulnerabilities": datos["vulnerabilities"][:1]}
        cliente = self.cliente([primero, {"totalResults": 0, "vulnerabilities": []}])
        self.assertEqual(cliente.cve(" cve-2018-7602 ").id, datos["vulnerabilities"][0]["cve"]["id"])
        self.assertIn("cveId=CVE-2018-7602", self.red.urls[0])
        self.assertIsNone(cliente.cve("CVE-1999-0001"))
        with self.assertRaises(ErrorNvd):
            cliente.cve("no es un cve")

    def test_progreso(self):
        mensajes = []
        self.cliente([cargar("nvd_cves_drupal_8.5.0.json")]).cves_de_version(
            Cpe("a", "drupal", "drupal", "8.5.0"), progreso=mensajes.append)
        self.assertEqual(mensajes, ["Consultando NVD… página 1 de ?"])


class PruebasRespuestas(unittest.TestCase):
    def test_titulo_sin_version_ni_beta(self):
        productos = agrupar_productos([{"cpe": {"cpeName": "cpe:2.3:a:drupal:drupal:8.0.0:beta10:*:*:*:*:*:*",
                                                "titles": [{"title": "Drupal 8.0.0 Beta 10", "lang": "en"}]}}])
        self.assertEqual(productos[0].titulo, "Drupal")

    def test_agrupar_productos(self):
        productos = agrupar_productos(cargar("nvd_cpes_drupal.json")["products"])
        self.assertTrue(all(isinstance(p.cpe, Cpe) for p in productos))
        self.assertEqual(len(productos), 1)
        self.assertEqual(productos[0].cpe, DRUPAL)
        self.assertEqual(productos[0].titulo, "Drupal")
        self.assertEqual(productos[0].entradas, 16)

    def test_lista_de_versiones_ordenada_sin_obsoletas(self):
        versiones = lista_de_versiones(cargar("nvd_cpes_drupal.json")["products"], DRUPAL)
        textos = [v.version for v in versiones]
        self.assertEqual(textos[0], "7.57")
        self.assertEqual(textos[-1], "8.6.0")
        self.assertEqual(textos, sorted(textos, key=lambda t: [int(x) for x in t.split(".")]))
        ocho_cinco = [v.actualizacion for v in versiones if v.version == "8.5.0"]
        self.assertIn(ocho_cinco[0], ("*", "-"))         # primero la versión final

    def test_extraer_cve(self):
        datos = cargar("nvd_cves_drupal_8.5.0.json")
        cve = next(cve_de_json(v["cve"]) for v in datos["vulnerabilities"] if v["cve"]["id"] == "CVE-2018-7600")
        self.assertEqual(cve.cvss, 9.8)
        self.assertEqual(cve.gravedad, "CRITICAL")
        self.assertEqual(cve.cwes, ("CWE-20",))
        self.assertTrue(cve.referencias[0].es_exploit)
        self.assertTrue(cve.descripcion.startswith("Drupal before 7.58"))
        self.assertEqual(cve.publicado, "2018-03-29")

    def test_sin_cwe_de_nvd(self):
        datos = cargar("nvd_cves_drupal_8.5.0.json")
        for v in datos["vulnerabilities"]:
            self.assertFalse(any(c.startswith("NVD-") for c in cve_de_json(v["cve"]).cwes))

    def test_cvss_v2_saca_la_gravedad_de_fuera(self):
        cve = cve_de_json({"id": "CVE-2000-0001", "metrics": {"cvssMetricV2": [
            {"type": "Primary", "baseSeverity": "HIGH", "cvssData": {"baseScore": 7.5, "vectorString": "AV:N"}}]}})
        self.assertEqual((cve.cvss, cve.gravedad, cve.version_cvss), (7.5, "HIGH", "2.0"))

    def test_cve_sin_metricas(self):
        cve = cve_de_json({"id": "CVE-2026-0001"})
        self.assertIsNone(cve.cvss)
        self.assertEqual(cve.gravedad, "")

    def test_es_id_cve(self):
        self.assertTrue(es_id_cve("CVE-2018-7600"))
        self.assertTrue(es_id_cve("cve-2021-1234567"))
        self.assertFalse(es_id_cve("CVE-2018-76"))
        self.assertFalse(es_id_cve("CVE-2018-7600; rm -rf"))


if __name__ == "__main__":
    unittest.main()
