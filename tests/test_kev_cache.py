import http.client
import tempfile
import unittest
import urllib.error
from pathlib import Path

from ayuda import Reloj, RedFalsa, cargar
from vulnipedia.cache import DIA, Cache
from vulnipedia.kev import CatalogoKev, ErrorKev


class PruebasCache(unittest.TestCase):
    def setUp(self):
        self.carpeta = tempfile.TemporaryDirectory()
        self.addCleanup(self.carpeta.cleanup)
        self.reloj = Reloj()
        self.cache = Cache(Path(self.carpeta.name) / "sub", self.reloj)

    def test_guardar_y_leer(self):
        self.cache.guardar("clave", {"a": [1, "ñ"]})
        self.assertEqual(self.cache.leer("clave", DIA), {"a": [1, "ñ"]})

    def test_caduca(self):
        self.cache.guardar("clave", 1)
        self.reloj.ahora += DIA + 1
        self.assertIsNone(self.cache.leer("clave", DIA))

    def test_no_existe_o_roto(self):
        self.assertIsNone(self.cache.leer("nada", DIA))
        self.cache.guardar("clave", 1)
        for archivo in self.cache.carpeta.iterdir():
            archivo.write_text("{roto", encoding="utf-8")
        self.assertIsNone(self.cache.leer("clave", DIA))

    def test_no_deja_temporales(self):
        self.cache.guardar("clave", 1)
        self.assertEqual([a.suffix for a in self.cache.carpeta.iterdir()], [".json"])


class PruebasKev(unittest.TestCase):
    def setUp(self):
        self.carpeta = tempfile.TemporaryDirectory()
        self.addCleanup(self.carpeta.cleanup)
        self.cache = Cache(Path(self.carpeta.name))

    def test_carga_y_ficha(self):
        red = RedFalsa([cargar("kev.json")])
        catalogo = CatalogoKev(self.cache, red)
        self.assertFalse(catalogo.cargado)
        catalogo.cargar()
        self.assertIn("CVE-2018-7600", catalogo.ids_explotados())
        ficha = catalogo.ficha("cve-2018-7600")
        self.assertIn("Drupal", ficha.nombre)
        self.assertTrue(ficha.fecha)
        self.assertIsNone(catalogo.ficha("CVE-1999-0001"))

    def test_usa_la_cache(self):
        red = RedFalsa([cargar("kev.json")])
        CatalogoKev(self.cache, red).cargar()
        CatalogoKev(self.cache, red).cargar()
        self.assertEqual(len(red.peticiones), 1)

    def test_reintenta_si_llega_cortada(self):
        red = RedFalsa([http.client.IncompleteRead(b"{"), cargar("kev.json")])
        catalogo = CatalogoKev(self.cache, red)
        catalogo.cargar()
        self.assertIn("CVE-2018-7600", catalogo.ids_explotados())

    def test_catalogo_vacio_o_raro_no_se_acepta(self):
        for raro in ({}, {"vulnerabilities": []}, [], {"vulnerabilities": "x"}):
            with self.subTest(raro=raro):
                catalogo = CatalogoKev(self.cache, RedFalsa([raro]))
                with self.assertRaises(ErrorKev):
                    catalogo.cargar(refrescar=True)
                self.assertFalse(catalogo.cargado)
        self.assertEqual(list(self.cache.carpeta.iterdir()), [])

    def test_cache_rota_se_vuelve_a_descargar(self):
        from vulnipedia.kev import URL_KEV
        self.cache.guardar(URL_KEV, {})
        red = RedFalsa([cargar("kev.json")])
        CatalogoKev(self.cache, red).cargar()
        self.assertEqual(len(red.peticiones), 1)

    def test_si_falla_al_refrescar_se_queda_la_de_antes(self):
        catalogo = CatalogoKev(self.cache, RedFalsa([cargar("kev.json"), OSError("x"), OSError("x")]))
        catalogo.cargar()
        catalogo.cargar(refrescar=True)         # sin red: se usa la copia y queda el aviso, sin ErrorKev
        self.assertIn("CVE-2018-7600", catalogo.ids_explotados())
        self.assertTrue(catalogo.aviso.startswith("Sin conexión: se usa la lista KEV descargada el "))

    def test_error_claro_sin_red(self):
        catalogo = CatalogoKev(self.cache, RedFalsa([urllib.error.URLError("sin red")] * 2))
        with self.assertRaises(ErrorKev):
            catalogo.cargar()
        self.assertEqual(catalogo.ids_explotados(), frozenset())


if __name__ == "__main__":
    unittest.main()
