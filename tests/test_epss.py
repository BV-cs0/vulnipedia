"""Puntuación EPSS de FIRST, con la red simulada y la caché en una carpeta temporal."""
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from ayuda import Reloj, RedFalsa, error_http
from vulnipedia import __version__
from vulnipedia.cache import DIA, Cache
from vulnipedia.epss import (MAX_POR_PETICION, TIEMPO_LIMITE, Epss, FuenteEpss, epss_de_dato,
                             normalizar, texto_epss)


def respuesta(*datos):
    return {"status": "OK", "status-code": 200, "total": len(datos), "data": list(datos)}


def dato(cve, epss="0.97", percentil="0.99", fecha="2026-12-23"):
    return {"cve": cve, "epss": epss, "percentile": percentil, "date": fecha}


def pedidos(url):
    return parse_qs(urlsplit(url).query)["cve"][0].split(",")


class ConTiempos(RedFalsa):
    """RedFalsa que además apunta el tiempo límite de cada petición."""

    def __init__(self, respuestas):
        super().__init__(respuestas)
        self.tiempos = []

    def __call__(self, peticion, tiempo_limite):
        self.tiempos.append(tiempo_limite)
        return super().__call__(peticion, tiempo_limite)


class Base(unittest.TestCase):
    def setUp(self):
        self._carpeta = tempfile.TemporaryDirectory()
        self.addCleanup(self._carpeta.cleanup)
        self.reloj = Reloj()
        self.cache = Cache(Path(self._carpeta.name), reloj=self.reloj)


class PruebasConsulta(Base):
    def test_puntuaciones_y_peticion(self):
        red = ConTiempos([respuesta(dato("CVE-2018-7600"), dato("CVE-2021-41773", "0.5", "0.8"))])
        puntos, aviso = FuenteEpss(self.cache, red).puntuaciones(["cve-2018-7600", "CVE-2021-41773"])
        self.assertEqual(aviso, "")
        self.assertEqual(puntos["CVE-2018-7600"], Epss(0.97, 0.99, "2026-12-23"))
        self.assertEqual(puntos["CVE-2021-41773"].probabilidad, 0.5)
        self.assertTrue(red.urls[0].startswith("https://api.first.org/data/v1/epss?cve="))
        self.assertEqual(pedidos(red.urls[0]), ["CVE-2018-7600", "CVE-2021-41773"])
        self.assertEqual(red.peticiones[0].get_header("User-agent"), f"Vulnipedia/{__version__}")
        self.assertEqual(red.tiempos, [TIEMPO_LIMITE])

    def test_cache_incluye_los_que_no_tienen_puntuacion(self):
        red = RedFalsa([respuesta(dato("CVE-2018-7600"))])
        fuente = FuenteEpss(self.cache, red)
        fuente.puntuaciones(["CVE-2018-7600", "CVE-2099-0001"])
        puntos, aviso = FuenteEpss(self.cache, RedFalsa([])).puntuaciones(["CVE-2018-7600", "CVE-2099-0001"])
        self.assertEqual((set(puntos), aviso), ({"CVE-2018-7600"}, ""))      # sin pedir nada otra vez
        self.reloj.ahora += DIA + 1                                         # caducada: se vuelve a pedir
        red = RedFalsa([respuesta()])
        FuenteEpss(self.cache, red).puntuaciones(["CVE-2018-7600", "CVE-2099-0001"])
        self.assertEqual(pedidos(red.urls[0]), ["CVE-2018-7600", "CVE-2099-0001"])

    def test_tandas_de_cien(self):
        ids = [f"CVE-2020-{n:05d}" for n in range(150)]
        red = RedFalsa([respuesta(), respuesta()])
        _, aviso = FuenteEpss(self.cache, red).puntuaciones(ids)
        self.assertEqual(aviso, "")
        self.assertEqual([len(pedidos(u)) for u in red.urls], [MAX_POR_PETICION, 50])

    def test_entrada_rara_y_repetida(self):
        red = RedFalsa([respuesta()])
        FuenteEpss(self.cache, red).puntuaciones(["CVE-2020-0001", "cve-2020-0001", "x&cve=1", "", None])
        self.assertEqual(pedidos(red.urls[0]), ["CVE-2020-0001"])
        sin_nada = RedFalsa([])
        self.assertEqual(FuenteEpss(self.cache, sin_nada).puntuaciones([]), ({}, ""))
        self.assertEqual(sin_nada.urls, [])

    def test_datos_invalidos_se_descartan(self):
        red = RedFalsa([respuesta(dato("CVE-2020-0001", "1.5"), dato("CVE-2020-0002", percentil="-0.1"),
                                  dato("CVE-2020-0003", "nan"), dato("XYZ"), dato("CVE-2020-0004", True),
                                  dato("CVE-2020-0005", fecha="ayer"), dato("CVE-2020-0006"), "basura")])
        ids = [f"CVE-2020-000{n}" for n in range(1, 6)]
        puntos, aviso = FuenteEpss(self.cache, red).puntuaciones(ids)
        self.assertEqual(aviso, "")
        self.assertEqual(set(puntos), {"CVE-2020-0005"})          # el CVE-2020-0006 no se había pedido
        self.assertEqual(puntos["CVE-2020-0005"].fecha, "")


class PruebasSinRed(Base):
    def test_sin_red_devuelve_la_cache_y_avisa(self):
        FuenteEpss(self.cache, RedFalsa([respuesta(dato("CVE-2018-7600"))])).puntuaciones(["CVE-2018-7600"])
        red = RedFalsa([OSError("sin red"), OSError("sin red")])
        puntos, aviso = FuenteEpss(self.cache, red).puntuaciones(["CVE-2018-7600", "CVE-2021-41773"])
        self.assertEqual(set(puntos), {"CVE-2018-7600"})
        self.assertIn("EPSS", aviso)
        self.assertEqual(len(red.urls), 2)                         # dos intentos

    def test_reintenta_una_vez(self):
        red = RedFalsa([error_http(503), respuesta(dato("CVE-2018-7600"))])
        puntos, aviso = FuenteEpss(self.cache, red).puntuaciones(["CVE-2018-7600"])
        self.assertEqual((set(puntos), aviso), ({"CVE-2018-7600"}, ""))

    def test_formato_raro_avisa(self):
        for mala in ({"status": "error", "data": []}, {"status": "OK"}, [1, 2], {"status": "OK", "data": {}}):
            puntos, aviso = FuenteEpss(self.cache, RedFalsa([mala])).puntuaciones(["CVE-2018-7600"])
            self.assertEqual(puntos, {})
            self.assertIn("formato", aviso)

    def test_respuesta_que_no_es_json(self):
        puntos, aviso = FuenteEpss(self.cache, lambda p, t: b"<html>portal</html>").puntuaciones(["CVE-2018-7600"])
        self.assertEqual(puntos, {})
        self.assertIn("formato", aviso)

    def test_fallo_inesperado_no_rompe(self):
        def falla(peticion, tiempo):
            raise RuntimeError("algo raro")
        puntos, aviso = FuenteEpss(self.cache, falla).puntuaciones(["CVE-2018-7600"])
        self.assertEqual(puntos, {})
        self.assertIn("RuntimeError", aviso)

    def test_cache_manipulada_se_ignora(self):
        self.cache.guardar("epss:CVE-2018-7600", {"epss": 7, "percentil": 0.5, "fecha": ""})
        self.cache.guardar("epss:CVE-2021-41773", ["raro"])
        red = RedFalsa([respuesta(dato("CVE-2018-7600"))])
        puntos, _ = FuenteEpss(self.cache, red).puntuaciones(["CVE-2018-7600", "CVE-2021-41773"])
        self.assertEqual(puntos["CVE-2018-7600"].probabilidad, 0.97)
        self.assertEqual(len(pedidos(red.urls[0])), 2)


class PruebasTexto(unittest.TestCase):
    def test_texto_epss(self):
        self.assertEqual(texto_epss(Epss(0.973, 0.99, "")), "97,3 %")
        self.assertEqual(texto_epss(Epss(0.00042, 0.1, "")), "0,0 %")
        self.assertEqual(texto_epss(Epss(1.0, 1.0, "")), "100,0 %")
        self.assertEqual(texto_epss(None), "")

    def test_dato_y_normalizar(self):
        self.assertEqual(epss_de_dato(dato(" cve-2020-0001 ", 0, 1)), ("CVE-2020-0001", Epss(0.0, 1.0, "2026-12-23")))
        self.assertIsNone(epss_de_dato(dato("CVE-2020-0001", "inf")))
        self.assertEqual(normalizar(["CVE-2020-0001", "CVE-2020-0001", "CVE-1-1"]), ["CVE-2020-0001"])


if __name__ == "__main__":
    unittest.main()
