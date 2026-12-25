import io
import os
import tempfile
import time
import unittest
import urllib.request
from email.message import Message
from pathlib import Path
from unittest.mock import Mock, patch

from vulnipedia import red

NVD = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2018.meta"


class _Respuesta(io.BytesIO):
    def __init__(self, url: str, datos: bytes = b"datos") -> None:
        super().__init__(datos)
        self.url = url
        self.headers = Message()
        self.headers["Content-Length"] = str(len(datos))

    def geturl(self) -> str:
        return self.url


class PruebasRedirecciones(unittest.TestCase):
    def test_direcciones_permitidas(self) -> None:
        for url in (NVD, "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
                    "https://nvd.nist.gov:443/feeds/x"):
            with self.subTest(url=url):
                self.assertTrue(red.es_url_permitida(url))
        for url in ("http://nvd.nist.gov/feeds/x", "https://nvd.nist.gov.ejemplo.com/x", "https://ejemplo.com/x",
                    "https://usuario:clave@nvd.nist.gov/x", "https://nvd.nist.gov:8443/x", "ftp://nvd.nist.gov/x",
                    "https://[::1/x", "file:///etc/passwd"):
            with self.subTest(url=url):
                self.assertFalse(red.es_url_permitida(url))

    def test_rechaza_redirecciones_fuera(self) -> None:
        manejador = red._SoloServidoresPermitidos()
        peticion = urllib.request.Request(NVD)
        for destino in ("http://nvd.nist.gov/feeds/x", "https://ejemplo.com/x"):
            with self.subTest(destino=destino), self.assertRaisesRegex(ValueError, "rechazado"):
                manejador.redirect_request(peticion, None, 302, "Found", Message(), destino)
        nueva = manejador.redirect_request(peticion, None, 302, "Found", Message(), "https://nvd.nist.gov/otra")
        self.assertEqual(nueva.full_url, "https://nvd.nist.gov/otra")

    def test_comprueba_la_direccion_final_y_la_inicial(self) -> None:
        respuesta = _Respuesta("https://ejemplo.com/final")
        with patch("urllib.request.OpenerDirector.open", return_value=respuesta) as abrir:
            with self.assertRaisesRegex(ValueError, "rechazado"):
                red.abrir_descarga(NVD, 5)
            self.assertTrue(respuesta.closed)
            with self.assertRaisesRegex(ValueError, "rechazado"):
                red.abrir_descarga("https://ejemplo.com/x", 5)
            self.assertEqual(abrir.call_count, 1)
        with patch("urllib.request.OpenerDirector.open", return_value=_Respuesta(NVD)):
            with red.abrir_descarga(NVD, 5) as abierta:
                self.assertEqual(abierta.read(), b"datos")


class PruebasDescargaAArchivo(unittest.TestCase):
    def test_descarga_atomica(self) -> None:
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = Path(carpeta) / "destino"
            ruta.write_bytes(b"previo")
            for limite in (2, 5):
                avance = Mock()
                with patch.object(red, "abrir_descarga", return_value=_Respuesta(NVD)):
                    if limite == 2:
                        with self.assertRaises(red.RespuestaDemasiadoGrande):
                            red.descargar_a_archivo(NVD, ruta, max_bytes=limite)
                        self.assertEqual(ruta.read_bytes(), b"previo")
                    else:
                        self.assertEqual(red.descargar_a_archivo(NVD, ruta, progreso=avance), 5)
                        avance.assert_called_once_with(5, 5)
                        self.assertEqual(ruta.read_bytes(), b"datos")
                self.assertEqual(list(ruta.parent.iterdir()), [ruta])

    def test_temporal_con_sufijo_propio(self) -> None:
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = Path(carpeta) / "sub" / "destino"
            vistos = []

            def cancelado() -> bool:
                vistos.extend(p.name for p in ruta.parent.iterdir())
                return len(vistos) > 0

            with patch.object(red, "abrir_descarga", return_value=_Respuesta(NVD)):
                with self.assertRaises(InterruptedError):
                    red.descargar_a_archivo(NVD, ruta, cancelado=cancelado)
            self.assertTrue(vistos and all(n.endswith(red.SUFIJO_TEMPORAL) for n in vistos))
            self.assertEqual(list(ruta.parent.iterdir()), [])
            if os.name == "posix":
                self.assertEqual(ruta.parent.stat().st_mode & 0o777, 0o700)

    def test_limpia_solo_huerfanos_viejos(self) -> None:
        with tempfile.TemporaryDirectory() as carpeta:
            raiz = Path(carpeta)
            for nombre in ("viejo.descarga", "nuevo.descarga", "viejo.json"):
                (raiz / nombre).write_bytes(b"x")
            antes = time.time() - 2 * 86400
            for nombre in ("viejo.descarga", "viejo.json"):
                os.utime(raiz / nombre, (antes, antes))
            (raiz / "carpeta.descarga").mkdir()
            os.utime(raiz / "carpeta.descarga", (antes, antes))      # vieja, pero no es un fichero normal
            red.limpiar_huerfanos(raiz, time.time())
            self.assertEqual(sorted(p.name for p in raiz.iterdir()),
                             ["carpeta.descarga", "nuevo.descarga", "viejo.json"])


if __name__ == "__main__":
    unittest.main()
