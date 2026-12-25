"""Regresiones de la importación por fichero con un servidor simulado."""
import gzip
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from test_descarga_local import FECHA_META, VACIO, EntornoLocal, cambios


class PruebasRonda(EntornoLocal):
    def test_modified_crece_entre_meta_y_descarga(self) -> None:
        self.preparar("nvdcve-2.0-modified", cambios())
        viejo = f"lastModifiedDate:{FECHA_META}\nsize:{len(VACIO)}\nsha256:{'1' * 64}\n"
        self.metas["nvdcve-2.0-modified.meta"] = [viejo.encode()]
        self.assertEqual(self.actualizar().avisos, ())
        self.assertEqual(self.descargas.count("nvdcve-2.0-modified.json.gz"), 2)
        self.assertEqual(sum(u.endswith("modified.meta") for u in self.consultas), 2)
        self.assertIsNone(self.base.cve("CVE-2021-41773"))

    def test_http_no_detiene_la_ronda(self) -> None:
        original = self.meta
        for anio, codigo, completa in ((2026, 404, True), (2004, 404, False), (2026, 503, False)):
            def leer(url: str) -> bytes:
                if url.endswith(f"{anio}.meta"):
                    raise HTTPError(url, codigo, "Error", {}, None)
                return original(url)

            with self.subTest(anio=anio, codigo=codigo), patch.object(self, "meta", side_effect=leer):
                informe = self.actualizar()
            self.assertEqual(self.base.lista, completa)
            self.assertEqual(len(informe.avisos), int(not completa))
            self.assertIn("feed:modified", self.base.metadatos())
            self.assertNotIn(f"feed:{anio}", self.base.metadatos())
            self.base.borrar()

    def test_sin_red_se_interrumpe(self) -> None:
        with patch.object(self, "meta", side_effect=URLError("sin red")) as leer:
            self.assertTrue(self.actualizar().avisos)
            leer.assert_called_once()
        self.assertFalse(self.base.lista)

    def test_solo_modified_admite_lista_vacia(self) -> None:
        self.preparar("nvdcve-2.0-2010", VACIO)
        informe = self.actualizar()
        self.assertEqual(len(informe.avisos), 1)
        self.assertIn("vacío", informe.avisos[0])
        self.assertNotIn("feed:2010", self.base.metadatos())
        self.assertIn("feed:modified", self.base.metadatos())
        self.assertFalse(self.base.lista)

    def test_epss_sin_red_no_impide_completar_y_se_reintenta(self) -> None:
        self.corte = "epss"
        self.assertIn("EPSS", self.actualizar().avisos[0])
        self.assertTrue(self.base.lista)
        self.assertNotIn("epss_fecha", self.base.metadatos())
        self.corte = ""
        self.assertEqual(self.actualizar().ficheros, 1)
        self.assertEqual(self.base.estado().epss, 2)

    def test_epss_repetido_conserva_la_ultima_fila(self) -> None:
        datos = b"#modelo\ncve,epss,percentile\nCVE-2018-7600,0.2,0.3\nCVE-2018-7600,0.8,0.9\n"
        (self.raiz / "epss_scores-current.csv.gz").write_bytes(gzip.compress(datos))
        self.assertEqual(self.actualizar().avisos, ())
        self.assertEqual(self.base.estado().epss, 1)
        valor = self.base.epss(["CVE-2018-7600"])["CVE-2018-7600"]
        self.assertEqual((valor.probabilidad, valor.percentil), (0.8, 0.9))
