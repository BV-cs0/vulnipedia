"""Marca de Metasploit: qué CVE tienen módulo, leído del catálogo local de msfconsole."""
import json
import tempfile
import unittest
from unittest import mock
from pathlib import Path

from ayuda import DATOS
from vulnipedia.metasploit import CatalogoMetasploit, indice_de_catalogo, localizar
from vulnipedia.modelos import Cve

CATALOGO = DATOS / "msf_catalogo.json"


def cve(cve_id, modulos=()):
    return Cve(cve_id, "", "", 9.8, "CRITICAL", "", "3.1", (), (), (), False, tuple(modulos))


class PruebasIndice(unittest.TestCase):
    def test_indice_por_cve(self):
        indice = indice_de_catalogo(json.loads(CATALOGO.read_text(encoding="utf-8")))
        self.assertEqual(indice["CVE-2018-7600"], [("exploit/unix/webapp/drupal_drupalgeddon2", 600)])
        self.assertEqual({n for n, _ in indice["CVE-2021-42013"]},
                         {"auxiliary/scanner/http/apache_normalize_path", "exploit/multi/http/apache_normalize_path_rce"})
        self.assertNotIn("post/linux/gather/x", {n for n, _ in indice["CVE-2021-41773"]})   # post no cuenta
        self.assertNotIn("CVE-2020-0001", indice)          # nombre de módulo raro
        self.assertNotIn("CVE-2020-0002", indice)          # referencias sin forma de lista

    def test_catalogo_que_no_es_un_diccionario(self):
        with self.assertRaises(ValueError):
            indice_de_catalogo([1, 2])


class PruebasCatalogo(unittest.TestCase):
    def test_exploits_primero_y_cache(self):
        with tempfile.TemporaryDirectory() as carpeta:
            cache = Path(carpeta) / "indice.json"
            catalogo = CatalogoMetasploit(cache, CATALOGO)
            modulos = catalogo.modulos("cve-2021-41773")
            self.assertEqual([m.nombre for m in modulos], ["exploit/multi/http/apache_normalize_path_rce",
                                                          "auxiliary/scanner/http/apache_normalize_path"])
            self.assertTrue(cache.is_file())
            # La segunda vez sale de la caché (aunque el catálogo «desapareciera» del medio, con la misma firma).
            otra = CatalogoMetasploit(cache, CATALOGO)
            otra._de_catalogo = None                         # si se llamara, fallaría
            self.assertEqual(len(otra.modulos("CVE-2018-7600")), 1)
            self.assertEqual(catalogo.modulos("CVE-1999-0001"), ())

    def test_sin_metasploit_no_marca_nada(self):
        self.assertEqual(CatalogoMetasploit(buscar=False).modulos("CVE-2018-7600"), ())
        self.assertFalse(CatalogoMetasploit(buscar=False).disponible)

    def test_catalogo_roto_avisa_sin_romper(self):
        with tempfile.TemporaryDirectory() as carpeta:
            roto = Path(carpeta) / "roto.json"
            roto.write_text("{no es json", encoding="utf-8")
            catalogo = CatalogoMetasploit(None, roto)
            self.assertEqual(catalogo.modulos("CVE-2018-7600"), ())
            self.assertIn("Metasploit", catalogo.aviso)

    def test_localizar_con_variable(self):
        self.assertEqual(localizar({"VULNIPEDIA_MSF": str(CATALOGO)}), CATALOGO)

    def test_cache_manipulada_se_rehace(self):
        with tempfile.TemporaryDirectory() as carpeta:
            cache = Path(carpeta) / "indice.json"
            CatalogoMetasploit(cache, CATALOGO).modulos("CVE-2018-7600")          # crea la caché buena
            firma = json.loads(cache.read_text(encoding="utf-8"))["firma"]
            for trampa in ({"CVE-2020-1111": [1]}, {"CVE-2020-1111": [["exploit/x"]]}, [], {"x": []}):
                cache.write_text(json.dumps({"firma": firma, "indice": trampa}), encoding="utf-8")
                self.assertEqual(len(CatalogoMetasploit(cache, CATALOGO).modulos("CVE-2018-7600")), 1)

    def test_fallo_pasajero_se_reintenta(self):
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = Path(carpeta) / "msf.json"
            ruta.write_text("{a medias", encoding="utf-8")
            catalogo = CatalogoMetasploit(None, ruta)
            self.assertEqual(catalogo.modulos("CVE-2018-7600"), ())
            with mock.patch.object(catalogo, "_de_catalogo") as leer:      # sin cambios no se relee
                catalogo.modulos("CVE-2018-7600")
                leer.assert_not_called()
            ruta.write_text(CATALOGO.read_text(encoding="utf-8"), encoding="utf-8")
            self.assertEqual(len(catalogo.modulos("CVE-2018-7600")), 1)
            self.assertEqual(catalogo.aviso, "")


class PruebasMarca(unittest.TestCase):
    def test_exploit_publico(self):
        self.assertTrue(cve("CVE-1", ["exploit/a"]).exploit_publico)
        self.assertFalse(cve("CVE-1", ["auxiliary/a"]).exploit_publico)

    def test_servicios_marca_kev_y_metasploit(self):
        from unittest import mock
        from vulnipedia.servicios import Servicios
        kev = mock.Mock(cargado=True)
        kev.ids_explotados.return_value = {"CVE-2018-7600"}
        servicios = Servicios(mock.Mock(), kev, mock.Mock(), mock.Mock(), CatalogoMetasploit(None, CATALOGO))
        marcados, aviso = servicios.marcar_kev([cve("CVE-2018-7600"), cve("CVE-2020-9999")])
        self.assertEqual(aviso, "")
        self.assertTrue(marcados[0].kev and marcados[0].exploit_publico)
        self.assertEqual(marcados[1].metasploit, ())

    def test_metasploit_se_marca_aunque_falle_kev(self):
        from unittest import mock
        from vulnipedia.kev import ErrorKev
        from vulnipedia.servicios import Servicios
        kev = mock.Mock(cargado=False)
        kev.cargar.side_effect = ErrorKev("Sin red.")
        servicios = Servicios(mock.Mock(), kev, mock.Mock(), mock.Mock(), CatalogoMetasploit(None, CATALOGO))
        marcados, aviso = servicios.marcar_kev([cve("CVE-2018-7600")])
        self.assertTrue(marcados[0].exploit_publico)
        self.assertFalse(marcados[0].kev)
        self.assertIn("Sin red.", aviso)

    def test_riesgo_alto_con_exploit(self):
        from test_riesgo import analisis, resultado
        from vulnipedia.filtro import AFECTA, Resultado
        from vulnipedia.riesgo import ALTA, evaluar
        base = resultado(7.5, "HIGH").cve
        con_exploit = Resultado(base.con_metasploit(("exploit/x",)), AFECTA, "")
        r = evaluar(analisis([con_exploit]))
        self.assertEqual(r.nivel, ALTA)
        self.assertIn("Metasploit", " ".join(r.motivos))


if __name__ == "__main__":
    unittest.main()
