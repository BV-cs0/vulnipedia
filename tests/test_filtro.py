import unittest

from ayuda import cargar
from vulnipedia.cpe import Cpe
from vulnipedia.filtro import AFECTA, DUDOSO, NO_AFECTA, clasificar, filtrar
from vulnipedia.kev import fichas_de_json
from vulnipedia.modelos import Coincidencia, Cve, Rama, cve_de_json


def cves_reales():
    explotados = fichas_de_json(cargar("kev.json"))
    datos = cargar("nvd_cves_drupal_8.5.0.json")
    return [cve_de_json(v["cve"]).con_kev(v["cve"]["id"] in explotados) for v in datos["vulnerabilities"]]


def drupal(version, actualizacion="*"):
    return Cpe("a", "drupal", "drupal", version, actualizacion)


def cve_con(*coincidencias, cvss=5.0, kev=False, fecha="2020-01-01", cve_id="CVE-2020-0001"):
    return Cve(cve_id, fecha, "", cvss, "MEDIUM", "", "3.1", ("CWE-79",), (), tuple(coincidencias), kev)


class PruebasFiltroReal(unittest.TestCase):
    def setUp(self):
        self.cves = {c.id: c for c in cves_reales()}

    def test_drupalgeddon2_afecta_a_8_5_0(self):
        r = clasificar(self.cves["CVE-2018-7600"], drupal("8.5.0"))
        self.assertEqual(r.estado, AFECTA)
        self.assertEqual(r.motivo, "8.5.0 ≤ v < 8.5.1")

    def test_drupalgeddon2_no_afecta_a_8_5_1(self):
        self.assertEqual(clasificar(self.cves["CVE-2018-7600"], drupal("8.5.1")).estado, NO_AFECTA)

    def test_drupalgeddon2_afecta_a_drupal_7(self):
        r = clasificar(self.cves["CVE-2018-7600"], drupal("7.57"))
        self.assertEqual((r.estado, r.motivo), (AFECTA, "v ≤ 7.57"))

    def test_modulo_de_drupal_6_no_cuenta(self):
        r = clasificar(self.cves["CVE-2013-0318"], drupal("8.5.0"))
        self.assertNotEqual(r.estado, AFECTA)
        ids = [x.cve.id for x in filtrar(self.cves.values(), drupal("8.5.0"), mostrar_dudosos=True)]
        self.assertNotIn("CVE-2013-0318", ids)

    def test_orden_pone_primero_los_kev(self):
        resultados = filtrar(self.cves.values(), drupal("8.5.0"))
        kev = [r.cve.kev for r in resultados]
        self.assertEqual(kev, sorted(kev, reverse=True))
        self.assertTrue(resultados[0].cve.kev)
        self.assertIn("CVE-2018-7600", [r.cve.id for r in resultados[:2]])

    def test_solo_kev_y_por_tipo(self):
        solo_kev = filtrar(self.cves.values(), drupal("8.5.0"), solo_kev=True)
        self.assertTrue(solo_kev and all(r.cve.kev for r in solo_kev))
        por_tipo = filtrar(self.cves.values(), drupal("8.5.0"), cwe="CWE-502")
        self.assertEqual([r.cve.id for r in por_tipo], ["CVE-2019-6340"])


class PruebasRama(unittest.TestCase):
    """«Drupal 8»: todos los CVE que afectan a alguna versión 8.x."""

    def setUp(self):
        datos = cargar("nvd_cves_drupal_rama8.json")
        self.cves = {v["cve"]["id"]: cve_de_json(v["cve"]) for v in datos["vulnerabilities"]}
        self.rama = Rama(Cpe("a", "drupal", "drupal"), "8")

    def test_drupalgeddon2_afecta_a_la_rama_8_con_sus_tramos(self):
        r = clasificar(self.cves["CVE-2018-7600"], self.rama)
        self.assertEqual(r.estado, AFECTA)
        self.assertEqual(r.motivo, "8.0.0 ≤ v < 8.3.9; 8.4.0 ≤ v < 8.4.6; 8.5.0 ≤ v < 8.5.1")
        self.assertNotIn("7.57", r.motivo)           # el tramo de Drupal 7 no se enseña en la rama 8

    def test_drupalgeddon2_no_afecta_a_la_rama_9(self):
        r = clasificar(self.cves["CVE-2018-7600"], Rama(Cpe("a", "drupal", "drupal"), "9"))
        self.assertEqual(r.estado, NO_AFECTA)

    def test_rama_7(self):
        r = clasificar(self.cves["CVE-2018-7600"], Rama(Cpe("a", "drupal", "drupal"), "7"))
        self.assertEqual((r.estado, r.motivo), (AFECTA, "v ≤ 7.57"))

    def test_solapes(self):
        def cve(**limites):
            return cve_con(Coincidencia("cpe:2.3:a:drupal:drupal:*:*:*:*:*:*:*:*", True, **limites))
        casos = [({"hasta_excluida": "8.0.0"}, NO_AFECTA), ({"hasta_incluida": "8.0.0"}, AFECTA),
                 ({"desde_incluida": "9.0"}, NO_AFECTA), ({"desde_incluida": "8.9.20"}, AFECTA),
                 ({"desde_excluida": "7.0", "hasta_excluida": "10"}, AFECTA),
                 ({"desde_incluida": "6.0", "hasta_excluida": "7.9"}, NO_AFECTA)]
        for limites, esperado in casos:
            with self.subTest(limites=limites):
                self.assertEqual(clasificar(cve(**limites), self.rama).estado, esperado)

    def test_version_concreta_dentro_y_fuera(self):
        dentro = cve_con(Coincidencia("cpe:2.3:a:drupal:drupal:8.2.1:*:*:*:*:*:*:*", True))
        fuera = cve_con(Coincidencia("cpe:2.3:a:drupal:drupal:9.0.0:*:*:*:*:*:*:*", True))
        self.assertEqual(clasificar(dentro, self.rama).estado, AFECTA)
        self.assertEqual(clasificar(fuera, self.rama).estado, NO_AFECTA)


class PruebasFiltroSintetico(unittest.TestCase):
    def test_version_concreta(self):
        cve = cve_con(Coincidencia("cpe:2.3:a:drupal:drupal:8.5.0:*:*:*:*:*:*:*", True))
        self.assertEqual(clasificar(cve, drupal("8.5")).estado, AFECTA)
        self.assertEqual(clasificar(cve, drupal("8.5.1")).estado, NO_AFECTA)

    def test_actualizacion_distinta_no_afecta(self):
        cve = cve_con(Coincidencia("cpe:2.3:a:drupal:drupal:8.5.0:rc1:*:*:*:*:*:*", True))
        self.assertEqual(clasificar(cve, drupal("8.5.0", "beta1")).estado, NO_AFECTA)
        self.assertEqual(clasificar(cve, drupal("8.5.0", "RC1")).estado, AFECTA)
        self.assertEqual(clasificar(cve, drupal("8.5.0")).estado, NO_AFECTA)   # la final no es la rc1

    def test_guion_solo_vale_para_la_final(self):
        cve = cve_con(Coincidencia("cpe:2.3:a:drupal:drupal:8.5.0:-:*:*:*:*:*:*", True))
        self.assertEqual(clasificar(cve, drupal("8.5.0")).estado, AFECTA)
        self.assertEqual(clasificar(cve, drupal("8.5.0", "-")).estado, AFECTA)
        self.assertEqual(clasificar(cve, drupal("8.5.0", "rc1")).estado, NO_AFECTA)

    def test_rango_tiene_en_cuenta_la_actualizacion(self):
        hasta = cve_con(Coincidencia("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", True, hasta_excluida="9.8p1"))
        openssh = lambda v, u="*": Cpe("a", "openbsd", "openssh", v, u)   # noqa: E731
        self.assertEqual(clasificar(hasta, openssh("9.8", "p1")).estado, NO_AFECTA)
        self.assertEqual(clasificar(hasta, openssh("9.7", "p1")).estado, AFECTA)
        rc = cve_con(Coincidencia("cpe:2.3:a:drupal:drupal:*:*:*:*:*:*:*:*", True, hasta_excluida="8.0.0"))
        self.assertEqual(clasificar(rc, drupal("8.0.0", "rc1")).estado, AFECTA)

    def test_heartbleed_en_openssl_1_0_1a(self):
        cve = cve_con(Coincidencia("cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", True,
                                   desde_incluida="1.0.1", hasta_excluida="1.0.1g"), cve_id="CVE-2014-0160")
        openssl = lambda v: Cpe("a", "openssl", "openssl", v)   # noqa: E731
        for version in ("1.0.1", "1.0.1a", "1.0.1f"):
            with self.subTest(version=version):
                self.assertEqual(clasificar(cve, openssl(version)).estado, AFECTA)
        self.assertEqual(clasificar(cve, openssl("1.0.1g")).estado, NO_AFECTA)

    def test_comodin_sin_rango_es_dudoso(self):
        cve = cve_con(Coincidencia("cpe:2.3:a:drupal:drupal:*:*:*:*:*:*:*:*", True))
        self.assertEqual(clasificar(cve, drupal("8.5.0")).estado, DUDOSO)
        self.assertEqual(filtrar([cve], drupal("8.5.0")), [])
        self.assertEqual(len(filtrar([cve], drupal("8.5.0"), mostrar_dudosos=True)), 1)

    def test_no_vulnerable_u_otro_producto_no_cuenta(self):
        cve = cve_con(Coincidencia("cpe:2.3:a:drupal:drupal:8.5.0:*:*:*:*:*:*:*", False),
                      Coincidencia("cpe:2.3:a:otro:drupal:8.5.0:*:*:*:*:*:*:*", True))
        self.assertEqual(clasificar(cve, drupal("8.5.0")).estado, NO_AFECTA)

    def test_orden_por_cvss_y_fecha(self):
        a = cve_con(Coincidencia("cpe:2.3:a:drupal:drupal:*:*:*:*:*:*:*:*", True, "1.0"), cvss=5.0,
                    cve_id="CVE-1-A")
        b = cve_con(*a.coincidencias, cvss=9.0, cve_id="CVE-1-B")
        c = cve_con(*a.coincidencias, cvss=9.0, fecha="2024-01-01", cve_id="CVE-1-C")
        d = cve_con(*a.coincidencias, cvss=None, cve_id="CVE-1-D")
        self.assertEqual([r.cve.id for r in filtrar([a, b, c, d], drupal("2.0"))],
                         ["CVE-1-C", "CVE-1-B", "CVE-1-A", "CVE-1-D"])


if __name__ == "__main__":
    unittest.main()
