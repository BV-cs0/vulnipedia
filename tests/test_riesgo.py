import unittest

from vulnipedia.analisis import CON_CVE, ERROR, SIN_CVE, SIN_PRODUCTO, SIN_VERSION, AnalisisServicio
from vulnipedia.cpe import Cpe
from vulnipedia.filtro import AFECTA, Resultado
from vulnipedia.modelos import Coincidencia, Cve, Producto
from vulnipedia.nmap_xml import Host, Puerto
from vulnipedia.riesgo import ALTA, BAJA, MEDIA, evaluar, evaluar_equipo, version_que_corrige

APACHE = Cpe("a", "apache", "http_server")


def puerto(servicio="http", scripts=(), tunel=""):
    return Puerto(80, "tcp", "open", servicio, "Apache httpd", "2.4.49", "", (), scripts, tunel)


def tramo(desde=None, hasta=None, hasta_incluida=None):
    return Coincidencia("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", True, desde_incluida=desde,
                        hasta_excluida=hasta, hasta_incluida=hasta_incluida)


def resultado(cvss, gravedad, kev=False, hasta=None, tramos=None):
    tramos = tramos or (tramo(hasta=hasta),)
    return Resultado(Cve("CVE-1", "2021-01-01", "", cvss, gravedad, "", "3.1", (), (), tuple(tramos), kev),
                     AFECTA, "")


def analisis(resultados=(), estado=CON_CVE, p=None):
    return AnalisisServicio("10.0.0.1", p or puerto(), Producto(APACHE, "Apache httpd", 9), "2.4.49", estado,
                            tuple(resultados), "", Cpe("a", "apache", "http_server", "2.4.49"))


class PruebasRiesgo(unittest.TestCase):
    def test_kev_es_alta(self):
        r = evaluar(analisis([resultado(7.5, "HIGH", kev=True)]))
        self.assertEqual(r.nivel, ALTA)
        self.assertIn("ataques reales", " ".join(r.consejos))

    def test_critica_es_alta_y_alta_es_media(self):
        self.assertEqual(evaluar(analisis([resultado(9.8, "CRITICAL")])).nivel, ALTA)
        self.assertEqual(evaluar(analisis([resultado(7.5, "HIGH")])).nivel, MEDIA)
        self.assertEqual(evaluar(analisis([resultado(3.1, "LOW")])).nivel, BAJA)

    def test_sin_cve_ni_version(self):
        self.assertEqual(evaluar(analisis(estado=SIN_CVE)).nivel, BAJA)
        r = evaluar(analisis(estado=SIN_VERSION))
        self.assertEqual(r.nivel, BAJA)
        self.assertIn("versión", r.consejos[0])
        self.assertIn("no sabe qué programa", evaluar(analisis(estado=SIN_PRODUCTO)).motivos[0])

    def test_servicios_delicados(self):
        self.assertEqual(evaluar(analisis(estado=SIN_VERSION, p=puerto("telnet"))).nivel, ALTA)
        self.assertEqual(evaluar(analisis(estado=SIN_CVE, p=puerto("mysql"))).nivel, MEDIA)
        self.assertEqual(evaluar(analisis(estado=SIN_CVE, p=puerto("microsoft-ds"))).nivel, MEDIA)
        self.assertIn("HTTPS", " ".join(evaluar(analisis(estado=SIN_CVE)).consejos))

    def test_scripts_de_nmap(self):
        anonimo = puerto("ftp", (("ftp-anon", "Anonymous FTP login allowed (FTP code 230)"),))
        r = evaluar(analisis(estado=SIN_CVE, p=anonimo))
        self.assertEqual(r.nivel, ALTA)
        self.assertIn("anonymous_enable=NO", " ".join(r.consejos))
        vulnerable = puerto("http", (("http-vuln-x", "State: VULNERABLE"),))
        self.assertEqual(evaluar(analisis(estado=SIN_CVE, p=vulnerable)).nivel, ALTA)
        cerrado = puerto("ftp", (("ftp-anon", "Anonymous FTP login not allowed"),))
        self.assertEqual(evaluar(analisis(estado=SIN_CVE, p=cerrado)).nivel, BAJA)

    def test_falsos_vulnerable(self):
        for salida in ("State: NOT VULNERABLE", "Title: VULNERABLE server lol",
                       "Anonymous FTP login not allowed\n-rw 1 ftp Anonymous FTP login allowed"):
            with self.subTest(salida=salida):
                p = puerto("ftp" if "FTP" in salida else "http", (("ftp-anon" if "FTP" in salida else "x", salida),))
                self.assertEqual(evaluar(analisis(estado=SIN_CVE, p=p)).nivel, BAJA)
        p = puerto("http", (("http-vuln-x", "VULNERABLE:\n  Algo\n    State: LIKELY VULNERABLE"),))
        self.assertEqual(evaluar(analisis(estado=SIN_CVE, p=p)).nivel, ALTA)

    def test_https_no_pide_https(self):
        self.assertNotIn("HTTPS", " ".join(evaluar(analisis(estado=SIN_CVE, p=puerto(tunel="ssl"))).consejos))

    def test_error_de_nvd_no_es_sin_cve(self):
        r = evaluar(analisis(estado=ERROR))
        self.assertIn("sin comprobar", r.motivos[0])
        self.assertNotIn("sin CVE conocidos", " ".join(r.motivos))

    def test_scripts_de_equipo(self):
        ms17 = Host("10.0.0.9", (), "up", (), (("smb-vuln-ms17-010", "VULNERABLE:\n  State: VULNERABLE"),))
        self.assertEqual(evaluar_equipo(ms17).nivel, ALTA)
        self.assertIsNone(evaluar_equipo(Host("10.0.0.9", (), "up", (), (("smb-os-discovery", "OS: x"),))))

    def test_version_que_corrige_con_varios_tramos(self):
        # A: <2.4.50 y 2.5.0–<2.5.3; B: <2.5.1. 2.4.50 sigue con B y 2.5.1 con A: la buena es 2.5.3.
        a = resultado(9.8, "CRITICAL", tramos=(tramo(hasta="2.4.50"), tramo(desde="2.5.0", hasta="2.5.3")))
        b = resultado(7.5, "HIGH", tramos=(tramo(hasta="2.5.1"),))
        self.assertEqual(version_que_corrige(analisis([a, b])), "2.5.3")
        # «hasta incluida» 3.5: ninguna candidata (3.1) se libra de él → no se recomienda versión.
        c = resultado(9.8, "CRITICAL", tramos=(tramo(hasta_incluida="3.5"),))
        d = resultado(7.5, "HIGH", tramos=(tramo(desde="3.0", hasta="3.1"),))
        self.assertIsNone(version_que_corrige(analisis([c, d])))

    def test_version_que_corrige(self):
        a = analisis([resultado(9.8, "CRITICAL", hasta="2.4.50"), resultado(7.5, "HIGH", hasta="2.4.51")])
        self.assertEqual(version_que_corrige(a), "2.4.51")
        self.assertIn("2.4.51", " ".join(evaluar(a).consejos))
        self.assertIsNone(version_que_corrige(analisis([resultado(9.8, "CRITICAL", hasta="2.4.50"),
                                                        resultado(7.5, "HIGH")])))


if __name__ == "__main__":
    unittest.main()
