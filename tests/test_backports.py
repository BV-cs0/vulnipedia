"""Backports de Ubuntu y Debian: CVE de NVD que el paquete de la distribución ya trae corregidos (vía OSV)."""
import tempfile
import unittest
import urllib.error
from pathlib import Path
from typing import List

from ayuda import DATOS, error_http
from vulnipedia.backports import (Backports, PaqueteDistro, comparar_dpkg, paquete_de_nmap,
                                  upstream_de, version_que_corrige)
from vulnipedia.cache import Cache

OSV = DATOS / "osv"


class AbrirFalso:
    """Sirve los JSON de tests/datos/osv por id; lo que no está, 404. Apunta las peticiones."""

    def __init__(self, fallo: BaseException = None):
        self.fallo = fallo
        self.peticiones: List = []
        self.tiempo_limite = 0.0

    @property
    def ids(self) -> List[str]:
        return [p.full_url.rsplit("/", 1)[1] for p in self.peticiones]

    def __call__(self, peticion, tiempo_limite: float) -> bytes:
        self.peticiones.append(peticion)
        self.tiempo_limite = tiempo_limite
        if self.fallo is not None:
            raise self.fallo
        ruta = OSV / (peticion.full_url.rsplit("/", 1)[1] + ".json")
        if not ruta.is_file():
            raise error_http(404)
        return ruta.read_bytes()


def ssh_ubuntu(revision="4ubuntu2.10", upstream="7.2p2"):
    return paquete_de_nmap("OpenSSH", f"{upstream} Ubuntu {revision}")


class PruebasPaquete(unittest.TestCase):
    def test_openssh_ubuntu(self):
        self.assertEqual(ssh_ubuntu(), PaqueteDistro("ubuntu", ("openssh",), "7.2p2", "4ubuntu2.10",
                                                      "7.2p2-4ubuntu2.10"))

    def test_debian_con_guion_y_restos(self):
        paquete = paquete_de_nmap("OpenSSH", "7.9p1 Debian-10+deb10u2 (protocol 2.0)")
        self.assertEqual((paquete.distro, paquete.version_paquete), ("debian", "7.9p1-10+deb10u2"))

    def test_productos(self):
        self.assertEqual(paquete_de_nmap("Apache httpd", "2.4.29 Ubuntu 3ubuntu0.9").fuentes, ("apache2",))
        self.assertEqual(paquete_de_nmap("MySQL", "5.7.33 Ubuntu 0ubuntu0.16.04.1").fuentes,
                         ("mysql-5.7", "mysql-8.0", "mysql-5.5"))
        self.assertEqual(paquete_de_nmap("Exim smtpd", "4.92 Debian 1").fuentes, ("exim4",))
        self.assertEqual(paquete_de_nmap("Apache Tomcat", "9.0.31 Ubuntu 2").fuentes, ("tomcat9", "tomcat8"))

    def test_sin_revision_o_desconocido(self):
        self.assertIsNone(paquete_de_nmap("Apache httpd", "2.4.41 ((Ubuntu))"))
        self.assertIsNone(paquete_de_nmap("OpenSSH", "7.2p2"))
        self.assertIsNone(paquete_de_nmap("Microsoft IIS httpd", "10.0 Ubuntu 1"))
        self.assertIsNone(paquete_de_nmap("OpenSSH", None))
        self.assertIsNone(paquete_de_nmap("", "7.2p2 Ubuntu 4ubuntu2.10"))

    def test_revision_estricta(self):
        self.assertIsNone(ssh_ubuntu("ubuntu2"))                    # no empieza por dígito
        self.assertIsNone(ssh_ubuntu("4ubuntu2;rm"))                # carácter fuera de la lista
        self.assertIsNone(ssh_ubuntu("4" + "a" * 40))               # más de 40 caracteres
        self.assertIsNotNone(ssh_ubuntu("4" + "a" * 39))


class PruebasDpkg(unittest.TestCase):
    MENORES = [("1.0~rc1", "1.0"), ("1.0~~", "1.0~"), ("1.0", "1.0a"), ("1.0", "1.0+"), ("1.0a", "1.0+"),
               ("2.0", "1:1.0"), ("7.2p2-4ubuntu2.8", "7.2p2-4ubuntu2.10"), ("1.0-1", "1.0-1+deb10u1"),
               ("1.0-1", "1.0-1ubuntu1"), ("1.9", "1.10"), ("1.0~rc1-1", "1.0-1"), ("1.0-1~bpo1", "1.0-1"),
               ("7.2p2", "7.2p10"), ("1.0", "1.0.1"), ("", "0.1")]
    IGUALES = [("1.0", "1.0"), ("1.0", "0:1.0"), ("1.01", "1.1"), ("1.0-0", "1.0"), ("1:7.2p2-4", "1:7.2p2-4")]

    def test_menores_y_mayores(self):
        for menor, mayor in self.MENORES:
            with self.subTest(menor=menor, mayor=mayor):
                self.assertEqual(comparar_dpkg(menor, mayor), -1)
                self.assertEqual(comparar_dpkg(mayor, menor), 1)

    def test_iguales(self):
        for a, b in self.IGUALES:
            with self.subTest(a=a, b=b):
                self.assertEqual(comparar_dpkg(a, b), 0)

    def test_upstream(self):
        self.assertEqual(upstream_de("1:7.2p2-4ubuntu2.1"), "7.2p2")
        self.assertEqual(upstream_de("1:2.0-rc1-3"), "2.0-rc1")
        self.assertEqual(upstream_de("7.2p2"), "7.2p2")


class PruebasBackports(unittest.TestCase):
    def setUp(self):
        self._carpeta = tempfile.TemporaryDirectory()
        self.addCleanup(self._carpeta.cleanup)
        self.cache = Cache(Path(self._carpeta.name))
        self.red = AbrirFalso()
        self.backports = Backports(self.cache, self.red)

    def test_corregido(self):
        self.assertEqual(self.backports.corregido(ssh_ubuntu(), "CVE-2016-6210"), "1:7.2p2-4ubuntu2.1")
        self.assertEqual(self.backports.corregido(ssh_ubuntu("4ubuntu2.1"), "cve-2016-6210"),
                         "1:7.2p2-4ubuntu2.1")              # igual a la que corrige también cuenta
        peticion = self.red.peticiones[0]
        self.assertEqual(peticion.full_url, "https://api.osv.dev/v1/vulns/UBUNTU-CVE-2016-6210")
        self.assertTrue(peticion.get_header("User-agent").startswith("Vulnipedia/"))
        self.assertEqual(self.red.tiempo_limite, 20)

    def test_debian(self):
        paquete = paquete_de_nmap("OpenSSH", "7.9p1 Debian 10+deb10u2")
        self.assertEqual(self.backports.corregido(paquete, "CVE-2021-41617"), "1:7.9p1-10+deb10u2")
        anterior = paquete_de_nmap("OpenSSH", "7.9p1 Debian 10+deb10u1")
        self.assertIsNone(self.backports.corregido(anterior, "CVE-2021-41617"))
        self.assertEqual(self.red.ids, ["DEBIAN-CVE-2021-41617"])      # la segunda vez, de la caché

    def test_version_anterior_no_corregida(self):
        self.assertIsNone(self.backports.corregido(ssh_ubuntu("4ubuntu2.1"), "CVE-2016-10009"))
        self.assertIsNone(self.backports.corregido(ssh_ubuntu("4ubuntu2"), "CVE-2016-6210"))  # en «versions»

    def test_otros_paquetes_y_ecosistemas_no_cuentan(self):
        # 6210 trae Debian:10 fijado en 7.2p2-9 y 10009 «openssh-otro» en 4ubuntu9: si contaran, no bastaría.
        self.assertEqual(self.backports.corregido(ssh_ubuntu(), "CVE-2016-10009"), "1:7.2p2-4ubuntu2.2")
        apache = paquete_de_nmap("Apache httpd", "7.2p2 Ubuntu 4ubuntu2.10")
        self.assertIsNone(self.backports.corregido(apache, "CVE-2016-6210"))

    def test_upstream_distinto_no_se_compara(self):
        self.assertIsNone(self.backports.corregido(ssh_ubuntu("4ubuntu9", "7.2p1"), "CVE-2016-6210"))
        self.assertIsNone(self.backports.corregido(ssh_ubuntu("4ubuntu9", "7.6p2"), "CVE-2016-6210"))
        self.assertEqual(self.backports.corregido(ssh_ubuntu("4ubuntu0.3", "7.6p1"), "CVE-2016-6210"),
                         "1:7.6p1-4ubuntu0.3")

    def test_epoch_en_nuestra_version(self):
        paquete = PaqueteDistro("ubuntu", ("openssh",), "7.2p2", "4ubuntu2.10", "1:7.2p2-4ubuntu2.10")
        entrada = {"affected": [{"package": {"ecosystem": "Ubuntu:16.04:LTS", "name": "openssh"},
                                 "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "2:7.2p2-4ubuntu1"}]}]}]}
        self.assertIsNone(version_que_corrige(paquete, entrada))       # con epoch propio se respeta

    def test_404_se_guarda(self):
        self.assertIsNone(self.backports.corregido(ssh_ubuntu(), "CVE-2099-12345"))
        otra = Backports(self.cache, AbrirFalso(fallo=AssertionError("no debería pedirse")))
        self.assertEqual(otra.corregidos(ssh_ubuntu(), ["CVE-2099-12345"]), ({}, ""))
        self.assertEqual(self.red.ids, ["UBUNTU-CVE-2099-12345"])

    def test_datos_corruptos(self):
        ids = ["CVE-2016-0001", "CVE-2016-0002", "CVE-2016-0003", "CVE-2016-0004"]
        self.assertEqual(self.backports.corregidos(ssh_ubuntu("4ubuntu9"), ids), ({}, ""))
        for entrada in (None, [], {"affected": None}, {"affected": [{"package": {}}]}):
            self.assertIsNone(version_que_corrige(ssh_ubuntu(), entrada))

    def test_json_roto_no_se_guarda(self):
        self.backports.corregido(ssh_ubuntu(), "CVE-2016-0003")
        self.backports.corregido(ssh_ubuntu(), "CVE-2016-0003")
        self.assertEqual(self.red.ids, ["UBUNTU-CVE-2016-0003"] * 2)

    def test_ids_invalidos_no_se_piden(self):
        resultado = self.backports.corregidos(ssh_ubuntu(), ["../../x", "CVE-16-1", None, "CVE-2016-1/../a"])
        self.assertEqual(resultado, ({}, ""))
        self.assertEqual(self.red.peticiones, [])
        self.assertIsNone(self.backports.corregido(ssh_ubuntu(), "CVE-2016-6210?x=1"))
        self.assertEqual(self.backports.corregidos(None, ["CVE-2016-6210"]), ({}, ""))

    def test_sin_red_usa_la_cache(self):
        self.backports.corregido(ssh_ubuntu(), "CVE-2016-6210")
        sin_red = AbrirFalso(fallo=urllib.error.URLError("sin red"))
        corregidos, aviso = Backports(self.cache, sin_red).corregidos(
            ssh_ubuntu(), ["CVE-2016-10009", "CVE-2016-6210", "CVE-2021-41617"])
        self.assertEqual(corregidos, {"CVE-2016-6210": "1:7.2p2-4ubuntu2.1"})
        self.assertIn("OSV", aviso)
        self.assertEqual(len(sin_red.peticiones), 1)           # tras el primer fallo no insiste

    def test_error_del_servidor(self):
        corregidos, aviso = Backports(self.cache, AbrirFalso(fallo=error_http(503))).corregidos(
            ssh_ubuntu(), ["CVE-2016-6210"])
        self.assertEqual(corregidos, {})
        self.assertIn("caché", aviso)

    def test_tope_de_consultas(self):
        ids = [f"CVE-2099-{n:05d}" for n in range(151)]
        corregidos, aviso = self.backports.corregidos(ssh_ubuntu(), ids)
        self.assertEqual(corregidos, {})
        self.assertEqual(len(self.red.peticiones), 150)
        self.assertIn("150", aviso)
        # En la siguiente pasada los 150 salen de la caché y solo se pide el que faltaba.
        self.assertEqual(self.backports.corregidos(ssh_ubuntu(), ids), ({}, ""))
        self.assertEqual(len(self.red.peticiones), 151)

    def test_sin_cache(self):
        self.assertEqual(Backports(None, self.red).corregido(ssh_ubuntu(), "CVE-2016-6210"), "1:7.2p2-4ubuntu2.1")


if __name__ == "__main__":
    unittest.main()
