import unittest
from unittest import mock

from ayuda import DATOS
from vulnipedia import nmap_xml
from vulnipedia.nmap_xml import Host, Informe, Puerto, leer, leer_archivo

ARCHIVO = DATOS / "nmap_dos_hosts.xml"


class PruebasInforme(unittest.TestCase):
    def setUp(self):
        self.informe = leer_archivo(ARCHIVO)

    def test_orden_fecha_y_resumen(self):
        self.assertEqual(self.informe, leer(ARCHIVO.read_text(encoding="utf-8")))
        self.assertTrue(self.informe.orden.startswith("nmap "))
        self.assertEqual(self.informe.inicio, "Wed Dec 23 18:00:00 2026")
        self.assertIn("40.12 seconds", self.informe.resumen)

    def test_equipos_y_nombres(self):
        primero, segundo, caido = self.informe.hosts
        self.assertEqual((primero.direccion, primero.nombres, primero.estado), ("10.10.11.42", ("drupal.htb",), "up"))
        self.assertEqual((segundo.direccion, segundo.nombres, segundo.estado), ("10.10.11.50", (), "up"))
        self.assertEqual(caido, Host("10.10.11.99", (), "down", ()))

    def test_puertos_y_cpes(self):
        ssh, web, base, filtrado = self.informe.hosts[0].puertos
        self.assertEqual(ssh, Puerto(22, "tcp", "open", "ssh", "OpenSSH", "7.2p2 Ubuntu 4ubuntu2.10",
                                     "Ubuntu Linux; protocol 2.0",
                                     ("cpe:/a:openbsd:openssh:7.2p2", "cpe:/o:linux:linux_kernel")))
        self.assertEqual((web.numero, web.producto, web.version), (80, "Apache httpd", "2.4.49"))
        self.assertEqual((base.producto, base.version), ("MySQL", ""))
        self.assertEqual((filtrado.numero, filtrado.estado, filtrado.cpes), (8080, "filtered", ()))
        ftp, otro = self.informe.hosts[1].puertos
        self.assertEqual((ftp.producto, ftp.version), ("vsftpd", "2.3.4"))
        self.assertEqual((otro.servicio, otro.producto), ("abyss", ""))

    def test_ipv6_antes_que_mac_y_varios_nombres(self):
        informe = leer("""<nmaprun><host><status state="up"/>
            <address addr="00:11:22:33:44:55" addrtype="mac"/>
            <address addr="2001:db8::1" addrtype="ipv6"/>
            <hostnames><hostname name="uno"/><hostname name="dos"/></hostnames>
            <ports><port protocol="udp" portid="53"><state state="closed"/></port></ports>
            </host></nmaprun>""")
        puerto = Puerto(53, "udp", "closed", "", "", "", "", ())
        self.assertEqual(informe.hosts, (Host("2001:db8::1", ("uno", "dos"), "up", (puerto,)),))

    def test_informe_vacio(self):
        self.assertEqual(leer("<nmaprun/>"), Informe((), "", "", ""))

    def test_caido_sin_puertos_aunque_aparezcan_en_el_xml(self):
        informe = leer('<nmaprun><host><status state="down"/><ports><port portid="8"/></ports></host></nmaprun>')
        self.assertEqual(informe.hosts[0].puertos, ())


class PruebasValidacion(unittest.TestCase):
    def test_entidades(self):
        with self.assertRaisesRegex(ValueError, "entidades"):
            leer('<!DOCTYPE nmaprun [<!ENTITY nombre "dato">]><nmaprun args="&nombre;"/>')

    def test_bomba_de_atributos_por_defecto(self):
        bomba = ('<?xml version="1.0"?><!DOCTYPE nmaprun [<!ATTLIST host x CDATA "' + "A" * 5000 + '">]>'
                 "<nmaprun>" + "<host/>" * 1000 + "</nmaprun>")
        with self.assertRaisesRegex(ValueError, "DTD interno"):
            leer(bomba)

    def test_doctype_normal_de_nmap(self):
        self.assertEqual(leer('<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun/>').hosts, ())

    def test_raiz_distinta(self):
        with self.assertRaisesRegex(ValueError, "nmaprun"):
            leer("<informe/>")

    def test_xml_roto(self):
        for texto in ("", "<nmaprun>", "<nmaprun>\n</otro>"):
            with self.subTest(texto=texto), self.assertRaisesRegex(ValueError, "línea"):
                leer(texto)

    def test_numero_invalido(self):
        for valor in ("", "ocho", "-1", "65536", "1.2"):
            with self.subTest(valor=valor), self.assertRaisesRegex(ValueError, "puerto"):
                leer(f'<nmaprun><host><ports><port portid="{valor}"/></ports></host></nmaprun>')

    def test_limite_en_bytes(self):
        texto = '<nmaprun args="á"/>'
        with mock.patch.object(nmap_xml, "MAX_BYTES", len(texto)):
            with self.assertRaisesRegex(ValueError, "50 MB"):
                leer(texto)
            with self.assertRaisesRegex(ValueError, "50 MB"):
                leer_archivo(ARCHIVO)
        with mock.patch.object(nmap_xml, "MAX_BYTES", len(texto.encode("utf-8"))):
            self.assertEqual(leer(texto).orden, "á")

    def test_rechaza_nulos(self):
        with self.assertRaisesRegex(ValueError, "nulos"):
            leer("<nmaprun/>".encode("utf-16-le").decode("utf-8"))

    def test_codificacion_invalida(self):
        with mock.patch("pathlib.Path.open", mock.mock_open(read_data=b"\xff")):
            with self.assertRaisesRegex(ValueError, "UTF-8"):
                leer_archivo(ARCHIVO)


if __name__ == "__main__":
    unittest.main()
