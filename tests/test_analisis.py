import unittest

from ayuda import DATOS
from vulnipedia import analisis
from vulnipedia.analisis import (CON_CVE, ERROR, NO_EN_NVD, SIN_CVE, SIN_PRODUCTO, SIN_VERSION, analizar,
                                 elegir_entrada, version_de_puerto, cpe_de_puerto)
from vulnipedia.cpe import Cpe
from vulnipedia.inventario import clave_servicio, exportar_markdown
from vulnipedia.modelos import Coincidencia, Cve, Producto
from vulnipedia.nmap_xml import Host, Informe, Puerto, leer_archivo
from vulnipedia.nvd import BusquedaProductos, ErrorNvd

INFORME = leer_archivo(DATOS / "nmap_dos_hosts.xml")


def cve(id_, criterio, cvss=9.8, gravedad="CRITICAL"):
    return Cve(id_, "2021-10-05", "desc", cvss, gravedad, "", "3.1", ("CWE-22",), (),
               (Coincidencia(criterio, True),))


APACHE = [Cve("CVE-2021-41773", "2021-10-05", "path traversal", 7.5, "HIGH", "", "3.1", ("CWE-22",), (),
              (Coincidencia("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*", True),)),
          cve("CVE-2021-42013", "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"),
          cve("CVE-2000-0001", "cpe:2.3:a:apache:http_server:1.3:*:*:*:*:*:*:*")]   # ruido: no afecta
OPENSSH = [cve("CVE-2016-6210", "cpe:2.3:a:openbsd:openssh:7.2:p2:*:*:*:*:*:*", 5.9, "MEDIUM")]
VSFTPD = [cve("CVE-2011-2523", "cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*")]


class NvdFalso:
    def __init__(self, fallar=()):
        self.fallar = set(fallar)
        self.consultas = []
        self.versiones_de = {
            "a:openbsd:openssh": [Cpe("a", "openbsd", "openssh", "7.2", u) for u in ("-", "p1", "p2")],
            "a:apache:http_server": [Cpe("a", "apache", "http_server", v) for v in ("2.4.48", "2.4.49")],
            "a:vsftpd_project:vsftpd": [Cpe("a", "vsftpd_project", "vsftpd", "2.3.4")],
        }
        self.cves_de = {"7.2p2": OPENSSH, "2.4.49": APACHE, "2.3.4": VSFTPD}

    def versiones(self, producto):
        self.consultas.append(("versiones", producto.clave_producto))
        return self.versiones_de.get(producto.clave_producto, [])

    def cves_de_version(self, cpe):
        self.consultas.append(("cves", cpe.nombre()))
        if cpe.producto in self.fallar:
            raise ErrorNvd("NVD no responde.")
        return self.cves_de.get(cpe.version_completa, [])

    def buscar_productos(self, texto):
        self.consultas.append(("buscar", texto))
        productos = (Producto(Cpe("a", "vsftpd_project", "vsftpd"), "vsftpd", 30),) if texto == "vsftpd" else ()
        return BusquedaProductos(productos, len(productos), len(productos))


def marcar_kev(cves):
    return [c.con_kev(c.id in ("CVE-2021-41773", "CVE-2021-42013")) for c in cves], ""


def por_puerto(hechos):
    return {(a.host, a.puerto.numero): a for a in hechos}


class PruebasAnalisis(unittest.TestCase):
    def test_xml_de_ejemplo(self):
        hechos, aviso = analizar(INFORME, NvdFalso(), marcar_kev)
        p = por_puerto(hechos)
        self.assertEqual(aviso, "")
        self.assertEqual(len(hechos), 5)                     # solo los abiertos de los equipos activos
        ssh = p[("10.10.11.42", 22)]
        self.assertEqual((ssh.estado, ssh.version, ssh.cpe), (CON_CVE, "7.2p2", Cpe("a", "openbsd", "openssh", "7.2", "p2")))
        web = p[("10.10.11.42", 80)]
        self.assertEqual(web.estado, CON_CVE)
        self.assertEqual([r.cve.id for r in web.resultados], ["CVE-2021-42013", "CVE-2021-41773"])
        self.assertEqual((web.explotados, web.peor_cvss, web.peor_gravedad), (2, 9.8, "CRITICAL"))
        self.assertEqual(p[("10.10.11.42", 3306)].estado, SIN_VERSION)
        self.assertEqual(p[("10.10.11.50", 9999)].estado, SIN_PRODUCTO)
        ftp = p[("10.10.11.50", 21)]
        self.assertEqual((ftp.estado, ftp.producto.cpe.fabricante), (CON_CVE, "vsftpd_project"))   # plan B

    def test_version_que_no_esta_en_nvd(self):
        nvd = NvdFalso()
        nvd.versiones_de["a:apache:http_server"] = [Cpe("a", "apache", "http_server", "2.4.48")]
        p = por_puerto(analizar(INFORME, nvd, marcar_kev)[0])
        self.assertEqual(p[("10.10.11.42", 80)].estado, NO_EN_NVD)
        self.assertIn("2.4.49", p[("10.10.11.42", 80)].mensaje)

    def test_producto_que_no_esta_en_nvd(self):
        nvd = NvdFalso()
        del nvd.versiones_de["a:vsftpd_project:vsftpd"]
        p = por_puerto(analizar(INFORME, nvd, marcar_kev)[0])
        self.assertEqual(p[("10.10.11.50", 21)].estado, NO_EN_NVD)

    def test_plan_b_avisa_del_cambio_de_fabricante(self):
        p = por_puerto(analizar(INFORME, NvdFalso(), marcar_kev)[0])
        self.assertIn("vsftpd_project", p[("10.10.11.50", 21)].mensaje)

    def test_plan_b_con_dos_fabricantes_no_adivina(self):
        nvd = NvdFalso()
        dos = (Producto(Cpe("a", "vsftpd_project", "vsftpd"), "vsftpd", 30), Producto(Cpe("a", "otro", "vsftpd"), "v", 2))
        nvd.buscar_productos = lambda texto: BusquedaProductos(dos, 2, 2)
        p = por_puerto(analizar(INFORME, nvd, marcar_kev)[0])
        self.assertEqual(p[("10.10.11.50", 21)].estado, NO_EN_NVD)

    def test_demasiados_servicios_se_recortan(self):
        apache = Puerto(80, "tcp", "open", "http", "Apache httpd", "2.4.49", "", ("cpe:/a:apache:http_server:2.4.49",))
        informe = Informe(tuple(Host(f"10.0.{i // 250}.{i % 250}", (), "up", (apache,)) for i in range(301)), "", "", "")
        hechos, aviso = analizar(informe, NvdFalso(), marcar_kev)
        self.assertEqual(len(hechos), 300)
        self.assertIn("300 primeros", aviso)

    def test_sin_cve(self):
        nvd = NvdFalso()
        nvd.cves_de["2.3.4"] = []
        p = por_puerto(analizar(INFORME, nvd, marcar_kev)[0])
        self.assertEqual(p[("10.10.11.50", 21)].estado, SIN_CVE)

    def test_error_de_red_sigue_con_los_demas(self):
        p = por_puerto(analizar(INFORME, NvdFalso(fallar={"http_server"}), marcar_kev)[0])
        self.assertEqual(p[("10.10.11.42", 80)].estado, ERROR)
        self.assertIn("NVD no responde", p[("10.10.11.42", 80)].mensaje)
        self.assertEqual(p[("10.10.11.50", 21)].estado, CON_CVE)

    def test_misma_version_en_dos_equipos_se_consulta_una_vez(self):
        apache = Puerto(80, "tcp", "open", "http", "Apache httpd", "2.4.49", "", ("cpe:/a:apache:http_server:2.4.49",))
        informe = Informe(tuple(Host(f"10.0.0.{i}", (), "up", (apache,)) for i in range(5)), "", "", "")
        nvd = NvdFalso()
        hechos, _ = analizar(informe, nvd, marcar_kev)
        self.assertEqual(len(hechos), 5)
        self.assertEqual(sum(c[0] == "cves" for c in nvd.consultas), 1)
        self.assertEqual(sum(c[0] == "versiones" for c in nvd.consultas), 1)

    def test_cancelar_y_progreso(self):
        mensajes, vistos = [], []
        hechos, _ = analizar(INFORME, NvdFalso(), marcar_kev, progreso=mensajes.append,
                             cancelado=lambda: len(vistos) >= 2, al_servicio=vistos.append)
        self.assertEqual(len(hechos), 2)
        self.assertEqual(hechos, vistos)
        self.assertEqual(mensajes[0], "Buscando CVE: 1 de 5 — OpenSSH 7.2p2 en 10.10.11.42:22")

    def test_resumen_cuenta_cve_distintos(self):
        cuentas = analisis.resumen(analizar(INFORME, NvdFalso(), marcar_kev)[0])
        self.assertEqual(cuentas, {"CRITICAL": 2, "HIGH": 1, "MEDIUM": 1, "LOW": 0, "": 0, "KEV": 2, "EDB": 0,
                                   "MSF": 0})

    def test_markdown_con_cve(self):
        hechos, _ = analizar(INFORME, NvdFalso(), marcar_kev)
        indice = {(a.host, a.puerto.numero, a.puerto.protocolo): a for a in hechos}
        texto = exportar_markdown(INFORME, indice, lambda c: "Path traversal" if c == "CWE-22" else "")
        self.assertIn("# Escaneo de nmap con sus CVE", texto)
        self.assertIn("| Sí | 7.5 | CVE-2021-41773 | CWE-22 Path traversal |", texto)
        self.assertIn("| 2 | 1 | 1 | 0 | 0 | 2 |", texto)
        self.assertIn("sin versión", texto)
        self.assertTrue(texto.rstrip().endswith("antes de reportarlo."))


class PruebasPiezas(unittest.TestCase):
    def test_version_de_puerto(self):
        sin_cpe = Puerto(22, "tcp", "open", "ssh", "OpenSSH", "7.2p2 Ubuntu 4ubuntu2.10", "", ())
        self.assertEqual(version_de_puerto(sin_cpe, Cpe("a", "openbsd", "openssh")), "7.2p2")
        self.assertEqual(version_de_puerto(Puerto(22, "tcp", "open", "ssh", "OpenSSH", "", "", ()), None), "")
        self.assertEqual(version_de_puerto(Puerto(1, "tcp", "open", "x", "X", "beta", "", ()), None), "")

    def test_horquillas_de_nmap_no_son_versiones(self):
        for texto in ("3.X - 4.X", "9.6.0 or later", "5.7 or earlier", "2.x"):
            with self.subTest(texto=texto):
                p = Puerto(445, "tcp", "open", "x", "Samba smbd", texto, "", ("cpe:/a:samba:samba",))
                self.assertEqual(version_de_puerto(p, Cpe("a", "samba", "samba")), "")

    def test_cpe_de_puerto_ignora_el_sistema(self):
        p = Puerto(22, "tcp", "open", "ssh", "", "", "", ("cpe:/o:linux:linux_kernel", "cpe:/a:openbsd:openssh:7.2p2"))
        self.assertEqual(cpe_de_puerto(p), Cpe("a", "openbsd", "openssh", "7.2p2"))

    def test_elegir_entrada_prefiere_la_final(self):
        versiones = [Cpe("a", "x", "y", "1.0", "rc1"), Cpe("a", "x", "y", "1.0", "-"), Cpe("a", "x", "y", "1.1")]
        self.assertEqual(elegir_entrada("1.0", versiones), versiones[1])
        self.assertEqual(elegir_entrada("1.0.0", versiones), versiones[1])
        self.assertIsNone(elegir_entrada("2.0", versiones))

    def test_clave_servicio(self):
        host = INFORME.hosts[0]
        self.assertEqual(clave_servicio(host, host.puertos[1]), ("10.10.11.42", 80, "tcp"))


if __name__ == "__main__":
    unittest.main()
