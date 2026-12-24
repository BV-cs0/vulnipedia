import unittest
from dataclasses import replace

from vulnipedia.analisis import CON_CVE, ERROR, AnalisisServicio
from vulnipedia.comparar import (CAMBIO, CERRADO, MEJOR, NUEVO, PEOR, CambioServicio, cambios_markdown, comparar,
                                 lineas_resumen)
from vulnipedia.cpe import Cpe
from vulnipedia.filtro import AFECTA, Resultado
from vulnipedia.modelos import Cve, Producto
from vulnipedia.nmap_xml import Host, Informe, Puerto
from vulnipedia.riesgo import ALTA, BAJA

APACHE = Cpe("a", "apache", "http_server")


def puerto(numero=80, servicio="http", producto="Apache httpd", version="2.4.49", estado="open", protocolo="tcp"):
    return Puerto(numero, protocolo, estado, servicio, producto, version, "", ())


def equipo(*puertos, direccion="10.0.0.5", estado="up", nombres=()):
    return Host(direccion, nombres, estado, tuple(puertos))


def informe(*equipos):
    return Informe(tuple(equipos), "nmap -sV 10.0.0.5", "Thu Dec 24 10:00:00 2026", "")


def cve(id_cve, cvss=9.8, gravedad="CRITICAL", kev=False):
    return Cve(id_cve, "2021-10-05", "", cvss, gravedad, "", "3.1", (), (), (), kev)


def analisis(host, p, *cves, estado=CON_CVE):
    resultados = tuple(Resultado(c, AFECTA, "versión 2.4.49") for c in cves)
    a = AnalisisServicio(host.direccion, p, Producto(APACHE, "Apache httpd", 9), p.version, estado, resultados,
                         "", Cpe("a", "apache", "http_server", p.version))
    return {(host.direccion, p.numero, p.protocolo): a}


class PruebasComparar(unittest.TestCase):
    def setUp(self):
        self.ssh = puerto(22, "ssh", "OpenSSH", "7.2p2")
        self.web = puerto()
        self.antes = informe(equipo(self.ssh, self.web))

    def test_sin_cambios_esta_vacio(self):
        cambios = comparar(self.antes, self.antes)
        self.assertTrue(cambios.vacio)
        self.assertEqual(lineas_resumen(cambios), [(CAMBIO, "No hay cambios entre los dos escaneos.")])
        self.assertIn("No hay cambios entre los dos escaneos.", cambios_markdown(cambios, "a", "b"))

    def test_puerto_nuevo(self):
        nuevo = puerto(8080, "http", "Apache", "2.4.49")
        cambios = comparar(self.antes, informe(equipo(self.ssh, self.web, nuevo)))
        (cambio_equipo,) = cambios.equipos
        self.assertEqual([n.puerto for n in cambio_equipo.abiertos], [nuevo])
        self.assertIn((NUEVO, "+ 10.0.0.5:8080/tcp http (Apache 2.4.49)"), lineas_resumen(cambios))

    def test_puerto_cerrado_y_los_no_abiertos_no_cuentan(self):
        filtrado = replace(self.web, estado="filtered")
        cambios = comparar(self.antes, informe(equipo(self.ssh, filtrado)))
        self.assertEqual(cambios.equipos[0].cerrados, (self.web,))
        self.assertEqual(lineas_resumen(cambios)[0][0], CERRADO)
        cerrado_antes = informe(equipo(self.ssh, self.web, puerto(25, "smtp", estado="closed")))
        self.assertTrue(comparar(cerrado_antes, self.antes).vacio)

    def test_cambio_de_version(self):
        cambios = comparar(self.antes, informe(equipo(self.ssh, replace(self.web, version="2.4.51"))))
        (cambio,) = cambios.equipos[0].cambiados
        self.assertEqual(cambio.servicio, (CambioServicio("versión", "2.4.49", "2.4.51"),))
        self.assertIn((CAMBIO, "~ 10.0.0.5:80/tcp versión: 2.4.49 → 2.4.51"), lineas_resumen(cambios))
        self.assertIn("| Versión | 10.0.0.5:80/tcp | 2.4.49 | 2.4.51 |", cambios_markdown(cambios, "a", "b"))

    def test_cve_resuelto_y_riesgo_mejor(self):
        host = self.antes.hosts[0]
        nuevo_web = replace(self.web, version="2.4.51")
        despues = informe(equipo(self.ssh, nuevo_web))
        a_antes = analisis(host, self.web, cve("CVE-2021-41773", 7.5, "HIGH", kev=True), cve("CVE-2021-42013"))
        a_despues = analisis(host, nuevo_web, cve("CVE-2021-42013"), cve("CVE-2022-0001", 3.1, "LOW"))
        cambios = comparar(self.antes, despues, a_antes, a_despues)
        (cambio,) = cambios.equipos[0].cambiados
        self.assertEqual([c.id for c in cambio.cves_resueltos], ["CVE-2021-41773"])
        self.assertEqual([c.id for c in cambio.cves_nuevos], ["CVE-2022-0001"])
        self.assertEqual((cambio.riesgo_antes, cambio.riesgo_despues), (ALTA, ALTA))
        self.assertFalse(cambio.cambia_riesgo)
        lineas = lineas_resumen(cambios)
        self.assertIn((MEJOR, "- 10.0.0.5:80/tcp CVE-2021-41773: ya no aparece"), lineas)
        self.assertIn((PEOR, "+ 10.0.0.5:80/tcp CVE-2022-0001 (CVSS 3.1): CVE nuevo"), lineas)

    def test_cambio_de_riesgo(self):
        host = self.antes.hosts[0]
        a_antes = analisis(host, self.web, cve("CVE-2021-41773", 7.5, "HIGH", kev=True))
        a_despues = analisis(host, self.web)
        cambios = comparar(self.antes, self.antes, a_antes, a_despues)
        (cambio,) = cambios.equipos[0].cambiados
        self.assertEqual((cambio.riesgo_antes, cambio.riesgo_despues), (ALTA, BAJA))
        self.assertFalse(cambio.empeora)
        self.assertIn((MEJOR, "▼ 10.0.0.5:80/tcp riesgo alta → baja"), lineas_resumen(cambios))
        peor = comparar(self.antes, self.antes, a_despues, a_antes)
        self.assertTrue(peor.equipos[0].cambiados[0].empeora)
        self.assertIn((PEOR, "▲ 10.0.0.5:80/tcp riesgo baja → alta"), lineas_resumen(peor))
        self.assertIn("| Riesgo | 10.0.0.5:80/tcp | baja | alta |", cambios_markdown(peor, "a", "b"))

    def test_un_error_de_nvd_no_resuelve_cves(self):
        host = self.antes.hosts[0]
        a_antes = analisis(host, self.web, cve("CVE-2021-41773"))
        a_despues = analisis(host, self.web, estado=ERROR)
        self.assertTrue(comparar(self.antes, self.antes, a_antes, a_despues).vacio)

    def test_puerto_nuevo_con_sus_cve(self):
        nuevo = puerto(8080, "http", "Apache", "2.4.49")
        despues = informe(equipo(self.ssh, self.web, nuevo))
        a_despues = analisis(despues.hosts[0], nuevo, cve("CVE-2021-41773", kev=True))
        cambios = comparar(self.antes, despues, {}, a_despues)
        self.assertEqual(cambios.equipos[0].abiertos[0].riesgo, ALTA)
        self.assertIn((NUEVO, "+ 10.0.0.5:8080/tcp http (Apache 2.4.49) · 1 CVE, riesgo alta"),
                      lineas_resumen(cambios))

    def test_equipos_nuevos_y_caidos(self):
        otro = equipo(puerto(3306, "mysql", "MySQL", "5.7"), direccion="10.0.0.9", nombres=("db.local",))
        cambios = comparar(informe(equipo(self.ssh, self.web), otro),
                           informe(equipo(self.ssh, self.web, direccion="10.0.0.7"),
                                   replace(otro, estado="down", puertos=())))
        self.assertEqual([h.direccion for h in cambios.equipos_nuevos], ["10.0.0.7"])
        self.assertEqual([h.direccion for h in cambios.equipos_caidos], ["10.0.0.5", "10.0.0.9"])
        lineas = lineas_resumen(cambios)
        self.assertIn((NUEVO, "+ equipo 10.0.0.7: 2 puertos abiertos"), lineas)
        self.assertIn((CERRADO, "- equipo 10.0.0.9 (db.local): ya no responde"), lineas)
        texto = "\n".join(cambios_markdown(cambios, "a", "b"))
        self.assertIn("## Equipos que ya no responden", texto)
        self.assertIn("- 10.0.0.7: 22/tcp ssh (OpenSSH 7.2p2), 80/tcp http (Apache httpd 2.4.49)", texto)

    def test_tecnologias_de_whatweb(self):
        wordpress = puerto(80, "web", "WordPress", "5.8", protocolo="web:wordpress")
        cambios = comparar(informe(equipo(self.web, wordpress)),
                           informe(equipo(self.web, replace(wordpress, version="6.4"))))
        self.assertIn((CAMBIO, "~ 10.0.0.5:80/web versión: 5.8 → 6.4"), lineas_resumen(cambios))
        cerrada = comparar(informe(equipo(self.web, wordpress)), informe(equipo(self.web)))
        self.assertIn("WordPress 5.8 (tecnología web)", lineas_resumen(cerrada)[0][1])

    def test_markdown_escapa_y_texto_plano(self):
        raro = replace(self.web, producto="uno|dos\n<img>\u202e", version="[x](y)")
        cambios = comparar(self.antes, informe(equipo(self.ssh, raro)))
        texto = "\n".join(cambios_markdown(cambios, "antes|1", "después"))
        self.assertIn(r"uno\|dos &lt;img&gt;", texto)
        self.assertIn(r"**Antes** · antes\|1", texto)
        self.assertNotIn("<img>", texto)
        self.assertNotIn("\u202e", texto)
        self.assertTrue(all("\n" not in t and "\u202e" not in t for _, t in lineas_resumen(cambios)))


if __name__ == "__main__":
    unittest.main()
