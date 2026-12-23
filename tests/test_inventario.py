import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from ayuda import DATOS
from vulnipedia.inventario import (AVISO, Resumen, destino, exportar_markdown, guardar_informe,
                                   puertos_ordenados, resumen)
from vulnipedia.nmap_xml import leer, leer_archivo


class PruebasInventario(unittest.TestCase):
    def setUp(self):
        self.informe = leer_archivo(DATOS / "nmap_dos_hosts.xml")
        self.equipo = self.informe.hosts[0]

    def test_resumen(self):
        datos = resumen(self.informe)
        self.assertEqual(datos, Resumen(3, 2, 5, 1, 0))
        self.assertEqual(datos.contador, "2 de 3 equipos responden")

    def test_abiertos_primero_sin_reordenar_el_original(self):
        equipo = replace(self.equipo, puertos=self.equipo.puertos[::-1])
        self.assertEqual([p.numero for p in puertos_ordenados(equipo)], [3306, 80, 22, 8080])
        self.assertEqual(equipo.puertos[0].numero, 8080)

    def test_estado_ambiguo_no_cuenta_como_abierto(self):
        informe = leer('<nmaprun><host><status state="up"/><ports><port portid="53">'
                       '<state state="open|filtered"/></port></ports></host></nmaprun>')
        self.assertEqual(resumen(informe), Resumen(1, 1, 0, 0, 1))
        self.assertIn("Abierto o filtrado", exportar_markdown(informe))

    def test_destino_del_hallazgo(self):
        puerto = self.equipo.puertos[0]
        self.assertEqual(destino(self.equipo, puerto), "10.10.11.42:22")
        self.assertEqual(destino(replace(self.equipo, direccion="2001:db8::1"), puerto), "[2001:db8::1]:22")
        self.assertEqual(destino(replace(self.equipo, direccion=""), puerto), "drupal.htb:22")

    def test_exportar_markdown(self):
        texto = exportar_markdown(self.informe)
        self.assertIn(self.informe.orden, texto)
        self.assertIn(self.informe.inicio, texto)
        self.assertIn("2 de 3 equipos responden", texto)
        self.assertIn("## 10.10.11.42 (drupal.htb)", texto)
        self.assertIn("| 80/tcp | http | Apache httpd | 2.4.49 | Abierto |", texto)
        self.assertIn("| 8080/tcp | http-proxy | — | — | Filtrado |", texto)
        self.assertIn("## 10.10.11.50", texto)
        self.assertNotIn("10.10.11.99", texto)
        self.assertTrue(texto.endswith(AVISO + "\n"))

    def test_exportar_escapa_los_datos_del_xml(self):
        puerto = replace(self.equipo.puertos[0], producto="uno|dos\n<img>", version="[texto](ruta)")
        equipo = replace(self.equipo, puertos=(puerto,))
        texto = exportar_markdown(replace(self.informe, hosts=(equipo,)))
        self.assertIn(r"uno\|dos &lt;img&gt;", texto)
        self.assertIn(r"\[texto\](ruta)", texto)
        self.assertNotIn("<img>", texto)

    def test_sin_equipos_o_sin_puertos(self):
        self.assertIn("no contiene equipos", exportar_markdown(leer("<nmaprun/>")))
        informe = leer('<nmaprun><host><status state="up"/></host></nmaprun>')
        self.assertIn("no detalla puertos", exportar_markdown(informe))

    def test_guardar_conserva_el_original(self):
        with tempfile.TemporaryDirectory() as carpeta:
            origen = Path(carpeta) / "informe.xml"
            destino_md = origen.with_suffix(".md")
            origen.write_text("<nmaprun/>", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "original"):
                guardar_informe(self.informe, origen, origen)
            guardar_informe(self.informe, origen, destino_md)
            self.assertEqual(origen.read_text(encoding="utf-8"), "<nmaprun/>")
            self.assertEqual(destino_md.read_text(encoding="utf-8"), exportar_markdown(self.informe))

    def test_fallo_al_reemplazar_conserva_el_informe_anterior(self):
        with tempfile.TemporaryDirectory() as carpeta:
            destino_md = Path(carpeta) / "informe.md"
            destino_md.write_text("anterior", encoding="utf-8")
            with mock.patch("vulnipedia.inventario.os.replace", side_effect=OSError), self.assertRaises(OSError):
                guardar_informe(self.informe, Path(carpeta) / "entrada.xml", destino_md)
            self.assertEqual(destino_md.read_text(encoding="utf-8"), "anterior")
            self.assertEqual(list(Path(carpeta).iterdir()), [destino_md])


if __name__ == "__main__":
    unittest.main()
