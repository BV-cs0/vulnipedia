import csv
import io
import json
import re
import tempfile
import unittest
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Optional, Tuple
from unittest import mock

from ayuda import DATOS
from vulnipedia import __version__
from vulnipedia.analisis import CON_CVE, AnalisisServicio
from vulnipedia.cpe import Cpe
from vulnipedia.exportar import CABECERA_CSV, a_csv, a_html, a_json, exportar
from vulnipedia.filtro import AFECTA, Resultado
from vulnipedia.inventario import clave_servicio
from vulnipedia.modelos import Cve, Producto
from vulnipedia.nmap_xml import leer_archivo


@dataclass(frozen=True)
class CveAmpliado(Cve):
    """Cve con los campos de Exploit-DB, EPSS y backports, aunque modelos.py aún no los tenga."""
    exploitdb: Tuple[str, ...] = ()
    epss: Optional[float] = None
    backport: str = ""


def cve(id_cve="CVE-2021-41773", descripcion="Path traversal en Apache 2.4.49.", **extra):
    base = dict(id=id_cve, publicado="2021-10-05", descripcion=descripcion, cvss=7.5, gravedad="HIGH",
                vector="", version_cvss="3.1", cwes=("CWE-22",), referencias=(), coincidencias=(), kev=True,
                metasploit=("exploit/multi/http/apache_normalize_path_rce",))
    return CveAmpliado(**base, **extra) if extra else Cve(**base)


class PruebasExportar(unittest.TestCase):
    def setUp(self):
        self.informe = leer_archivo(DATOS / "nmap_dos_hosts.xml")
        self.equipo = self.informe.hosts[0]
        self.web = next(p for p in self.equipo.puertos if p.numero == 80)

    def analisis(self, *cves, puerto=None, equipo=None):
        equipo, puerto = equipo or self.equipo, puerto or self.web
        resultados = tuple(Resultado(c, AFECTA, "versión 2.4.49") for c in cves)
        a = AnalisisServicio(equipo.direccion, puerto, Producto(Cpe("a", "apache", "http_server"), "Apache", 9),
                             "2.4.49", CON_CVE, resultados, "", Cpe("a", "apache", "http_server", "2.4.49"))
        return {clave_servicio(equipo, puerto): a}

    def con_producto(self, producto):
        puerto = replace(self.web, producto=producto)
        equipo = replace(self.equipo, puertos=(puerto,))
        return replace(self.informe, hosts=(equipo,)), equipo, puerto

    # --- HTML ---

    def test_html_completo_y_autocontenido(self):
        texto = a_html(self.informe, self.analisis(cve()), lambda c: "Path Traversal")
        self.assertTrue(texto.startswith("<!DOCTYPE html>"))
        self.assertIn("</html>", texto)
        self.assertIn("@media print", texto)
        self.assertIn('<a href="https://nvd.nist.gov/vuln/detail/CVE-2021-41773">CVE-2021-41773</a>', texto)
        self.assertIn("CWE-22 Path Traversal", texto)
        self.assertNotIn("<script", texto.lower())
        self.assertIsNone(re.search(r"\ssrc\s*=|@import|url\(", texto))
        self.assertEqual(re.findall(r'href="([^"]+)"', texto), ["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"])

    def test_html_escapa_el_producto_y_la_descripcion(self):
        informe, equipo, puerto = self.con_producto('<script>alert("x")</script>')
        malo = cve(descripcion="<script>robar()</script> y <img src=x onerror=y>")
        texto = a_html(informe, self.analisis(malo, puerto=puerto, equipo=equipo))
        self.assertNotIn("<script", texto.lower())
        self.assertNotIn("<img", texto)
        self.assertIn("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;", texto)
        self.assertIn("&lt;script&gt;robar()&lt;/script&gt;", texto)

    def test_html_no_enlaza_ids_raros(self):
        raro = cve(id_cve='CVE-2021-1"><a href="javascript:x">')
        texto = a_html(self.informe, self.analisis(raro, cve(id_cve="CVE-2021-41773 ")))
        self.assertNotIn("javascript:x\"", texto)
        self.assertNotIn("nvd.nist.gov", texto)

    def test_html_lee_los_campos_nuevos(self):
        ampliado = cve(exploitdb=("50383", "EDB-50406", "<b>"), epss=0.97531, backport="2.4.49-1ubuntu0.1")
        texto = a_html(self.informe, self.analisis(ampliado))
        self.assertIn('<a href="https://www.exploit-db.com/exploits/50383">50383</a>', texto)
        self.assertIn('<a href="https://www.exploit-db.com/exploits/50406">50406</a>', texto)
        self.assertIn("&lt;b&gt;", texto)
        self.assertIn("97.5 %", texto)
        self.assertIn("Corregido en el paquete 2.4.49-1ubuntu0.1 (backport)", texto)

    def test_html_sin_analisis(self):
        texto = a_html(self.informe)
        self.assertIn("Inventario de nmap", texto)
        self.assertIn("10.10.11.42 (drupal.htb)", texto)
        self.assertNotIn("10.10.11.99", texto)

    # --- CSV ---

    def test_csv_una_fila_por_cve_y_por_puerto_sin_cve(self):
        filas = list(csv.reader(io.StringIO(a_csv(self.informe, self.analisis(cve(), cve("CVE-2021-42013"))))))
        self.assertEqual(tuple(filas[0]), CABECERA_CSV)
        puertos = sum(len(h.puertos) for h in self.informe.hosts if h.estado == "up")
        self.assertEqual(len(filas) - 1, puertos + 1)
        del_80 = [f for f in filas[1:] if f[0] == "10.10.11.42" and f[2] == "80"]
        self.assertEqual([f[9] for f in del_80], ["CVE-2021-41773", "CVE-2021-42013"])
        self.assertEqual(del_80[0][12], "Sí")

    def test_csv_protege_contra_formulas(self):
        for peligroso in ('=HYPERLINK("http://x")', "+1+1", "-2+3", "@SUMA(A1)", "\tcmd", "\rcmd"):
            informe, _, _ = self.con_producto(peligroso)
            filas = list(csv.reader(io.StringIO(a_csv(informe))))
            self.assertEqual(filas[1][6], ("'" + peligroso).replace("\r", " ").replace("\n", " "), peligroso)
        informe, _, _ = self.con_producto("Apache = bueno")
        self.assertEqual(list(csv.reader(io.StringIO(a_csv(informe))))[1][6], "Apache = bueno")

    # --- JSON ---

    def test_json_se_puede_leer(self):
        ampliado = cve(exploitdb=("50383",), epss=0.5)
        datos = json.loads(a_json(self.informe, self.analisis(ampliado, cve("CVE-2021-42013"))))
        self.assertEqual(datos["generado_por"], f"Vulnipedia {__version__}")
        equipo = datos["equipos"][0]
        self.assertEqual(equipo["nombres"], ["drupal.htb"])
        puerto = next(p for p in equipo["puertos"] if p["numero"] == 80)
        self.assertEqual(puerto["analisis"]["riesgo"]["nivel"], "alta")
        self.assertEqual([c["id"] for c in puerto["cves"]], ["CVE-2021-41773", "CVE-2021-42013"])
        self.assertEqual(puerto["cves"][0]["exploitdb"], ["50383"])
        self.assertEqual(puerto["cves"][0]["epss"], 0.5)
        self.assertIsNone(puerto["cves"][1]["epss"])
        self.assertEqual(datos["cves"]["KEV"], 2)

    def test_json_sin_escapar_acentos(self):
        informe, _, _ = self.con_producto("Servidor de España")
        texto = a_json(informe)
        self.assertIn("Servidor de España", texto)
        self.assertIsNone(json.loads(texto)["cves"])

    # --- Archivo ---

    def test_exportar_elige_el_formato_por_la_extension(self):
        with tempfile.TemporaryDirectory() as carpeta:
            for nombre, empieza in (("a.md", "# "), ("a.HTML", "<!DOCTYPE html>"), ("a.htm", "<!DOCTYPE html>"),
                                    ("a.json", "{"), ("a.csv", '\ufeff"Equipo')):
                ruta = Path(carpeta) / nombre
                exportar(ruta, self.informe, self.analisis(cve()))
                self.assertTrue(ruta.read_text(encoding="utf-8").startswith(empieza), nombre)
            self.assertEqual(sorted(p.suffix for p in Path(carpeta).iterdir()),
                             [".HTML", ".csv", ".htm", ".json", ".md"])

    def test_exportar_rechaza_otra_extension(self):
        with tempfile.TemporaryDirectory() as carpeta:
            with self.assertRaises(ValueError):
                exportar(Path(carpeta) / "informe.xml", self.informe)
            self.assertEqual(list(Path(carpeta).iterdir()), [])

    def test_fallo_al_reemplazar_conserva_el_anterior(self):
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = Path(carpeta) / "informe.json"
            ruta.write_text("anterior", encoding="utf-8")
            with mock.patch("vulnipedia.exportar.os.replace", side_effect=OSError("disco lleno")):
                with self.assertRaises(OSError):
                    exportar(ruta, self.informe)
            self.assertEqual(ruta.read_text(encoding="utf-8"), "anterior")
            self.assertEqual([p.name for p in Path(carpeta).iterdir()], ["informe.json"])


if __name__ == "__main__":
    unittest.main()
