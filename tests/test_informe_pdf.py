"""Informes de auditoría con el XML de ejemplo y datos de vulnerabilidades locales."""
import re
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from ayuda import DATOS
from test_pdf import flujos
from vulnipedia import __version__
from vulnipedia.analisis import CON_CVE, AnalisisServicio
from vulnipedia.cpe import Cpe
from vulnipedia.exportar import exportar
from vulnipedia.filtro import AFECTA, Resultado
from vulnipedia.exportar import _limpio
from vulnipedia.informe_pdf import fecha_legible, FIN, DatosAuditoria, _Maqueta, a_pdf
from vulnipedia.inventario import Analisis, clave_servicio
from vulnipedia.modelos import Coincidencia, Cve
from vulnipedia.nmap_xml import leer_archivo


def _texto(pdf: bytes) -> str:
    return "\n".join(f.decode("cp1252") for f in flujos(pdf))


class PruebasInformePdf(unittest.TestCase):
    def setUp(self) -> None:
        self.informe = leer_archivo(DATOS / "nmap_dos_hosts.xml")
        self.equipo = self.informe.hosts[0]
        self.web = next(p for p in self.equipo.puertos if p.numero == 80)
        self.clave = clave_servicio(self.equipo, self.web)
        rango = Coincidencia("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", True, hasta_excluida="2.4.51")
        self.cve = Cve("CVE-2021-41773", "2021-10-05", "Fallo en Apache.", 7.5, "HIGH", "", "3.1",
                       ("CWE-22",), (), (rango,), kev=True, metasploit=("exploit/prueba",),
                       exploitdb=("50383",), epss=0.975)
        self.datos = DatosAuditoria("Auditoría", "Compañía", "Ángela", "25/12/2026", "Base sin conexión")

    def analisis(self, *cves: Cve) -> Analisis:
        resultados = tuple(Resultado(c, AFECTA, "versión 2.4.49") for c in cves)
        servicio = AnalisisServicio(self.equipo.direccion, self.web, None, "2.4.49", CON_CVE, resultados,
                                    cpe=Cpe("a", "apache", "http_server", "2.4.49"))
        return {self.clave: servicio}

    def test_secciones_y_numeracion(self) -> None:
        pdf = a_pdf(self.informe, self.analisis(self.cve), lambda _c: "Rutas", self.datos)
        paginas = flujos(pdf)
        self.assertIn(f"/Count {len(paginas)} ".encode("ascii"), pdf)
        portada = paginas[0].decode("cp1252")
        for valor in ("Auditoría", "Compañía", "Ángela", "25/12/2026", "10.10.11.42 10.10.11.50",
                      "CONFIDENCIAL", f"Generado con Vulnipedia {__version__}"):
            self.assertIn(valor, portada)
        self.assertNotIn("Página", portada)
        for numero, pagina in enumerate(paginas[1:], 1):
            self.assertIn("Auditoría · Compañía".encode("cp1252"), pagina)
            self.assertIn(f"Página {numero} de {len(paginas) - 1}".encode("cp1252"), pagina)
        texto = _texto(pdf)
        secciones = ("CONFIDENCIAL", "Resumen ejecutivo", "Alcance y metodología", "Equipos y servicios",
                     "Hallazgos detallados", "Anexo")
        posiciones = [texto.index(s) for s in secciones]
        self.assertEqual(posiciones, sorted(posiciones))
        for valor in ("Riesgo global: alta", "Hallazgos prioritarios", "10.10.11.42:80", "Base sin conexión",
                      "CVE-2021-41773", "CWE-22 Rutas", "Fallo en Apache.", "97,5 %", "50383", "2.4.51",
                      "Usa esta información solo sobre sistemas que tengas permiso para auditar."):
            self.assertIn(valor, texto)

    def test_enlaces_y_limpieza(self) -> None:
        falsos = ("CVE-2021-41773 ", "CVE-2021-123", "CVE-2021-12345678", "CVE-2021-22\x0022",
                  "CVE-2021-1111) /JavaScript (", "CVE-２０２１-1234")
        otros = tuple(replace(self.cve, id=identificador) for identificador in falsos)
        valido = replace(self.cve, descripcion="Hola\u202e\x00 (a)\\ 😃 " + "x" * 300 + "NO_VISIBLE")
        pdf = a_pdf(self.informe, self.analisis(valido, *otros))
        self.assertEqual(pdf.count(b"/Subtype /Link"), 1)
        self.assertIn(b"/URI (https://nvd.nist.gov/vuln/detail/CVE-2021-41773)", pdf)
        texto = _texto(pdf)
        self.assertIn(r"Hola \(a\)\\ ?", texto)
        self.assertNotIn("NO_VISIBLE", texto)
        self.assertNotIn("\x00", texto)

    def test_prioridades_y_limite(self) -> None:
        base = replace(self.cve, kev=False, metasploit=(), exploitdb=(), epss=0.1)
        variantes = (base, replace(base, epss=0.9), replace(base, cvss=9.0),
                     replace(base, exploitdb=("1",)), replace(base, metasploit=("exploit/a",)),
                     replace(base, kev=True))
        cves = tuple(replace(c, id=f"CVE-2021-{1000 + i}") for i, c in enumerate(variantes + (base,) * 12))
        pdf = a_pdf(self.informe, self.analisis(*cves))
        texto = _texto(pdf)
        resumen = texto.split("Hallazgos prioritarios")[1].split("Alcance y metodología")[0]
        ids = re.findall(r"CVE-2021-\d+", resumen)
        self.assertEqual(len(ids), 10)
        self.assertEqual(ids[:6], [c.id for c in reversed(cves[:6])])
        self.assertEqual(pdf.count(b"/Subtype /Link"), 15)
        self.assertIn(r"… y 3 más \(ver el CSV o el JSON\)", texto)

    def test_parcheados_separados(self) -> None:
        datos = self.analisis(self.cve)
        parche = replace(self.cve, id="CVE-2021-42013", backport="2.4.49-1ubuntu0.1")
        datos[self.clave] = replace(datos[self.clave], corregidos=(Resultado(parche, AFECTA, ""),))
        texto = _texto(a_pdf(self.informe, datos))
        activos, aparte = texto.split("CVE ya parcheados por la distribución")
        self.assertNotIn(parche.id, activos)
        self.assertIn(parche.id, aparte)
        self.assertIn(parche.backport, aparte)

    def test_inventario_sin_analisis(self) -> None:
        texto = _texto(a_pdf(self.informe))
        for valor in ("Resumen ejecutivo", "Alcance y metodología", "Equipos y servicios", "Apache httpd",
                      "Anexo", fecha_legible(self.informe.inicio)):
            self.assertIn(valor, texto)
        for valor in ("Hallazgos detallados", "Hallazgos prioritarios", "Riesgo global", "(KEV)", "(CVE)"):
            self.assertNotIn(valor, texto)

    def test_tabla_larga_repite_cabecera_y_conserva_filas(self) -> None:
        puertos = tuple(replace(self.web, numero=n, producto=f"Producto-{n}", version="x" * 60 + f"FIN-{n}")
                        for n in range(1000, 1100))
        informe = replace(self.informe, hosts=(replace(self.equipo, puertos=puertos),))
        paginas = [f.decode("cp1252") for f in flujos(a_pdf(informe))]
        tablas = [p for p in paginas if "(Puerto)" in p]
        self.assertGreater(len(tablas), 2)
        for pagina in tablas:
            self.assertIn("(Servicio y versión)", pagina)
            self.assertIn("Producto-", pagina)
        for puerto in puertos:
            filas = [p for p in paginas if f"({puerto.numero}/tcp)" in p]
            self.assertEqual(len(filas), 1)
            self.assertIn("(Equipo)", filas[0])
            self.assertIn(puerto.producto, filas[0])
            self.assertIn(f"FIN-{puerto.numero}", filas[0])

    def test_exportacion_binaria_y_fallo_al_reemplazar(self) -> None:
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = Path(carpeta) / "auditoria.PDF"
            exportar(ruta, self.informe, self.analisis(self.cve), datos=self.datos)
            original = ruta.read_bytes()
            self.assertTrue(original.startswith(b"%PDF-1.4"))
            self.assertIn("Compañía", _texto(original))
            with mock.patch("vulnipedia.exportar.os.replace", side_effect=OSError("disco lleno")):
                with self.assertRaises(OSError):
                    exportar(ruta, self.informe)
            self.assertEqual(ruta.read_bytes(), original)
            self.assertEqual(list(ruta.parent.iterdir()), [ruta])
            with self.assertRaisesRegex(ValueError, r"\.pdf"):
                exportar(ruta.with_suffix(".xyz"), self.informe)

    def test_aviso_de_datos_en_resumen_y_alcance(self) -> None:
        datos = replace(self.datos, aviso_datos="La base sin conexión es del 10/12/2026: actualízala.")
        paginas = [f.decode("cp1252") for f in flujos(a_pdf(self.informe, self.analisis(self.cve), datos=datos))]
        texto = "\n".join(paginas)
        resumen = texto.split("(Resumen ejecutivo)")[1].split("(Alcance y metodología)")[0]
        alcance = texto.split("(Alcance y metodología)")[1].split("(Equipos y servicios)")[0]
        for seccion in (resumen, alcance):
            self.assertIn("(Aviso: La base sin conexión es del 10/12/2026: actualízala.)", seccion)
            self.assertIn("0.65098 0.32549 0 rg", seccion)  # #a65300
        self.assertNotIn("Aviso:", _texto(a_pdf(self.informe, self.analisis(self.cve), datos=self.datos)))

    def test_recorta_despues_de_transliterar(self) -> None:
        """«ﬃ» ocupa 1 carácter y se pinta como 3: los topes se miden sobre lo que se pinta."""
        puerto = replace(self.web, producto="ﬃ" * 100, version="")
        informe = replace(self.informe, orden="nmap " + "ﬃ" * 200,
                          hosts=(replace(self.equipo, puertos=(puerto,)),))
        texto = _texto(a_pdf(informe, datos=DatosAuditoria("ﬃ" * 100, "ﬃ" * 100, "ﬃ" * 100)))
        largas = "ffi" * 200

        def unidas(trozo: str, patron: str) -> str:
            return "".join(re.findall(patron + r" Td \((.*?)\) Tj", trozo))

        portada = texto.split("(CONFIDENCIAL)")[1].split("(ORGANIZACI")[0]
        self.assertEqual(unidas(portada, r"/helveticaB 29 Tf .*?"), largas[:149] + "…")
        self.assertEqual(texto.count("(" + largas[:119] + "…)"), 2)     # organización y auditor
        equipos = texto.split("(Equipos y servicios)")[1].split("(Anexo)")[0]
        self.assertEqual(unidas(equipos, "279 [0-9.]+"), "Servicio y versión" + "http" + largas[:114] + "… · Abierto")
        alcance = texto.split("(Alcance y metodología)")[1].split("(Fecha")[0]
        self.assertEqual(unidas(alcance, r"/courier 9 Tf .*?"), "Orden de nmap: nmap" + largas[:294] + "…")

    def test_caracteres_de_ancho_completo_en_el_informe(self) -> None:
        datos = replace(self.datos, organizacion="（） ＼")
        pdf = a_pdf(self.informe, self.analisis(replace(self.cve, descripcion="（） ＼")), datos=datos)
        texto = _texto(pdf)
        self.assertIn(r"(\(\) \\) Tj", texto)
        self.assertIn(b"<FEFF", pdf.split(b"/Author")[1].split(b"/Producer")[0])

    def test_limpio_quita_sustitutos_sueltos(self) -> None:
        self.assertEqual(_limpio("a\ud800b\udfffc"), "abc")
        pdf = a_pdf(self.informe, self.analisis(replace(self.cve, descripcion="x\ud800y")))
        self.assertIn("(xy)", _texto(pdf))

    def test_cabecera_de_servicio_no_queda_sola_al_pie(self) -> None:
        ftp_equipo = self.informe.hosts[1]
        ftp = next(p for p in ftp_equipo.puertos if p.numero == 21)
        larga = "Descripción larga " * 15
        for cuantos in range(8, 18):
            with self.subTest(cuantos=cuantos):
                cves = tuple(replace(self.cve, id=f"CVE-2021-{2000 + i}", descripcion=larga)
                             for i in range(cuantos))
                datos = self.analisis(*cves)
                datos[clave_servicio(ftp_equipo, ftp)] = AnalisisServicio(
                    ftp_equipo.direccion, ftp, None, "2.3.4", CON_CVE,
                    (Resultado(replace(self.cve, id="CVE-2011-2523"), AFECTA, ""),))
                for pagina in (f.decode("cp1252") for f in flujos(a_pdf(self.informe, datos))):
                    for trozo in pagina.split("(Riesgo: ")[1:]:
                        self.assertIn("(CVE) Tj", trozo)

    def test_parrafo_corto_no_se_parte_entre_paginas(self) -> None:
        m = _Maqueta(DatosAuditoria())
        m.y = FIN - 20
        m.parrafo("palabra " * 30)          # tres líneas: no caben en 20 puntos
        self.assertEqual(m.pdf.paginas, 2)
        pagina = flujos(m.pdf.a_bytes())[1].decode("cp1252")
        self.assertEqual(pagina.count("Tj"), 3)


if __name__ == "__main__":
    unittest.main()


class PruebasFormato(unittest.TestCase):
    def test_fecha_de_nmap_y_de_whatweb_en_espanol(self) -> None:
        from vulnipedia.informe_pdf import fecha_legible
        self.assertEqual(fecha_legible("Wed Dec 23 18:00:00 2026"), "23/12/2026 18:00")
        self.assertEqual(fecha_legible("Mon Jan  5 09:07:00 2027"), "05/01/2027 09:07")
        self.assertEqual(fecha_legible("2026-12-24 10:15:00"), "24/12/2026 10:15")
        self.assertEqual(fecha_legible("sin fecha"), "sin fecha")
        self.assertEqual(fecha_legible("Wed Xyz 23 18:00:00 2026"), "Wed Xyz 23 18:00:00 2026")

    def test_porcentaje_con_coma(self) -> None:
        from vulnipedia.informe_pdf import porcentaje
        self.assertEqual(porcentaje(0.974), "97,4 %")
        self.assertEqual(porcentaje(1.0), "100,0 %")
