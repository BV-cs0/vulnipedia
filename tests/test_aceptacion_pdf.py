"""Aceptación del informe PDF (encargo B), solo por la API pública de la especificación 0.3.0."""
import re
import tempfile
import unittest
import zlib
from dataclasses import replace
from pathlib import Path

from ayuda import DATOS
from vulnipedia import __version__
from vulnipedia.analisis import CON_CVE, AnalisisServicio
from vulnipedia.cpe import Cpe
from vulnipedia.exportar import exportar
from vulnipedia.filtro import AFECTA, Resultado
from vulnipedia.informe_pdf import DatosAuditoria, a_pdf
from vulnipedia.inventario import clave_servicio
from vulnipedia.modelos import Cve, Producto
from vulnipedia.nmap_xml import leer_archivo
from vulnipedia.pdf import Documento

_OBJETO = re.compile(rb"(?<![0-9])(\d+) 0 obj\b(.*?)\bendobj", re.DOTALL)
_ESCAPES = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f"}


def objetos(pdf: bytes) -> dict:
    return {int(n): cuerpo for n, cuerpo in _OBJETO.findall(pdf)}


def flujo(cuerpo: bytes) -> bytes:
    cabecera, resto = re.split(rb"stream\r?\n", cuerpo, maxsplit=1)
    datos = resto[:resto.rindex(b"endstream")]
    return zlib.decompressobj().decompress(datos) if b"/FlateDecode" in cabecera else datos


def cadenas(contenido: bytes) -> list:
    """Las cadenas literales «(…)» y hexadecimales «<…>» de un flujo de página, ya sin escapes."""
    salida, i = [], 0
    while i < len(contenido):
        letra = contenido[i:i + 1]
        if letra == b"(":
            texto, i = _literal(contenido, i + 1)
            salida.append(texto.decode("cp1252"))
        elif letra == b"<" and contenido[i + 1:i + 2] != b"<":
            fin = contenido.index(b">", i)
            salida.append(bytes.fromhex(contenido[i + 1:fin].decode("ascii")).decode("cp1252"))
            i = fin + 1
        else:
            i += 2 if letra == b"<" else 1
    return salida


def _literal(contenido: bytes, i: int):
    texto, abiertos = bytearray(), 0
    while True:
        letra = contenido[i:i + 1]
        if not letra:
            raise AssertionError("Cadena PDF sin cerrar.")
        if letra == b"\\":
            octal = re.match(rb"[0-7]{1,3}", contenido[i + 1:i + 4])
            if octal:
                texto.append(int(octal.group(), 8))
                i += 1 + len(octal.group())
            else:
                siguiente = contenido[i + 1:i + 2]
                texto += _ESCAPES.get(siguiente, siguiente)
                i += 2
            continue
        if letra == b")" and not abiertos:
            return bytes(texto), i + 1
        abiertos += (letra == b"(") - (letra == b")")
        texto += letra
        i += 1


def paginas(pdf: bytes) -> list:
    """El texto de cada página, en el orden de /Kids."""
    todos = objetos(pdf)
    arbol = next(c for c in todos.values() if re.search(rb"/Type\s*/Pages\b", c))
    hijos = re.search(rb"/Kids\s*\[(.*?)\]", arbol, re.DOTALL).group(1)
    textos = []
    for numero in re.findall(rb"(\d+) 0 R", hijos):
        refs = re.search(rb"/Contents\s*(\[[^\]]*\]|\d+ 0 R)", todos[int(numero)]).group(1)
        partes = [c for n in re.findall(rb"(\d+) 0 R", refs) for c in cadenas(flujo(todos[int(n)]))]
        textos.append(" ".join(" ".join(partes).split()))
    return textos


def texto_de(pdf: bytes) -> str:
    return " ".join(paginas(pdf))


class ComprobarPdf(unittest.TestCase):
    def assertPdfValido(self, pdf: bytes) -> int:
        """Cabecera, final, xref exacta, /Root y /Count. Devuelve el número de páginas."""
        self.assertTrue(pdf.startswith(b"%PDF-1.4"))
        self.assertTrue(pdf.rstrip().endswith(b"%%EOF"))
        inicio = int(re.search(rb"startxref\s+(\d+)\s+%%EOF\s*$", pdf).group(1))
        self.assertEqual(pdf[inicio:inicio + 4], b"xref")
        tabla, trailer = pdf[inicio + 4:].split(b"trailer", 1)
        lineas = tabla.strip().splitlines()
        primero, cuantos = map(int, lineas[0].split())
        self.assertEqual(primero, 0)
        self.assertEqual(cuantos, len(lineas) - 1)
        self.assertRegex(lineas[1], rb"^0000000000 65535 f")
        for numero, linea in enumerate(lineas[2:], 1):
            desplazamiento, _, tipo = linea.split()
            self.assertEqual(tipo, b"n")
            marca = b"%d 0 obj" % numero
            self.assertEqual(pdf[int(desplazamiento):int(desplazamiento) + len(marca)], marca)
        self.assertEqual(int(re.search(rb"/Size\s+(\d+)", trailer).group(1)), cuantos)
        self.assertRegex(trailer, rb"/Root\s+\d+ 0 R")
        self.assertRegex(trailer, rb"/Info\s+\d+ 0 R")
        for cuerpo in objetos(pdf).values():
            largo = re.search(rb"/Length\s+(\d+)\b(?!\s+0\s+R)", cuerpo)
            if largo and b"stream" in cuerpo:
                datos = re.split(rb"stream\r?\n", cuerpo, maxsplit=1)[1]
                self.assertRegex(datos[int(largo.group(1)):], rb"^\s*endstream")
        total = sum(bool(re.search(rb"/Type\s*/Page(?![A-Za-z])", c)) for c in objetos(pdf).values())
        self.assertEqual(int(re.search(rb"/Count\s+(\d+)", pdf).group(1)), total)
        return total


class PruebasDocumento(ComprobarPdf):
    def documento(self):
        doc = Documento("Título (de prueba) \\ ñ", "Auditora")
        doc.pagina_nueva()
        return doc

    def test_documento_valido_con_dos_paginas(self):
        doc = self.documento()
        doc.texto(50, 50, "uno")
        doc.pagina_nueva()
        doc.texto(50, 50, "dos", "helveticaB", 14, "#b00000")
        doc.texto(50, 80, "tres", "courier", 9, (0.1, 0.2, 0.3))
        doc.rectangulo(10, 10, 100, 20, relleno="#1a6b1a", borde=(0, 0, 0))
        doc.linea(0, 0, 100, 100, "#444444")
        self.assertEqual(doc.paginas, 2)
        pdf = doc.a_bytes()
        self.assertEqual(self.assertPdfValido(pdf), 2)
        self.assertEqual(paginas(pdf), ["uno", "dos tres"])
        for marca in (rb"/FlateDecode", rb"/WinAnsiEncoding", rb"/Helvetica-Bold", rb"/Courier",
                      rb"/Producer\s*\(Vulnipedia " + re.escape(__version__).encode(), rb"D:\d{14}"):
            self.assertRegex(pdf, marca)

    def test_caracteres_especiales(self):
        casos = (("a (b) c", "a (b) c"), ("sin cerrar ( y ) suelto )(", "sin cerrar ( y ) suelto )("),
                 ("barra \\ final \\", "barra \\ final \\"), ("áéíóú ñ ¿¡ «» — €", "áéíóú ñ ¿¡ «» — €"),
                 ("cohete 🚀 fin", "cohete ? fin"), ("漢", "?"), ("ő", "o"))
        for entrada, esperado in casos:
            with self.subTest(entrada=entrada):
                doc = self.documento()
                doc.texto(10, 10, entrada)
                pdf = doc.a_bytes()
                self.assertPdfValido(pdf)
                self.assertEqual(paginas(pdf), [esperado])

    def test_control_y_texto_vacio_no_rompen(self):
        doc = self.documento()
        for texto in ("", "a\nb\rc\td", "nulo\x00 escape\x1b invertido\u202e"):
            doc.texto(10, 10, texto)
        self.assertPdfValido(doc.a_bytes())

    def test_ancho_y_partir(self):
        doc = self.documento()
        self.assertAlmostEqual(doc.ancho("A", "helvetica", 10), 6.67)
        self.assertAlmostEqual(doc.ancho("", "helvetica", 10), 0)
        frase = "Una frase larga con varias palabras y https://ejemplo.org/" + "x" * 200 + " al final"
        lineas = doc.partir(frase, "helvetica", 10, 120)
        self.assertGreater(len(lineas), 3)
        for linea in lineas:
            self.assertLessEqual(doc.ancho(linea, "helvetica", 10), 120.01, linea)
        self.assertEqual("".join(lineas).replace(" ", ""), frase.replace(" ", ""))

    def test_solo_enlaza_https(self):
        doc = self.documento()
        doc.enlace(1, 1, 10, 10, "https://nvd.nist.gov/vuln/detail/CVE-2021-41773")
        for url in ("javascript:alert(1)", "http://ejemplo.org", "file:///etc/passwd"):
            try:
                doc.enlace(1, 1, 10, 10, url)
            except ValueError:
                pass
        pdf = doc.a_bytes()
        self.assertPdfValido(pdf)
        self.assertEqual(re.findall(rb"/URI\s*\((.*?)\)", pdf),
                         [b"https://nvd.nist.gov/vuln/detail/CVE-2021-41773"])


def cve(id_cve="CVE-2021-41773", **cambios) -> Cve:
    base = Cve(id=id_cve, publicado="2021-10-05", descripcion="Path traversal en Apache 2.4.49.", cvss=9.8,
               gravedad="CRITICAL", vector="", version_cvss="3.1", cwes=("CWE-22",), referencias=(),
               coincidencias=(), kev=True, metasploit=("exploit/multi/http/apache_normalize_path_rce",))
    return replace(base, **cambios)


class PruebasInforme(ComprobarPdf):
    def setUp(self):
        self.informe = leer_archivo(DATOS / "nmap_dos_hosts.xml")
        self.equipo = self.informe.hosts[0]
        self.web = next(p for p in self.equipo.puertos if p.numero == 80)

    def analisis(self, *cves, corregidos=()):
        a = AnalisisServicio(self.equipo.direccion, self.web,
                             Producto(Cpe("a", "apache", "http_server"), "Apache", 9), "2.4.49", CON_CVE,
                             tuple(Resultado(c, AFECTA, "versión 2.4.49") for c in cves), "",
                             Cpe("a", "apache", "http_server", "2.4.49"),
                             tuple(Resultado(c, AFECTA, "versión 2.4.49") for c in corregidos))
        return {clave_servicio(self.equipo, self.web): a}

    def test_informe_con_cve(self):
        datos = DatosAuditoria(organizacion="Peña (Hijos) S.L.", auditor="Iñaki Auditor",
                               fecha="25/12/2026", fuente_datos="Base sin conexión de prueba")
        pdf = a_pdf(self.informe, self.analisis(cve()), lambda _c: "Salto de directorio", datos)
        total = self.assertPdfValido(pdf)
        hojas = paginas(pdf)
        self.assertEqual(len(hojas), total)
        texto = " ".join(hojas)
        for esperado in ("Informe de auditoría de vulnerabilidades", "Peña (Hijos) S.L.", "Iñaki Auditor",
                         "25/12/2026", "CONFIDENCIAL", f"Vulnipedia {__version__}", "10.10.11.42",
                         "10.10.11.50", "CVE-2021-41773", "Base sin conexión de prueba", "CWE-22",
                         "Salto de directorio", "permiso para auditar"):
            self.assertIn(esperado, texto)
        self.assertNotIn("10.10.11.99", texto)
        self.assertIn("CONFIDENCIAL", hojas[0])

    def test_secciones_en_orden(self):
        texto = texto_de(a_pdf(self.informe, self.analisis(cve()))).casefold()
        secciones = ("resumen ejecutivo", "alcance y metodología", "equipos y servicios",
                     "hallazgos detallados", "anexo")
        for seccion in secciones:
            self.assertIn(seccion, texto)
        posiciones = [texto.index(s) for s in secciones]
        self.assertEqual(posiciones, sorted(posiciones))

    def test_numeracion_sin_contar_la_portada(self):
        hojas = paginas(a_pdf(self.informe, self.analisis(cve())))
        self.assertNotRegex(hojas[0], r"Página \d+ de")
        total = len(hojas) - 1
        for numero, hoja in enumerate(hojas[1:], 1):
            self.assertIn(f"Página {numero} de {total}", hoja)

    def test_sin_analisis(self):
        pdf = a_pdf(self.informe)
        self.assertPdfValido(pdf)
        texto = texto_de(pdf)
        for esperado in ("Página 1 de", "Equipos y servicios", "10.10.11.42", "vsftpd"):
            self.assertIn(esperado, texto)
        self.assertNotIn("hallazgos detallados", texto.casefold())
        self.assertNotRegex(texto, r"CVE-\d{4}-\d+")

    def test_enlaces_solo_para_cve_validos(self):
        raro = cve("CVE-2021-1) >> /URI (javascript:x")
        pdf = a_pdf(self.informe, self.analisis(cve(), raro))
        self.assertPdfValido(pdf)
        urls = re.findall(rb"/URI\s*\((.*?)\)", pdf)
        self.assertIn(b"https://nvd.nist.gov/vuln/detail/CVE-2021-41773", urls)
        for url in urls:
            self.assertRegex(url, rb"^https://nvd\.nist\.gov/vuln/detail/CVE-\d{4}-\d{4,7}$")

    def test_mas_de_quince_cve_por_servicio(self):
        muchos = [cve(f"CVE-2021-{40000 + i}") for i in range(20)]
        self.assertIn("y 5 más", texto_de(a_pdf(self.informe, self.analisis(*muchos))))
        self.assertNotIn("más (ver", texto_de(a_pdf(self.informe, self.analisis(*muchos[:15]))))

    def test_corregidos_por_la_distribucion(self):
        parcheado = cve("CVE-2021-40000", backport="2.4.49-1ubuntu0.1", kev=False, metasploit=())
        texto = texto_de(a_pdf(self.informe, self.analisis(cve(), corregidos=(parcheado,))))
        self.assertIn("CVE-2021-40000", texto)
        self.assertIn("2.4.49-1ubuntu0.1", texto)

    def test_texto_ajeno_no_rompe_el_pdf(self):
        puerto = replace(self.web, producto="Mal) Tj ET (\\ 🚀\x00\u202eogima")
        self.equipo = replace(self.equipo, puertos=(puerto,))
        self.web = puerto
        informe = replace(self.informe, hosts=(self.equipo,))
        malo = cve(descripcion="(" * 50 + "\\" * 7 + " € 漢 " + "A" * 5000)
        pdf = a_pdf(informe, self.analisis(malo))
        self.assertPdfValido(pdf)
        texto = texto_de(pdf)
        self.assertIn("Mal)", texto)
        self.assertNotIn("\x00", texto)

    def test_tabla_larga_repite_la_cabecera(self):
        puertos = tuple(replace(self.web, numero=1000 + i, producto=f"zq{i:03d}") for i in range(150))
        informe = replace(self.informe, hosts=(replace(self.equipo, puertos=puertos),))
        pdf = a_pdf(informe)
        self.assertPdfValido(pdf)
        con_filas = [h for h in paginas(pdf) if "zq" in h]
        self.assertGreater(len(con_filas), 1)
        for hoja in con_filas:
            self.assertIn("puerto", hoja.casefold())
            self.assertIn("servicio y versi", hoja.casefold())   # sin análisis no hay columna de riesgo
        todo = " ".join(con_filas)
        self.assertEqual([i for i in range(150) if f"zq{i:03d}" not in todo], [])

    def test_exportar_con_extension_pdf(self):
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = Path(carpeta) / "informe.PDF"
            exportar(ruta, self.informe, self.analisis(cve()), lambda _c: "",
                     DatosAuditoria(organizacion="Cliente de prueba"))
            pdf = ruta.read_bytes()
            self.assertPdfValido(pdf)
            self.assertIn("Cliente de prueba", texto_de(pdf))
            self.assertEqual(list(Path(carpeta).iterdir()), [ruta])


if __name__ == "__main__":
    unittest.main()
