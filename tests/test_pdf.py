"""Comprueba el PDF directamente a partir de sus bytes, sin un lector externo."""
import re
import time
import unittest
import zlib
from typing import List

from vulnipedia import __version__
from vulnipedia.pdf import Documento


def flujos(pdf: bytes) -> List[bytes]:
    encontrados = re.finditer(rb"/Length (\d+) /Filter /FlateDecode >>\nstream\n", pdf)
    return [zlib.decompress(pdf[m.end():m.end() + int(m[1])]) for m in encontrados]


class PruebasPdf(unittest.TestCase):
    def test_tabla_de_referencias_y_paginas(self) -> None:
        doc = Documento("Auditoría", "Iñés")
        self.assertEqual(doc.paginas, 0)
        for numero in range(1, 4):
            doc.pagina_nueva()
            doc.texto(30, 45, f"Auditoría {numero}")
        doc.seleccionar_pagina(1)
        doc.texto(30, 60, "CVE-2021-41773")
        pdf = doc.a_bytes()
        self.assertEqual(pdf, doc.a_bytes())
        self.assertTrue(pdf.startswith(b"%PDF-1.4"))
        self.assertTrue(pdf.endswith(b"%%EOF"))
        inicio = int(pdf.rsplit(b"startxref\n", 1)[1].splitlines()[0])
        tabla, trailer = pdf[inicio:].split(b"trailer\n")
        marca, rango, libre, *entradas = tabla.splitlines()
        self.assertEqual(marca, b"xref")
        self.assertEqual(rango, f"0 {len(entradas) + 1}".encode("ascii"))
        self.assertEqual(libre, b"0000000000 65535 f ")
        for numero, entrada in enumerate(entradas, 1):
            self.assertRegex(entrada, rb"^\d{10} 00000 n $")
            self.assertTrue(pdf.startswith(f"{numero} 0 obj\n".encode("ascii"), int(entrada[:10])))
        self.assertIn(b"/Root 1 0 R /Info 3 0 R", trailer)
        self.assertIn(b"/Count 3", pdf)
        self.assertEqual(doc.paginas, pdf.count(b"/Type /Page "))
        self.assertEqual(pdf.count(b"/MediaBox [0 0 595.28 841.89]"), 3)
        titulo = "Auditoría".encode("utf-16-be").hex().upper().encode("ascii")
        self.assertIn(b"/Title <FEFF" + titulo + b"> /Author <FEFF", pdf)
        self.assertIn(f"/Producer (Vulnipedia {__version__})".encode("ascii"), pdf)
        self.assertRegex(pdf, rb"/CreationDate \(D:\d{14}\)")
        for fuente in (b"Helvetica", b"Helvetica-Bold", b"Courier"):
            self.assertIn(b"/BaseFont /" + fuente + b" /Encoding /WinAnsiEncoding", pdf)
        paginas = flujos(pdf)
        self.assertEqual(len(paginas), doc.paginas)
        self.assertIn(b"CVE-2021-41773", paginas[0])
        for numero, flujo in enumerate(paginas, 1):
            self.assertIn(f"Auditoría {numero}".encode("cp1252"), flujo)

    def test_texto_escapado_y_sustitucion(self) -> None:
        doc = Documento("Title (a)\\b\r\n")
        doc.texto(10, 20, "¿¡ñ «€» — č 😃 (a)\\b\x00\x1b\u202e")
        pdf = doc.a_bytes()
        self.assertIn(rb"/Title (Title \(a\)\\b) /Author ()", pdf)
        flujo = flujos(pdf)[0].decode("cp1252")
        self.assertIn(r"(¿¡ñ «€» — c ? \(a\)\\b) Tj ET", flujo)
        self.assertIn("10 821.89 Td", flujo)

    def test_anchos_y_corte_de_palabras(self) -> None:
        doc = Documento("")
        self.assertAlmostEqual(doc.ancho("AB", "courier", 10), 12)
        self.assertGreater(doc.ancho("W", "helvetica", 10), doc.ancho("i", "helvetica", 10))
        self.assertEqual(doc.partir("uno dos tres", "courier", 10, 42), ["uno dos", "tres"])
        texto = "Auditoría del año https://ejemplo.test/" + "ab" * 100
        for fuente in ("helvetica", "helveticaB", "courier"):
            lineas = doc.partir(texto, fuente, 11, 72)
            self.assertEqual("".join(lineas).replace(" ", ""), texto.replace(" ", ""))
            self.assertTrue(all(0 < doc.ancho(l, fuente, 11) <= 72 for l in lineas))
        with self.assertRaises(ValueError):
            doc.partir("W", "helvetica", 10, 1)

    def test_geometria_colores_y_enlaces(self) -> None:
        doc = Documento("")
        doc.pagina_nueva()
        doc.rectangulo(10, 20, 100, 30, "#ff0000", (0, 0, 1))
        doc.linea(10, 20, 110, 50, (0, 1, 0))
        for url in ("javascript:alert(1)", "http://ejemplo.test", "https://", "https://a\nb",
                    "https://ejemplo.test/(uno)"):
            doc.enlace(10, 20, 100, 30, url)
        pdf = doc.a_bytes()
        flujo = flujos(pdf)[0]
        self.assertIn(b"1 0 0 rg 0 0 1 RG 0.5 w 10 791.89 100 30 re B", flujo)
        self.assertIn(b"0 1 0 RG 0.5 w 10 821.89 m 110 791.89 l S", flujo)
        self.assertEqual(pdf.count(b"/Subtype /Link"), 1)
        self.assertIn(b"/Rect [10 791.89 110 821.89]", pdf)
        self.assertIn(rb"/URI (https://ejemplo.test/\(uno\))", pdf)

    def test_caracteres_de_ancho_completo_se_escapan_despues_de_transliterar(self) -> None:
        doc = Documento("（） ＼", "（） ＼")
        doc.texto(10, 20, "（） ＼")
        pdf = doc.a_bytes()
        self.assertIn(rb"(\(\) \\) Tj ET", flujos(pdf)[0])
        self.assertIn(b"/Title <FEFFFF08FF090020FF3C> /Author <FEFFFF08FF090020FF3C>", pdf)

    def test_sustitutos_sueltos_desaparecen(self) -> None:
        doc = Documento("a\ud800b", "\udfffc")
        doc.texto(10, 20, "x\ud800y")
        pdf = doc.a_bytes()
        self.assertIn(b"/Title (ab) /Author (c)", pdf)
        self.assertIn(b"(xy) Tj ET", flujos(pdf)[0])

    def test_enlace_exige_https_ascii_imprimible(self) -> None:
        doc = Documento("")
        doc.pagina_nueva()
        for url in ("https://ejemplo.test/a b", "https://ejemplo.test/ñ", "https://ejemplo.test/\x7f",
                    "HTTPS://ejemplo.test", " https://ejemplo.test", "https://ejemplo.test/\u0661"):
            doc.enlace(0, 0, 1, 1, url)
        doc.enlace(0, 0, 1, 1, "https://ejemplo.test/a\\b")
        pdf = doc.a_bytes()
        self.assertEqual(pdf.count(b"/S /URI"), 1)
        self.assertIn(rb"/URI (https://ejemplo.test/a\\b)", pdf)
        self.assertNotIn(b"/JavaScript", pdf)

    def test_partir_palabra_enorme_es_lineal(self) -> None:
        doc = Documento("")
        palabra = "x" * 200_000
        inicio = time.perf_counter()
        lineas = doc.partir(palabra, "helvetica", 9, 100)
        self.assertLess(time.perf_counter() - inicio, 2)
        self.assertEqual("".join(lineas), palabra)
        self.assertTrue(all(doc.ancho(l, "helvetica", 9) <= 100 for l in lineas))


if __name__ == "__main__":
    unittest.main()
