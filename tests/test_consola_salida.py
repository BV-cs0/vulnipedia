"""Salida humana, de diagnóstico y para máquinas."""
import io
import json
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from vulnipedia.consola import main
from vulnipedia.consola_salida import Salida, preparar_flujos
from vulnipedia.descarga_local import Paso
from vulnipedia.filtro import Resultado
from vulnipedia.modelos import Cve, Referencia
from vulnipedia.nmap_xml import Host, Informe, Puerto
from vulnipedia.servicios import Servicios
from vulnipedia.wiki import EntradaWiki

CONTROLES = "\x1b\u009b\u202e\r\ud800"
AJENO = "Señal" + CONTROLES + "final"
CVE = Cve("CVE-2001-1234", AJENO, AJENO, 9.5, "CRITICAL", AJENO, "3.1", (AJENO,),
          (Referencia(AJENO, ()),), ())


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


class PruebasSalida(unittest.TestCase):
    def comprobar_limpio(self, texto: str) -> None:
        self.assertIn("Señal", texto)
        self.assertIn("final", texto)
        for caracter in CONTROLES:
            self.assertNotIn(caracter, texto)

    def test_utf8_y_sustitucion(self) -> None:
        with mock.patch("sys.stdout") as salida, mock.patch("sys.stderr") as errores:
            preparar_flujos()
            for flujo in (salida, errores):
                flujo.reconfigure.assert_called_once_with(encoding="utf-8", errors="replace")

    def test_ficha_tabla_y_avisos(self) -> None:
        salida = Salida()
        with redirect_stdout(io.StringIO()) as texto, redirect_stderr(io.StringIO()) as avisos:
            salida.ficha(CVE)
            salida.tabla((Resultado(CVE, "Afecta", AJENO),))
            salida.progreso(AJENO)
            salida.paso(Paso(AJENO, 5, 10))
        self.comprobar_limpio(texto.getvalue())
        self.comprobar_limpio(avisos.getvalue())
        self.assertIn("50%", avisos.getvalue())
        self.assertNotIn("50%", texto.getvalue())
        self.assertIn("Crítica", texto.getvalue())
        cabecera, fila = texto.getvalue().splitlines()[-2:]
        self.assertEqual(cabecera.index("CVSS"), fila.index("9.5"))

    def test_wiki_por_lineas(self) -> None:
        entrada = EntradaWiki("CWE-22", AJENO, "", "", AJENO, (AJENO,), AJENO + "\nSegunda línea",
                              (AJENO,), AJENO, (AJENO,))
        with redirect_stdout(io.StringIO()) as texto:
            Salida().wiki(entrada)
        self.comprobar_limpio(texto.getvalue())
        self.assertIn("final\nSegunda línea\n", texto.getvalue())

    def test_equipo_y_banner(self) -> None:
        puerto = Puerto(80, "tcp", "open", AJENO, AJENO, AJENO, AJENO, ())
        informe = Informe((Host(AJENO, (AJENO,), "up", (puerto,)),), "", "", "")
        with redirect_stdout(io.StringIO()) as texto:
            Salida().inventario(informe, {})
        self.comprobar_limpio(texto.getvalue())

    def test_ansi_solo_de_la_aplicacion(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True), redirect_stdout(Terminal()) as texto:
            Salida().escribir(AJENO, tono="HIGH")
            coloreado = texto.getvalue()
            self.assertTrue(coloreado.startswith("\x1b[91m"))
            self.assertTrue(coloreado.endswith("\x1b[0m\n"))
            self.assertEqual(coloreado.count("\x1b"), 2)
            self.comprobar_limpio(coloreado[5:-5])
        with mock.patch.dict(os.environ, {"NO_COLOR": ""}), redirect_stdout(Terminal()) as texto:
            Salida().escribir(AJENO, tono="titulo")
            self.comprobar_limpio(texto.getvalue())
        with mock.patch.dict(os.environ, {}, clear=True), redirect_stdout(Terminal()) as texto:
            Salida(sin_color=True).escribir(AJENO, tono="HIGH")
            Salida().escribir(AJENO, tono=AJENO)
            self.comprobar_limpio(texto.getvalue())

    def test_json_ascii_unico_incluso_en_terminal(self) -> None:
        with redirect_stdout(Terminal()) as texto, redirect_stderr(io.StringIO()) as errores:
            salida = Salida(json=True)
            salida.escribir("Este título no debe aparecer", tono="titulo")
            salida.progreso(AJENO)
            salida.escribir({"a": [AJENO, True, 2, None]}, documento=True)
        self.comprobar_limpio(errores.getvalue())
        self.assertTrue(texto.getvalue().isascii())
        self.assertIn(r"\u00f1", texto.getvalue())
        datos = json.loads(texto.getvalue())
        self.comprobar_limpio(datos["a"][0])
        self.assertEqual(datos["a"][1:], [True, 2, None])

    def test_no_finitos_no_dejan_documentos_a_medias(self) -> None:
        for numero in (float("nan"), float("inf"), -float("inf")):
            with self.subTest(numero=numero), redirect_stdout(io.StringIO()) as texto:
                with self.assertRaisesRegex(ValueError, "no finitos"):
                    Salida(json=True).escribir({"n": numero}, documento=True)
                self.assertEqual(texto.getvalue(), "")

    def test_error_de_servicio_y_ruta(self) -> None:
        servicios = mock.Mock(spec=Servicios)
        servicios.buscar_cve.side_effect = ValueError(AJENO)
        with redirect_stdout(io.StringIO()) as texto, redirect_stderr(io.StringIO()) as errores:
            self.assertEqual(main(["cve", CVE.id, "--json"], servicios), 1)
        self.comprobar_limpio(errores.getvalue())
        self.comprobar_limpio(json.loads(texto.getvalue())["error"])
        with mock.patch("vulnipedia.acceso.crear_acceso", return_value=AJENO), redirect_stdout(io.StringIO()) as texto:
            self.assertEqual(main(["--crear-acceso"]), 0)
        self.comprobar_limpio(texto.getvalue())

    def test_uso_incorrecto_sin_secuencias_de_terminal(self) -> None:
        with redirect_stderr(io.StringIO()) as errores, self.assertRaises(SystemExit) as fin:
            main(["wiki", "CWE-22", "--" + AJENO])
        self.assertEqual(fin.exception.code, 2)
        self.comprobar_limpio(errores.getvalue())


if __name__ == "__main__":
    unittest.main()
