"""Pruebas de la consola sin red, sin nmap real y sin ajustes de la persona."""
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from typing import Tuple
from unittest import mock

from ayuda import DATOS
from vulnipedia import __version__, consola, descarga_local, nmap
from vulnipedia.__main__ import main
from vulnipedia.ajustes import Ajustes
from vulnipedia.base_local import EstadoBase
from vulnipedia.cpe import Cpe
from vulnipedia.fuente_nvd import FuenteNvd
from vulnipedia.kev import ErrorKev
from vulnipedia.modelos import Coincidencia, Cve, Producto
from vulnipedia.nvd import BusquedaProductos, ErrorNvd
from vulnipedia.servicios import Servicios
from vulnipedia.wiki import Wiki

XML = DATOS / "nmap_dos_hosts.xml"
DRUPAL = Cpe("a", "drupal", "drupal", "8.5.0")
APACHE = Cpe("a", "apache", "http_server", "2.4.49")
CVE = Cve("CVE-2018-7600", "2018-03-29", "Descripción", 9.8, "CRITICAL", "", "3.1", ("CWE-22",), (),
          (Coincidencia(DRUPAL.nombre(), True),))
WEB = replace(CVE, id="CVE-2021-41773", cvss=7.5, gravedad="HIGH",
              coincidencias=(Coincidencia(APACHE.nombre(), True),))
ESTADO = EstadoBase(True, "completa", 123, 45, 80, "2001-02-03T00:00:00+00:00", 4567)


def _origen() -> mock.Mock:
    origen = mock.Mock()
    origen.lista = True
    origen.estado.return_value = ESTADO
    producto = Producto(replace(DRUPAL, version="*"), "Drupal", 100)
    origen.buscar_productos.return_value = BusquedaProductos((producto,), 1, 1)
    origen.versiones.return_value = [DRUPAL]
    origen.cves_de_version.return_value = [CVE]
    origen.cves_de_rama.return_value = [CVE]
    origen.cve.return_value = CVE
    return origen


class ConsolaBase(unittest.TestCase):
    """Servicios simulados y ayudas para ejecutar la consola; sin pruebas propias."""

    def setUp(self) -> None:
        self.local, self.linea = _origen(), _origen()
        self.kev = mock.Mock(cargado=True, aviso="")
        self.kev.ids_explotados.return_value = set()
        self.servicios = Servicios(FuenteNvd(self.linea, self.local), self.kev, Wiki.cargar(), mock.Mock())
        parche = mock.patch.object(Servicios, "por_defecto", side_effect=AssertionError("Servicios reales"))
        self.por_defecto = parche.start()
        self.addCleanup(parche.stop)

    def ejecutar(self, *argumentos: str) -> Tuple[int, str, str]:
        salida, errores = io.StringIO(), io.StringIO()
        with redirect_stdout(salida), redirect_stderr(errores):
            try:
                codigo = main(argumentos, self.servicios)
            except SystemExit as fin:
                codigo = fin.code
        self.assertNotIn("Traceback", errores.getvalue())
        return codigo, salida.getvalue(), errores.getvalue()

    def documento(self, esperado: int, *argumentos: str) -> dict:
        codigo, salida, errores = self.ejecutar("--json", *argumentos)
        self.assertEqual(codigo, esperado, errores)
        self.assertTrue(salida.isascii())
        datos = json.loads(salida)
        self.assertEqual(datos["codigo"], esperado)
        return datos


class PruebasConsola(ConsolaBase):
    def test_ventana_y_opciones_historicas(self) -> None:
        ventana = mock.Mock()
        ventana.abrir.return_value = 0
        with mock.patch.dict(sys.modules, {"vulnipedia.interfaz.ventana": ventana}):
            self.assertEqual(self.ejecutar()[0], 0)
            ventana.abrir.assert_called_once_with(self.servicios)
        self.assertIn(__version__, self.ejecutar("--version")[1])
        with mock.patch("vulnipedia.acceso.crear_acceso", return_value=Path("vulnipedia.desktop")):
            self.assertIn("vulnipedia.desktop", self.ejecutar("--crear-acceso")[1])

    def test_ayuda(self) -> None:
        codigo, texto, errores = self.ejecutar("--help")
        self.assertEqual((codigo, errores), (0, ""))
        for palabra in ("Uso:", "buscar", "cve", "wiki", "escanear", "analizar", "actualizar", "base", "programar"):
            self.assertIn(palabra, texto)
        self.assertIn("--opciones=-sV", self.ejecutar("escanear", "--help")[1])

    def test_errores_de_uso(self) -> None:
        for orden in (("otra",), ("buscar", "drupal"), ("cve", "mal"), ("base", "--sin-c"),
                      ("--sin-conexion", "base", "--en-linea"), ("actualizar", "--sin-conexion"),
                      ("wiki", "CWE-22", "--fallar-si", "alta"), ("--crear-acceso", "base", "--borrar")):
            with self.subTest(orden=orden):
                self.assertIn("error", self.documento(2, *orden))
        for nota in ("-1", "11", "NaN", "inf", "texto"):
            self.documento(2, "cve", CVE.id, "--min-cvss", nota)
        self.local.borrar.assert_not_called()

    def test_busqueda_exacta_rama_y_fabricante(self) -> None:
        datos = self.documento(0, "buscar", "drupal", "8.5.0")
        self.assertEqual(datos["cves"][0]["id"], CVE.id)
        self.assertFalse(datos["rama"])
        self.assertTrue(self.documento(0, "buscar", "drupal 8")["rama"])
        self.local.cves_de_rama.assert_called_once()
        self.local.buscar_productos.reset_mock()
        self.assertEqual(self.documento(0, "buscar", "drupal:drupal", "8.5.0")["clave"], DRUPAL.clave_producto)
        self.local.buscar_productos.assert_not_called()

    def test_dudosos_y_filtros(self) -> None:
        dudoso = replace(CVE, coincidencias=(Coincidencia(replace(DRUPAL, version="*").nombre(), True),))
        self.local.cves_de_version.return_value = [dudoso]
        orden = ("buscar", "drupal", "8.5.0", "--fallar-si", "critica")
        self.assertEqual(self.documento(0, *orden)["cves"], [])
        self.assertEqual(self.documento(3, *orden, "--todas")["cves"][0]["estado"], "Dudoso")
        self.assertEqual(self.documento(3, *orden, "--todas", "--solo-kev")["cves"], [])

    def test_modo_temporal_y_aviso(self) -> None:
        fuente = self.servicios.nvd
        with mock.patch("vulnipedia.ajustes.guardar") as guardar:
            datos = self.documento(0, "--en-linea", "cve", CVE.id)
            self.assertEqual(datos["avisos"], [])
            self.linea.cve.assert_called_once()
            self.local.cve.assert_not_called()
            self.assertIs(self.servicios.nvd, fuente)
            datos = self.documento(0, "cve", CVE.id, "--sin-conexion")
            self.assertIn("03/02/2001", " ".join(datos["avisos"]))
            self.local.lista = False
            self.documento(1, "cve", CVE.id, "--sin-conexion")
            self.assertIs(self.servicios.nvd, fuente)
            self.assertEqual(self.linea.cve.call_count, 1)
            guardar.assert_not_called()

    def test_ficha_y_wiki(self) -> None:
        codigo, texto, errores = self.ejecutar("cve", CVE.id, "--json")
        self.assertEqual(codigo, 0)
        self.assertIn("Consultando", errores)
        self.assertIn(r"\u00f3", texto)
        self.assertEqual(json.loads(texto)["cve"]["descripcion"], CVE.descripcion)
        self.assertEqual(self.documento(0, "wiki", "cwe-22")["id"], "CWE-22")
        self.documento(1, "wiki", "CWE-999999")
        self.local.cve.return_value = None
        self.documento(1, "cve", CVE.id)

    def test_kev_no_disponible_y_filtros(self) -> None:
        self.kev.cargado = False
        self.kev.cargar.side_effect = ErrorKev("Falta KEV")
        datos = self.documento(1, "cve", CVE.id, "--fallar-si", "kev")
        self.assertFalse(datos["kev_disponible"])
        self.assertTrue(datos["errores"])
        self.assertIsNone(self.documento(3, "cve", CVE.id, "--solo-kev", "--fallar-si", "alta")["cve"])
        self.kev.cargado = True
        self.kev.ids_explotados.return_value = {CVE.id}
        self.documento(3, "cve", CVE.id, "--min-cvss", "10", "--fallar-si", "kev")

    def test_analisis_con_error_parcial_no_da_un_falso_exito(self) -> None:
        def versiones(cpe: Cpe, *args: object) -> list:
            if cpe.producto == "openssh":
                raise ErrorNvd("Error de prueba")
            return [APACHE] if cpe.producto == APACHE.producto else []

        self.local.versiones.side_effect = versiones
        self.local.cves_de_version.return_value = [WEB]
        orden = ("analizar", str(XML), "--solo-kev", "--fallar-si")
        for criterio, codigo in (("critica", 1), ("alta", 3), ("media", 3), ("baja", 3)):
            datos = self.documento(codigo, *orden, criterio)
            self.assertIn("Error de prueba", " ".join(datos["errores"]))
            self.assertEqual(datos["cumple"], codigo == 3)
            self.assertEqual(datos["cves"]["HIGH"], 0)

    def test_analisis_kev_y_parches(self) -> None:
        self.local.versiones.return_value = [APACHE]
        self.local.cves_de_version.return_value = [WEB]
        orden = ("analizar", str(XML), "--fallar-si", "kev")
        self.kev.cargado = False
        self.kev.cargar.side_effect = ErrorKev("Sin copia")
        self.assertFalse(self.documento(1, *orden)["kev_disponible"])
        self.kev.cargado = True
        self.kev.ids_explotados.return_value = {WEB.id}
        self.documento(3, *orden)
        with mock.patch.object(self.servicios, "marcar_backports", return_value=({WEB.id: "1.1"}, "")):
            self.documento(0, *orden)

    def test_analisis_con_dudosos_sin_repetir_nvd(self) -> None:
        self.local.versiones.return_value = [APACHE]
        criterio = replace(APACHE, version="*").nombre()
        self.local.cves_de_version.return_value = [replace(WEB, coincidencias=(Coincidencia(criterio, True),))]
        datos = self.documento(3, "analizar", str(XML), "--todas", "--fallar-si", "alta")
        self.assertEqual(datos["cves"]["HIGH"], 1)
        self.local.cves_de_version.assert_called_once()

    def test_informe_conserva_el_cve_de_7_5_oculto_en_la_terminal(self) -> None:
        self.local.versiones.return_value = [APACHE]
        self.local.cves_de_version.return_value = [WEB]
        with tempfile.TemporaryDirectory() as carpeta:
            destino = Path(carpeta) / "informe.json"
            for filtro in (("--min-cvss", "9"), ("--solo-kev",)):
                with self.subTest(filtro=filtro):
                    datos = self.documento(0, "analizar", str(XML), *filtro, "-o", str(destino))
                    self.assertEqual(datos["cves"]["HIGH"], 0)
                    informe = destino.read_text(encoding="utf-8")
                    self.assertEqual(json.loads(informe)["cves"]["HIGH"], 1)
                    self.assertIn(WEB.id, informe)

    def test_valida_el_destino_antes_de_analizar_o_escanear(self) -> None:
        with tempfile.TemporaryDirectory() as carpeta, mock.patch.object(nmap, "localizar_nmap") as localizar:
            raiz = Path(carpeta)
            for orden in (("analizar", str(XML)), ("escanear", "localhost")):
                for ruta in (raiz / "informe.txt", raiz / "no-existe" / "informe.pdf"):
                    with self.subTest(orden=orden, ruta=ruta):
                        self.documento(2, *orden, "-o", str(ruta))
            localizar.assert_not_called()
            self.local.versiones.assert_not_called()

    def test_inventario_de_nmap_falso_y_exportacion(self) -> None:
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = nmap.ruta_nueva_xml(Path(carpeta))
            falso = [sys.executable, str(DATOS / "nmap_falso.py")]
            orden = nmap.construir_orden(falso, ("127.0.0.1",), (), ruta)
            codigos = []
            proceso = nmap.Escaneo(orden, lambda linea: None, codigos.append)
            proceso.esperar(10)
            self.assertEqual(codigos, [0])
            for extension in ("html", "md", "csv", "json", "pdf"):
                destino = ruta.with_suffix("." + extension)
                with mock.patch("vulnipedia.ajustes.leer", return_value=Ajustes()):
                    datos = self.documento(0, "analizar", str(ruta), "-o", str(destino))
                self.assertEqual(datos["resumen"]["activos"], 2)
                self.assertEqual(datos["salida"], str(destino))
                self.assertGreater(destino.stat().st_size, 0)
                if extension == "pdf":
                    self.assertTrue(destino.read_bytes().startswith(b"%PDF-"))
            self.documento(2, "analizar", str(ruta), "-o", str(ruta))
            self.assertEqual(ruta.read_bytes(), XML.read_bytes())

    def test_web_y_pdf_con_ajustes(self) -> None:
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = Path(carpeta) / "inventario.web.json"
            ruta.write_bytes((DATOS / "whatweb.json").read_bytes())
            self.documento(1, "analizar", str(ruta), "-o", str(ruta))
            with mock.patch("vulnipedia.ajustes.leer", return_value=Ajustes(auditor="Ana", organizacion="Uno")), \
                    mock.patch("vulnipedia.exportar.exportar") as exportar:
                self.documento(0, "analizar", str(ruta), "-o", str(ruta.with_suffix(".pdf")), "--organizacion", "Dos")
                datos = exportar.call_args.args[4]
                self.assertEqual((datos.auditor, datos.organizacion), ("Ana", "Dos"))
                self.assertIn("sin conexión", datos.fuente_datos)
                self.assertIn("03/02/2001", datos.aviso_datos)

    def test_base_y_actualizacion(self) -> None:
        self.assertEqual(self.documento(0, "base")["cves"], ESTADO.cves)
        self.local.borrar.assert_not_called()
        self.documento(0, "base", "--borrar")
        self.local.borrar.assert_called_once()
        with mock.patch.object(descarga_local, "actualizar") as actualizar:
            actualizar.return_value = descarga_local.Informe(2, 1, 3)
            self.assertEqual(self.documento(0, "actualizar", "--completa")["ficheros"], 3)
            self.assertTrue(actualizar.call_args.kwargs["completa"])
            actualizar.return_value = descarga_local.Informe(avisos=("Importación incompleta",))
            self.documento(1, "actualizar")
            actualizar.side_effect = descarga_local.ErrorActualizacion("Sin espacio")
            self.documento(1, "actualizar")
            actualizar.side_effect = KeyboardInterrupt
            self.documento(130, "actualizar")

    def test_rechaza_objetivos_y_opciones(self) -> None:
        with mock.patch.object(nmap, "Escaneo") as proceso:
            for objetivo in ("-oN x", "a;id", "x|y", "10.0.0.0/8", "localhost ::1", "http://-x/",
                             "ftp://localhost", "http://usuario:clave@localhost", "http://localhost/?q=1"):
                with self.subTest(objetivo=objetivo):
                    self.documento(2, "escanear", "--", objetivo)
            for opcion in ("-oN x", "-oX otro.xml", "-oAtodo", "-iL lista", "-iR 5", "--resume x",
                           "--stats-every=1s", "-sV\n-p-", '--x "a', "x" * 401, "--oN f", "--oG f", "--oA b",
                           "-osalida.txt", "-o f", "-o../fuera", "--iL l", "-niarchivo", "--iR 5", "-ir 5",
                           "-vo f", "-d9o f", "--stat 1s", "--", "-h", "--help", "--iflist", "-V", "--version",
                           "-p", "--stylesheet", "-sV 8.0.0.0/1"):
                with self.subTest(opcion=opcion):
                    self.documento(2, "escanear", "localhost", "--opciones=" + opcion)
            for opcion in ("--log-json=x", "--log-brief x", "--lo x", "-i lista", "--input-file=l",
                           "--url-prefix x", "--custom-plugin x", "-h", "--help", "--list-plugins", "-v otra.web",
                           "http://otra.web", "--", "-a", "-vq", "--dork wordpress", "--cu=x.rb", "--c x",
                           "--do x", "--li", "-p +/tmp/x.rb", "-p", "--plugins=../x", "--plu=+a/b", "-p A;id"):
                with self.subTest(opcion=opcion):
                    self.documento(2, "escanear", "localhost", "--whatweb", "--opciones-whatweb=" + opcion)
            with mock.patch.object(nmap, "localizar_nmap", return_value=None):   # válido: llega a buscar nmap
                self.assertIn("nmap", self.documento(1, "escanear", "localhost", "--opciones=-sV")["error"])
            proceso.assert_not_called()

    def test_programar_ruta_alternativa_y_controles(self) -> None:
        with mock.patch("shutil.which", return_value=None), mock.patch.object(sys, "argv", ["bin/vulnipedia"]):
            datos = self.documento(0, "programar")
            self.assertIn(str(Path("bin/vulnipedia").resolve()), datos["instrucciones"][2])
        with mock.patch.object(consola, "_ejecutable", return_value=("ruta\n[Service]",)):
            self.documento(1, "programar")

    def test_programar_no_escribe_ni_abre_servicios(self) -> None:
        ruta = Path("Mi carpeta") / "vulni%$'pedia"
        absoluta = str(ruta.resolve())
        with mock.patch("shutil.which", return_value=str(ruta)), mock.patch("builtins.open") as abrir, \
                mock.patch("pathlib.Path.open") as archivo, mock.patch("pathlib.Path.mkdir") as crear, \
                mock.patch("subprocess.Popen") as lanzar, redirect_stdout(io.StringIO()) as salida:
            self.assertEqual(consola.main(["programar"]), 0)
            for recurso in (abrir, archivo, crear, lanzar, self.por_defecto):
                recurso.assert_not_called()
        texto = salida.getvalue()
        self.assertIn("0 */2 * * * '" + absoluta.replace("'", "'\"'\"'").replace("%", r"\%") + "'", texto)
        self.assertIn('ExecStart="' + absoluta.replace("\\", "\\\\").replace("%$", "%%$$") + '" actualizar', texto)
        self.assertIn("systemctl --user enable --now vulnipedia-actualizar.timer", texto)
        self.assertIn("No uses sudo", texto)
        self.assertIn("XDG_DATA_HOME", texto)


if __name__ == "__main__":
    unittest.main()
