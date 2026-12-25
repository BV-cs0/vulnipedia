"""Ajustes, rutas, aviso de versión, acceso del menú, servicios y la orden `vulnipedia`."""
import io
import os
import stat
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from ayuda import DATOS, RedFalsa, cargar, error_http
from vulnipedia import __version__, actualizar
from vulnipedia.__main__ import main
from vulnipedia.acceso import contenido_desktop, crear_acceso, ruta_desktop
from vulnipedia.ajustes import Ajustes, guardar, leer
from vulnipedia.cache import Cache
from vulnipedia.cpe import Cpe
from vulnipedia.hallazgos import Hallazgos
from vulnipedia.kev import CatalogoKev
from vulnipedia.nvd import ClienteNvd
from vulnipedia.rutas import carpeta_ajustes, carpeta_cache, carpeta_datos
from vulnipedia.servicios import Servicios
from vulnipedia.wiki import Wiki


class Temporal(unittest.TestCase):
    def setUp(self):
        self._carpeta = tempfile.TemporaryDirectory()
        self.addCleanup(self._carpeta.cleanup)
        self.carpeta = Path(self._carpeta.name)


class PruebasAjustes(Temporal):
    def test_guardar_y_leer(self):
        ruta = self.carpeta / "c" / "ajustes.json"
        guardar(ruta, Ajustes(clave_api_nvd="abc"))
        self.assertEqual(leer(ruta), Ajustes(clave_api_nvd="abc"))

    def test_sin_archivo_o_roto(self):
        self.assertEqual(leer(self.carpeta / "no"), Ajustes())
        (self.carpeta / "roto").write_text("[1]", encoding="utf-8")
        self.assertEqual(leer(self.carpeta / "roto"), Ajustes())

    @unittest.skipUnless(os.name == "posix", "los permisos 0600 solo se comprueban en Linux")
    def test_permisos_0600(self):
        ruta = self.carpeta / "ajustes.json"
        ruta.write_text("{}", encoding="utf-8")
        os.chmod(ruta, 0o644)
        guardar(ruta, Ajustes(clave_api_nvd="abc"))
        self.assertEqual(stat.S_IMODE(os.stat(ruta).st_mode), 0o600)


class PruebasRutas(unittest.TestCase):
    def test_xdg(self):
        entorno = {"XDG_CACHE_HOME": "/x/cache", "XDG_DATA_HOME": "/x/data", "XDG_CONFIG_HOME": "/x/config"}
        self.assertEqual(carpeta_cache(entorno, "linux"), Path("/x/cache/vulnipedia"))
        self.assertEqual(carpeta_datos(entorno, "linux"), Path("/x/data/vulnipedia"))
        self.assertEqual(carpeta_ajustes(entorno, "linux"), Path("/x/config/vulnipedia"))

    def test_xdg_relativo_se_ignora(self):
        self.assertEqual(carpeta_cache({"XDG_CACHE_HOME": "relativa"}, "linux"),
                         Path.home() / ".cache" / "vulnipedia")

    def test_windows(self):
        self.assertEqual(carpeta_datos({"APPDATA": "C:/Usuario/AppData"}, "win32"),
                         Path("C:/Usuario/AppData/vulnipedia"))


class PruebasActualizar(unittest.TestCase):
    def test_comparar_versiones(self):
        self.assertTrue(actualizar.hay_version_nueva("0.1.0", "0.2.0"))
        self.assertTrue(actualizar.hay_version_nueva("0.1.9", "0.1.10"))
        self.assertFalse(actualizar.hay_version_nueva("0.1.0", "0.1.0"))

    def test_version_de_url(self):
        self.assertEqual(actualizar.version_de_url("https://github.com/BV-cs0/vulnipedia/releases/tag/v0.2.0"),
                         "0.2.0")
        self.assertIsNone(actualizar.version_de_url("https://github.com/BV-cs0/vulnipedia/releases"))

    def test_lee_la_redireccion_sin_seguirla(self):
        error = error_http(302, {"Location": "https://github.com/BV-cs0/vulnipedia/releases/tag/v9.0.0"})
        abridor = mock.Mock()
        abridor.open.side_effect = error
        with mock.patch("urllib.request.build_opener", return_value=abridor):
            self.assertEqual(actualizar.leer_ultima_version(), "9.0.0")
        self.assertEqual(abridor.open.call_args[0][0].get_method(), "HEAD")

    def _avisos(self, leer):
        avisos = []
        actualizar.comprobar_en_segundo_plano(avisos.append, leer).join(2)
        return avisos

    def test_avisa_solo_si_hay_nueva(self):
        self.assertEqual(self._avisos(lambda: "99.0.0"), ["99.0.0"])
        self.assertEqual(self._avisos(lambda: __version__), [])
        self.assertEqual(self._avisos(lambda: None), [])

    def test_sin_red_no_hace_nada(self):
        def falla():
            raise OSError("sin red")
        self.assertEqual(self._avisos(falla), [])


class PruebasAcceso(Temporal):
    def test_contenido(self):
        texto = contenido_desktop('/opt/py"thon $X 100%')
        # Dentro de las comillas: \" y \$; luego, en la cadena, cada \ se dobla; y % pasa a %%.
        self.assertIn('Exec="/opt/py\\\\"thon \\\\$X 100%%" -m vulnipedia', texto)
        self.assertIn("Terminal=false", texto)
        self.assertIn("Path=/", texto)

    def test_ejecutable_empaquetado_sin_modulo(self):
        texto = contenido_desktop("/opt/vulnipedia/vulnipedia", congelado=True)
        self.assertIn('Exec="/opt/vulnipedia/vulnipedia"\n', texto)
        self.assertNotIn("-m vulnipedia", texto)

    def test_crear_en_linux(self):
        entorno = {"XDG_DATA_HOME": str(self.carpeta)}
        ruta = crear_acceso("linux", entorno)
        self.assertEqual(ruta, ruta_desktop(entorno))
        self.assertEqual(ruta, self.carpeta / "applications" / "vulnipedia.desktop")
        self.assertIn("Name=Vulnipedia", ruta.read_text(encoding="utf-8"))

    def test_fuera_de_linux_falla(self):
        with self.assertRaises(OSError):
            crear_acceso("win32", {})


class PruebasServicios(Temporal):
    def servicios(self, respuestas):
        red = RedFalsa(respuestas)
        cache = Cache(self.carpeta)
        dormir = lambda _s: None   # noqa: E731
        nvd = ClienteNvd(cache, "", red, dormir=dormir)
        return Servicios(nvd, CatalogoKev(cache, red), Wiki.cargar(DATOS / "cwe_prueba.json"),
                         Hallazgos(self.carpeta / "h.db"))

    def test_busqueda_marca_los_kev(self):
        s = self.servicios([cargar("nvd_cves_drupal_8.5.0.json"), cargar("kev.json")])
        busqueda = s.buscar_cves(Cpe("a", "drupal", "drupal", "8.5.0"), "Drupal", "8.5.0")
        self.assertEqual(busqueda.aviso_kev, "")
        self.assertEqual(busqueda.titulo, "Drupal 8.5.0")
        resultados = busqueda.resultados()
        self.assertTrue(resultados[0].cve.kev)
        self.assertIn("CVE-2018-7600", [r.cve.id for r in resultados if r.cve.kev])

    def test_busqueda_por_rama(self):
        from vulnipedia.modelos import Rama
        s = self.servicios([cargar("nvd_cves_drupal_rama8.json"), cargar("kev.json")])
        busqueda = s.buscar_cves(Rama(Cpe("a", "drupal", "drupal"), "8"), "Drupal", "8.x")
        self.assertTrue(busqueda.es_rama)
        self.assertEqual(busqueda.titulo, "Drupal 8.x")
        ids = [r.cve.id for r in busqueda.resultados()]
        self.assertIn("CVE-2018-7600", ids)
        self.assertTrue(busqueda.resultados()[0].cve.kev)

    def test_sin_kev_sigue_y_avisa(self):
        s = self.servicios([cargar("nvd_cves_drupal_8.5.0.json"), OSError("sin red"), OSError("sin red")])
        busqueda = s.buscar_cves(Cpe("a", "drupal", "drupal", "8.5.0"), "Drupal", "8.5.0")
        self.assertIn("sin la marca", busqueda.aviso_kev)
        self.assertTrue(busqueda.resultados())

    def test_cve_suelto_con_kev_y_aviso(self):
        datos = cargar("nvd_cves_drupal_8.5.0.json")
        uno = {"totalResults": 1, "vulnerabilities": [v for v in datos["vulnerabilities"]
                                                       if v["cve"]["id"] == "CVE-2018-7600"]}
        s = self.servicios([uno, cargar("kev.json")])
        cve, aviso = s.buscar_cve("CVE-2018-7600")
        self.assertTrue(cve.kev)
        self.assertEqual(aviso, "")

    def test_segundo_plano_pasa_por_la_cola(self):
        s = self.servicios([])
        recibido, hilo_principal = [], threading.get_ident()
        s.en_segundo_plano(lambda: 42, lambda r: recibido.append((r, threading.get_ident())), recibido.append)
        s.en_segundo_plano(lambda: 1 / 0, recibido.append, lambda e: recibido.append(type(e)))
        for hilo in threading.enumerate():
            if hilo is not threading.current_thread() and hilo.daemon:
                hilo.join(2)
        self.assertEqual(recibido, [])          # nada se ejecuta hasta que la ventana atiende la cola
        s.atender(recibido.append)
        self.assertIn((42, hilo_principal), recibido)
        self.assertIn(ZeroDivisionError, recibido)


    def test_un_fallo_no_atasca_la_cola(self):
        s = self.servicios([])
        hechos, fallos = [], []
        s.avisar(lambda: 1 / 0)
        s.avisar(lambda: hechos.append("sigue"))
        s.atender(fallos.append)
        self.assertEqual(hechos, ["sigue"])
        self.assertIsInstance(fallos[0], ZeroDivisionError)


class PruebasElegirVersion(unittest.TestCase):
    def test_elegir_version(self):
        from vulnipedia.interpretar import elegir_version
        versiones = [Cpe("a", "d", "d", "8.5.0", "rc1"), Cpe("a", "d", "d", "8.5.0", "*"),
                     Cpe("a", "d", "d", "8.5.0", "-")]
        self.assertEqual(elegir_version("8.5.0", versiones).actualizacion, "*")
        self.assertEqual(elegir_version("8.5", versiones).actualizacion, "*")
        for texto in ("8.5.0 rc1", "8.5.0-RC1", "8.5.0_rc1"):
            with self.subTest(texto=texto):
                self.assertEqual(elegir_version(texto, versiones).actualizacion, "rc1")
        self.assertIsNone(elegir_version("9.0", versiones))


class PruebasMain(unittest.TestCase):
    def test_version(self):
        salida = io.StringIO()
        with redirect_stdout(salida), self.assertRaises(SystemExit) as fin:
            main(["--version"])
        self.assertEqual(fin.exception.code, 0)
        self.assertIn(__version__, salida.getvalue())

    def test_crear_acceso_fuera_de_linux(self):
        with mock.patch("vulnipedia.acceso.sys.platform", "win32"), \
                mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(main(["--crear-acceso"]), 1)


if __name__ == "__main__":
    unittest.main()
