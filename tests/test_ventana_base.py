"""La base sin conexión en la ventana: diálogo, indicador de la barra de estado y actualización automática.

Con tkinter de verdad (se saltan si no hay escritorio) y sin red: la descarga y el actualizador se simulan.
"""
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from vulnipedia import ajustes as modulo_ajustes
from vulnipedia.base_local import EstadoBase
from vulnipedia.descarga_local import Informe, Paso
from vulnipedia.interfaz import dialogo_base
from vulnipedia.interfaz.dialogo_base import fecha_local, leer_indicador, texto_indicador

COMPLETA = EstadoBase(True, "completa", 312456, 150000, 280000, "2026-12-25T13:00:00+00:00", 1 << 30)
VACIA = EstadoBase(False, "vacia", 0, 0, 0, "", 0)


class BaseFalsa:
    def __init__(self, ruta: Path, estado: EstadoBase = VACIA):
        self.ruta = ruta
        self._estado = estado
        self.borrada = False

    def estado(self) -> EstadoBase:
        return self._estado

    def borrar(self) -> None:
        self.borrada = True
        self._estado = VACIA


class ServiciosFalsos:
    """Ejecuta las tareas en el acto (sin hilos) para poder comprobar el resultado enseguida."""

    def __init__(self, base, modo: str = "auto"):
        self.base_local = base
        self.nvd = SimpleNamespace(modo=modo, usa_local=modo != "en_linea", local=base, aviso="")
        self.modos = []

    def en_segundo_plano(self, tarea, al_acabar, al_fallar):
        try:
            resultado = tarea()
        except Exception as e:     # noqa: BLE001 - igual que Servicios
            al_fallar(e)
            return
        al_acabar(resultado)

    def avisar(self, funcion):
        funcion()

    def cambiar_modo(self, modo: str) -> None:
        self.modos.append(modo)
        self.nvd = SimpleNamespace(modo=modo, usa_local=modo != "en_linea", local=self.base_local, aviso="")


def _existe(widget) -> bool:
    import tkinter as tk
    try:
        return bool(widget.winfo_exists())
    except tk.TclError:
        return False


def _destruir(raiz) -> None:
    import tkinter as tk
    try:
        raiz.destroy()
    except tk.TclError:
        pass                      # ya la ha cerrado la propia prueba


class PruebasTextos(unittest.TestCase):
    def test_espera_visibilidad_antes_de_capturar_el_teclado(self) -> None:
        import tkinter as tk
        from vulnipedia.interfaz.modal import esperar_dialogo
        padre, dialogo = mock.Mock(), mock.Mock()
        esperar_dialogo(padre, dialogo)
        self.assertEqual(dialogo.method_calls, [mock.call.wait_visibility(), mock.call.grab_set()])
        padre.wait_window.assert_called_once_with(dialogo)
        dialogo.reset_mock()
        dialogo.wait_visibility.side_effect = tk.TclError("cerrado")
        dialogo.winfo_exists.return_value = False
        esperar_dialogo(padre, dialogo)
        dialogo.grab_set.assert_not_called()
        padre.wait_window.assert_called_once()

    def test_fecha_local_en_la_hora_del_equipo(self):
        self.assertRegex(fecha_local("2026-12-25T13:00:00Z"), r"^2[456]/12/2026 \d\d:\d\d$")
        self.assertEqual(fecha_local(""), "")
        self.assertEqual(fecha_local("ayer"), "")

    def test_indicador(self):
        self.assertEqual(texto_indicador(False, COMPLETA), "NVD: en línea")
        self.assertEqual(texto_indicador(True, VACIA), "NVD: sin conexión · base sin descargar")
        self.assertRegex(texto_indicador(True, COMPLETA), r"^NVD: sin conexión · al día \d\d/12 \d\d:00$")

    def test_leer_indicador_con_aviso_de_la_fuente(self):
        nvd = SimpleNamespace(modo="sin_conexion", usa_local=True, local=BaseFalsa(Path("x"), COMPLETA),
                              aviso="La base tiene más de 7 días.")
        texto, aviso = leer_indicador(nvd)
        self.assertIn("al día", texto)
        self.assertEqual(aviso, "La base tiene más de 7 días.")
        self.assertEqual(leer_indicador(SimpleNamespace())[0], "NVD: en línea")     # ClienteNvd a secas


class ConTk(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            import tkinter as tk
        except ImportError as e:
            raise unittest.SkipTest("Falta tkinter.") from e
        try:
            cls.raiz = tk.Tk()
        except tk.TclError as e:
            raise unittest.SkipTest("No hay escritorio gráfico.") from e
        cls.raiz.withdraw()
        cls.addClassCleanup(cls.raiz.destroy)

    def setUp(self):
        carpeta = tempfile.TemporaryDirectory()
        self.addCleanup(carpeta.cleanup)
        self.carpeta = Path(carpeta.name)
        self.ajustes = self.carpeta / "ajustes.json"
        for modulo in ("vulnipedia.interfaz.dialogo_base", "vulnipedia.interfaz.ventana"):
            parche = mock.patch(f"{modulo}.ruta_ajustes", return_value=self.ajustes)
            parche.start()
            self.addCleanup(parche.stop)


class PruebasDialogoBase(ConTk):
    def abrir(self, estado: EstadoBase = VACIA, modo: str = "auto"):
        self.base = BaseFalsa(self.carpeta / "nvd-local.db", estado)
        self.servicios = ServiciosFalsos(self.base, modo)
        self.cambios = mock.Mock()
        self.parar = mock.Mock(return_value=None)
        dialogo = dialogo_base.DialogoBase(self.raiz, self.servicios, self.cambios, self.parar)
        self.addCleanup(lambda: _existe(dialogo) and dialogo.destroy())
        return dialogo

    def test_sin_base_ofrece_descargar(self):
        dialogo = self.abrir()
        self.assertEqual(dialogo.descargar.cget("text"), "Descargar")
        self.assertEqual(dialogo._valores["estado"].cget("text"), "no descargada")
        self.assertTrue(dialogo.borrar.instate(["disabled"]))
        self.assertTrue(dialogo.cancelar.instate(["disabled"]))

    def test_con_base_ofrece_actualizar_y_enseña_el_estado(self):
        dialogo = self.abrir(COMPLETA)
        self.assertEqual(dialogo.descargar.cget("text"), "Actualizar ahora")
        self.assertEqual(dialogo._valores["cves"].cget("text"), "312.456")
        self.assertEqual(dialogo._valores["tamano"].cget("text"), "1,0 GB")
        self.assertTrue(dialogo.borrar.instate(["!disabled"]))

    def test_primera_descarga_avisa_del_tamaño_y_se_puede_rechazar(self):
        dialogo = self.abrir()
        with mock.patch("tkinter.messagebox.askokcancel", return_value=False) as pregunta, \
                mock.patch.object(dialogo_base.descarga_local, "actualizar") as actualizar:
            dialogo._descargar()
        self.assertIn("340 MB", pregunta.call_args.args[1])
        self.assertIn("1 GB", pregunta.call_args.args[1])
        actualizar.assert_not_called()

    def test_descarga_con_progreso_y_resumen(self):
        dialogo = self.abrir()
        valores = []

        def actualizar(base, progreso, cancelado):
            self.assertIs(base, self.base)
            progreso(Paso("Descargando CVE de 2024 (12 de 25)…", 50, 200))
            valores.append(float(dialogo._barra.cget("value")))
            self.assertTrue(dialogo.cancelar.instate(["!disabled"]))
            self.base._estado = COMPLETA
            return Informe(cves_nuevos=1200, ficheros=3)

        with mock.patch("tkinter.messagebox.askokcancel", return_value=True), \
                mock.patch.object(dialogo_base.descarga_local, "actualizar", side_effect=actualizar):
            dialogo._descargar()
        self.assertEqual(valores, [25.0])
        self.assertIn("1.200 CVE nuevos", dialogo.paso.cget("text"))
        self.assertEqual(dialogo.descargar.cget("text"), "Actualizar ahora")
        self.assertTrue(dialogo.cancelar.instate(["disabled"]))
        self.cambios.assert_called_once()

    def test_para_el_actualizador_antes_de_actualizar_a_mano(self) -> None:
        dialogo = self.abrir(COMPLETA)
        orden = mock.Mock()
        hilo = mock.Mock()
        self.parar.return_value = hilo
        orden.attach_mock(self.parar, "parar")
        orden.attach_mock(hilo.join, "esperar")
        with mock.patch.object(dialogo_base.descarga_local, "actualizar", return_value=Informe()) as actualizar:
            orden.attach_mock(actualizar, "actualizar")
            dialogo._descargar()
        self.assertEqual([llamada[0] for llamada in orden.mock_calls], ["parar", "esperar", "actualizar"])
        self.assertTrue(callable(actualizar.call_args.kwargs["progreso"]))

    def test_no_se_puede_cancelar_el_borrado(self) -> None:
        dialogo = self.abrir(COMPLETA)
        with mock.patch("tkinter.messagebox.askyesno", return_value=True), \
                mock.patch.object(self.servicios, "en_segundo_plano"):
            dialogo._borrar()
            self.assertTrue(dialogo._en_marcha)
            self.assertTrue(dialogo.cancelar.instate(["disabled"]))

    def test_cancelar_la_descarga(self):
        dialogo = self.abrir(COMPLETA)

        def actualizar(base, progreso, cancelado):
            dialogo._cancelar()
            self.assertTrue(cancelado())
            raise dialogo_base.descarga_local.ErrorActualizacion("Actualización cancelada.")

        with mock.patch.object(dialogo_base.descarga_local, "actualizar", side_effect=actualizar):
            dialogo._descargar()
        self.assertIn("cancelada", dialogo.paso.cget("text"))
        self.assertTrue(dialogo.descargar.instate(["!disabled"]))

    def test_error_de_descarga_se_enseña_en_el_dialogo(self):
        dialogo = self.abrir(COMPLETA)
        error = dialogo_base.descarga_local.ErrorActualizacion("Sin conexión con NVD.")
        with mock.patch.object(dialogo_base.descarga_local, "actualizar", side_effect=error):
            dialogo._descargar()
        self.assertEqual(dialogo.paso.cget("text"), "Sin conexión con NVD.")
        self.assertEqual(str(dialogo.paso.cget("style")), "Advertencia.TLabel")

    def test_borrar_pide_confirmacion_y_para_el_actualizador(self):
        dialogo = self.abrir(COMPLETA)
        with mock.patch("tkinter.messagebox.askyesno", return_value=False):
            dialogo._borrar()
        self.assertFalse(self.base.borrada)
        with mock.patch("tkinter.messagebox.askyesno", return_value=True):
            dialogo._borrar()
        self.assertTrue(self.base.borrada)
        self.parar.assert_called_once()
        self.cambios.assert_called_once()
        self.assertEqual(dialogo.descargar.cget("text"), "Descargar")

    def test_modo_y_casilla(self):
        dialogo = self.abrir(COMPLETA)
        self.assertEqual(dialogo.modo.get(), "auto")
        dialogo.modo.set("sin_conexion")
        dialogo._cambiar_modo()
        self.assertEqual(self.servicios.modos, ["sin_conexion"])
        self.assertTrue(dialogo.actualizar_solo.get())
        dialogo.actualizar_solo.set(False)
        dialogo._cambiar_actualizar_solo()
        self.assertFalse(modulo_ajustes.leer(self.ajustes).actualizar_solo)
        self.assertEqual(self.cambios.call_count, 2)

    def test_cerrar_durante_la_descarga_pregunta(self):
        dialogo = self.abrir(COMPLETA)
        dialogo._en_marcha = dialogo._descargando = True
        with mock.patch("tkinter.messagebox.askyesno", return_value=False):
            dialogo.cerrar()
        self.assertTrue(dialogo.winfo_exists())
        dialogo.cerrar(preguntar=False)
        self.assertTrue(dialogo._cancelado)
        self.assertFalse(dialogo.winfo_exists())


class PruebasVentana(ConTk):
    """La ventana entera con Servicios de verdad, pero sin red: la base y las descargas son falsas."""

    def abrir(self, modo: str = "auto", base_existe: bool = True):
        import tkinter as tk
        from vulnipedia.cache import Cache
        from vulnipedia.hallazgos import Hallazgos
        from vulnipedia.interfaz import ventana
        from vulnipedia.kev import CatalogoKev
        from vulnipedia.servicios import Servicios
        from vulnipedia.wiki import Wiki
        ruta = self.carpeta / "nvd-local.db"
        if base_existe:
            ruta.write_bytes(b"")
        base = BaseFalsa(ruta, COMPLETA if base_existe else VACIA)
        cache = Cache(self.carpeta / "cache")
        servicios = Servicios(SimpleNamespace(modo=modo, usa_local=modo != "en_linea", local=base, aviso="",
                                              tiene_clave=False),
                              CatalogoKev(cache), Wiki.cargar(), Hallazgos(self.carpeta / "hallazgos.db"))
        servicios.base_local = base
        self.assertIsInstance(servicios.nvd.local, BaseFalsa)
        self.version = mock.patch.object(ventana, "comprobar_en_segundo_plano").start()
        self.actualizador = mock.patch.object(ventana, "Actualizador").start()
        self.addCleanup(mock.patch.stopall)
        raiz = tk.Tk()
        raiz.withdraw()
        self.principal = ventana.VentanaPrincipal(raiz, servicios)
        self.addCleanup(_destruir, raiz)
        return self.principal

    def esperar_indicador(self, principal) -> str:
        for _ in range(100):
            principal.servicios.atender(self.fail)
            texto = principal._indicador.cget("text")
            if texto != "NVD: …":
                return texto
            time.sleep(0.02)
        self.fail("El indicador no se ha actualizado.")

    def test_ventana_sin_base_no_inicia_descargas(self) -> None:
        principal = self.abrir(base_existe=False)
        self.actualizador.assert_not_called()
        principal.cerrar()

    def test_sin_conexion_no_mira_si_hay_version_nueva(self):
        principal = self.abrir("sin_conexion")
        self.version.assert_not_called()
        self.assertRegex(self.esperar_indicador(principal), r"^NVD: sin conexión · al día ")
        principal.cerrar()

    def test_en_linea_si_mira_la_version_y_lo_dice_la_barra(self):
        principal = self.abrir("en_linea")
        self.version.assert_called_once()
        self.assertEqual(self.esperar_indicador(principal), "NVD: en línea")
        principal.cerrar()

    def test_actualizador_arranca_y_se_para_al_cerrar(self):
        principal = self.abrir()
        self.actualizador.return_value.iniciar.assert_called_once()
        principal.cerrar()
        self.actualizador.return_value.parar.assert_called_once()

    def test_sin_base_o_sin_ajuste_no_arranca_el_actualizador(self):
        modulo_ajustes.guardar(self.ajustes, modulo_ajustes.Ajustes(actualizar_solo=False))
        principal = self.abrir()
        self.actualizador.assert_not_called()
        principal.cerrar()

    def test_avisos_del_actualizador_van_a_la_barra(self):
        principal = self.abrir()
        argumentos = self.actualizador.call_args.kwargs
        argumentos["al_paso"](Paso("Descargando…", 1, 4))
        principal.servicios.atender(self.fail)
        self.assertEqual(principal._indicador.cget("text"), "NVD: actualizando la base 25 %")
        argumentos["al_fallar"](OSError("sin red"))
        principal.servicios.atender(self.fail)
        self.assertIn("sin red", principal._texto_estado.cget("text"))
        principal.cerrar()

    def test_menu_abre_un_solo_dialogo(self):
        principal = self.abrir()
        principal.abrir_base()
        primero = principal._dialogo_base
        principal.abrir_base()
        self.assertIs(principal._dialogo_base, primero)
        principal.cerrar()
        self.assertFalse(_existe(primero))       # cerrar la ventana cierra también el diálogo


if __name__ == "__main__":
    unittest.main()
