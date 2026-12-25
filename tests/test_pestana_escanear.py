"""Comprobaciones de la pestaña con una ventana oculta, sin consultas ni procesos."""
import unittest
from unittest import mock

from ayuda import DATOS
from vulnipedia.nmap_xml import leer, leer_archivo
from vulnipedia.servicios import Servicios

ARCHIVO = DATOS / "nmap_dos_hosts.xml"


class PruebasPestanaEscanear(unittest.TestCase):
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
        from vulnipedia.interfaz.pestana_escanear import PestanaEscanear
        self.ventana = mock.Mock()
        self.servicios = mock.Mock(spec=Servicios)
        self.pestana = PestanaEscanear(self.raiz, self.servicios, self.ventana)
        self.addCleanup(self.pestana.destroy)
        self.arbol = self.pestana._arbol

    def test_abrir_pasa_por_la_cola(self):
        with mock.patch("tkinter.filedialog.askopenfilename", return_value=str(ARCHIVO)):
            self.pestana.abrir()
        tarea, al_acabar, _ = self.servicios.en_segundo_plano.call_args.args
        self.assertTrue(self.pestana._exportar.instate(["disabled"]))
        informe = tarea()
        self.assertFalse(self.arbol.get_children())
        al_acabar(informe)
        self.assertTrue(self.pestana._exportar.instate(["!disabled"]))
        primero, segundo = self.arbol.get_children()
        self.assertEqual(self.arbol.item(primero, "text"), "10.10.11.42 (drupal.htb)")
        self.assertEqual(len(self.arbol.get_children(segundo)), 2)
        ultimo = self.arbol.get_children(primero)[-1]
        self.assertEqual(self.arbol.set(ultimo, "estado"), "Filtrado")
        self.assertIn("40.12 seconds", self.pestana._salida.get("1.0", "end"))

    def test_seleccionar_un_puerto_muestra_su_ficha(self):
        self.pestana._mostrar(ARCHIVO, leer_archivo(ARCHIVO))
        primero = self.arbol.get_children()[0]
        self.arbol.selection_set(self.arbol.get_children(primero)[0])
        self.pestana._seleccionado()
        texto = self.pestana._detalle.get("1.0", "end")
        self.assertIn("OpenSSH", texto)
        self.assertIn("7.2p2 Ubuntu 4ubuntu2.10", texto)
        self.assertIn("cpe:/o:linux:linux_kernel", texto)
        self.assertEqual(str(self.pestana._detalle.cget("state")), "disabled")

    def test_segundo_informe_vacio_limpia_la_seleccion(self):
        self.pestana._mostrar(ARCHIVO, leer_archivo(ARCHIVO))
        self.pestana._mostrar(ARCHIVO, leer("<nmaprun/>"))
        self.assertFalse(self.arbol.get_children())
        self.assertIn("no contiene equipos", self.pestana._detalle.get("1.0", "end"))

    def test_error_de_lectura_conserva_el_informe(self):
        self.pestana._mostrar(ARCHIVO, leer_archivo(ARCHIVO))
        with mock.patch("tkinter.messagebox.showerror") as aviso:
            self.pestana._fallo(ValueError("XML roto"))
        aviso.assert_called_once()
        self.assertEqual(len(self.arbol.get_children()), 2)
        self.assertTrue(self.pestana._exportar.instate(["!disabled"]))


    def test_abrir_otro_informe_durante_el_analisis_no_bloquea_escanear(self):
        barra = self.pestana._barra
        self.pestana._mostrar(ARCHIVO, leer_archivo(ARCHIVO))      # lanza la búsqueda de CVE
        self.assertTrue(barra._cancelar.instate(["!disabled"]))
        self.pestana._mostrar(ARCHIVO, leer("<nmaprun/>"))          # otro informe, sin puertos abiertos
        self.assertIsNone(barra._cancelar_otro)
        self.assertTrue(barra._cancelar.instate(["disabled"]))
        self.assertIn("Ningún puerto abierto", barra.fase.cget("text"))

    def test_resultados_de_un_informe_anterior_se_ignoran(self):
        self.pestana._mostrar(ARCHIVO, leer_archivo(ARCHIVO))
        tanda_vieja = self.pestana._tanda
        self.pestana._mostrar(ARCHIVO, leer_archivo(ARCHIVO))
        self.pestana._analisis_listo(tanda_vieja, ([], ""))
        self.assertIsNotNone(self.pestana._barra._cancelar_otro)   # sigue la búsqueda del informe nuevo


    def test_filtro_por_riesgo_oculta_y_recoloca(self):
        from vulnipedia.riesgo import ALTA, BAJA, Riesgo
        self.pestana._mostrar(ARCHIVO, leer_archivo(ARCHIVO))
        equipo = self.arbol.get_children()[0]
        ssh, web, base, filtrado = self.arbol.get_children(equipo)
        self.pestana._riesgos.update({ssh: Riesgo(BAJA, (), ()), web: Riesgo(ALTA, (), ())})
        self.pestana._filtro.valor.set(ALTA)
        self.pestana._filtrar()
        self.assertEqual(self.arbol.get_children(equipo), (web,))
        self.pestana._filtro.valor.set("todos")
        self.pestana._filtrar()
        self.assertEqual(self.arbol.get_children(equipo), (ssh, web, base, filtrado))

    def test_filas_ocultas_se_borran_y_el_filtro_vale_al_abrir(self):
        from vulnipedia.riesgo import ALTA
        self.pestana._mostrar(ARCHIVO, leer_archivo(ARCHIVO))
        self.pestana._filtro.valor.set(ALTA)
        self.pestana._filtrar()
        ocultas = list(self.pestana._posiciones)
        self.pestana._mostrar(ARCHIVO, leer_archivo(ARCHIVO))
        self.assertFalse(any(self.arbol.exists(i) for i in ocultas))
        equipo = self.arbol.get_children()[0]
        self.assertEqual(self.arbol.get_children(equipo), ())     # aún sin riesgo: nada es «alta»

    def test_tras_nmap_lanza_whatweb_sobre_las_webs(self):
        barra = self.pestana._barra
        with mock.patch.object(barra, "quiere_whatweb", return_value=True), \
                mock.patch.object(barra, "lanzar_whatweb") as lanzar, \
                mock.patch.object(self.pestana, "_mostrar") as mostrar:
            self.pestana._tras_nmap(ARCHIVO, leer_archivo(ARCHIVO))
        self.assertEqual(lanzar.call_args.args[:2], (("http://10.10.11.42:80/",), ARCHIVO))
        mostrar.assert_called_once()         # no se pudo lanzar de verdad (simulado): se enseña lo de nmap
        with mock.patch.object(barra, "quiere_whatweb", return_value=False), \
                mock.patch.object(barra, "lanzar_whatweb") as lanzar:
            self.pestana._tras_nmap(ARCHIVO, leer_archivo(ARCHIVO))
        lanzar.assert_not_called()

    def test_tecnologias_web_en_el_arbol(self):
        from vulnipedia import whatweb
        informe = whatweb.unir(leer_archivo(ARCHIVO), whatweb.leer_json(DATOS / "whatweb.json")[1])
        self.pestana._mostrar(ARCHIVO, informe)
        equipo = self.arbol.get_children()[0]
        textos = [self.arbol.item(i, "text") for i in self.arbol.get_children(equipo)]
        self.assertEqual(textos[:4], ["22/tcp", "80/tcp", "80/web", "80/web"])
        self.assertEqual(self.arbol.set(self.arbol.get_children(equipo)[2], "version"), "WordPress 5.8.1")
        self.assertIn("3 puertos abiertos", self.arbol.set(equipo, "version"))   # lo de WhatWeb no cuenta

    def test_sin_casilla_de_permiso_y_opciones_propias(self):
        barra = self.pestana._barra
        self.assertFalse(hasattr(barra, "_permiso"))
        barra.opciones.set("-p- -sV --open")
        barra._opciones_editadas()
        self.assertEqual(barra.perfil.get(), "Personalizado")
        barra.perfil.set(next(iter(__import__("vulnipedia.nmap", fromlist=["PERFILES"]).PERFILES)))
        barra._perfil_elegido()
        self.assertIn("--top-ports", barra.opciones.get())

    def test_objetivo_en_opciones_no_llega_al_lanzador(self) -> None:
        barra = self.pestana._barra
        barra.ejecutable = ["simulado"]
        barra.objetivo.set("localhost")
        barra.opciones.set("-sV 8.0.0.0/1")
        with mock.patch("tkinter.messagebox.showerror") as aviso, \
                mock.patch("vulnipedia.nmap.ruta_nueva_xml") as crear, \
                mock.patch.object(barra, "_lanzar") as lanzar:
            barra.escanear()
        aviso.assert_called_once()
        crear.assert_not_called()
        lanzar.assert_not_called()

    def test_exportar_pdf_de_auditoria(self):
        import tempfile
        from pathlib import Path
        from types import SimpleNamespace
        self.pestana._mostrar(ARCHIVO, leer_archivo(ARCHIVO))
        self.servicios.wiki = mock.Mock(nombre=lambda _c: "")
        self.servicios.nvd = SimpleNamespace(modo="en_linea", usa_local=False)
        with tempfile.TemporaryDirectory() as carpeta:
            destino = Path(carpeta) / "informe.pdf"
            with mock.patch("tkinter.filedialog.asksaveasfilename", return_value=str(destino)) as elegir, \
                    mock.patch("vulnipedia.interfaz.exportar_escaneo.pedir_auditoria",
                               return_value=("ACME", "Ana")) as pedir:
                self.pestana.exportar()
            pedir.assert_called_once()
            opciones = elegir.call_args.kwargs
            self.assertEqual(opciones["filetypes"][0], ("PDF de auditoría", "*.pdf"))
            self.assertEqual(opciones["defaultextension"], ".pdf")
            tarea, al_acabar, _ = self.servicios.en_segundo_plano.call_args.args
            with mock.patch("vulnipedia.interfaz.comparar_vista.exportar.exportar") as exportar:
                tarea()
            datos = exportar.call_args.args[4]
            self.assertEqual((datos.organizacion, datos.auditor, datos.fuente_datos), ("ACME", "Ana", "NVD en línea"))
            tarea()
            self.assertTrue(destino.read_bytes().startswith(b"%PDF"))
            al_acabar(None)
        self.ventana.estado.assert_called_with(f"Informe guardado en {destino}")

    def test_exportar_pdf_cancelado_no_exporta(self):
        self.pestana._mostrar(ARCHIVO, leer_archivo(ARCHIVO))
        self.servicios.en_segundo_plano.reset_mock()
        self.servicios.wiki = mock.Mock()
        with mock.patch("tkinter.filedialog.asksaveasfilename", return_value="x.pdf"), \
                mock.patch("vulnipedia.interfaz.exportar_escaneo.pedir_auditoria", return_value=None):
            self.pestana.exportar()
        self.servicios.en_segundo_plano.assert_not_called()

    def test_exportar_markdown_no_pide_datos_de_auditoria(self):
        self.pestana._mostrar(ARCHIVO, leer_archivo(ARCHIVO))
        self.servicios.wiki = mock.Mock()
        self.servicios.nvd = mock.Mock()
        with mock.patch("tkinter.filedialog.asksaveasfilename", return_value="x.md"), \
                mock.patch("vulnipedia.interfaz.exportar_escaneo.pedir_auditoria") as pedir, \
                mock.patch("vulnipedia.interfaz.exportar_escaneo.guardar") as guardar:
            self.pestana.exportar()
            tarea = self.servicios.en_segundo_plano.call_args.args[0]
            tarea()
        pedir.assert_not_called()
        self.assertIsNone(guardar.call_args.args[5])


class PruebasDialogoAuditoria(unittest.TestCase):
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

    def test_rellena_con_lo_guardado_y_limpia_al_aceptar(self):
        from vulnipedia.interfaz.dialogo_auditoria import DialogoAuditoria
        dialogo = DialogoAuditoria(self.raiz, "ACME", "Ana")
        self.assertEqual(dialogo.organizacion.get(), "ACME")
        dialogo.organizacion.set("  ACME   S.L.  ")
        dialogo.auditor.set("x" * 500)
        dialogo.aceptar()
        self.assertEqual(dialogo.resultado, ("ACME S.L.", "x" * 200))

    def test_cancelar_deja_el_resultado_vacio(self):
        from vulnipedia.interfaz.dialogo_auditoria import DialogoAuditoria
        dialogo = DialogoAuditoria(self.raiz)
        dialogo.destroy()
        self.assertIsNone(dialogo.resultado)

    def test_pedir_guarda_en_los_ajustes(self):
        import tempfile
        from pathlib import Path
        from vulnipedia import ajustes
        from vulnipedia.interfaz import dialogo_auditoria
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = Path(carpeta) / "ajustes.json"
            ajustes.guardar(ruta, ajustes.Ajustes(organizacion="Vieja", auditor="Ana"))

            def esperar(dialogo):
                self.assertEqual(dialogo.organizacion.get(), "Vieja")
                dialogo.organizacion.set("Nueva")
                dialogo.aceptar()

            with mock.patch.object(dialogo_auditoria, "ruta_ajustes", return_value=ruta), \
                    mock.patch.object(dialogo_auditoria.DialogoAuditoria, "wait_visibility"), \
                    mock.patch.object(dialogo_auditoria.DialogoAuditoria, "grab_set"), \
                    mock.patch.object(self.raiz, "wait_window", side_effect=esperar):
                self.assertEqual(dialogo_auditoria.pedir_auditoria(self.raiz, mock.Mock()), ("Nueva", "Ana"))
            guardados = ajustes.leer(ruta)
        self.assertEqual((guardados.organizacion, guardados.auditor), ("Nueva", "Ana"))

    def test_datos_con_la_fuente_y_su_aviso(self):
        from types import SimpleNamespace
        from vulnipedia.base_local import EstadoBase
        from vulnipedia.auditoria import datos_auditoria
        estado = EstadoBase(True, "completa", 1, 1, 1, "2026-12-10T13:00:00+00:00", 1)
        local = SimpleNamespace(estado=lambda: estado)
        nvd = SimpleNamespace(usa_local=True, local=local, aviso="La base sin conexión es del 10/12/2026.")
        datos = datos_auditoria(nvd, "ACME", "Ana")
        self.assertTrue(datos.fuente_datos.startswith("Base sin conexión (actualizada el 1"))
        self.assertIn("/12/2026", datos.fuente_datos)
        if hasattr(datos, "aviso_datos"):
            self.assertEqual(datos.aviso_datos, "La base sin conexión es del 10/12/2026.")
        self.assertEqual(datos_auditoria(SimpleNamespace(), "", "").fuente_datos, "NVD en línea")


if __name__ == "__main__":
    unittest.main()
