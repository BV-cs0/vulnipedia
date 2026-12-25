"""«vulnipedia escanear» con un nmap falso: sin red, sin nmap real y sin tocar la carpeta de la persona."""
import functools
import sys
import tempfile
from pathlib import Path
from typing import Callable, Sequence
from unittest import mock

from ayuda import DATOS
from test_consola import APACHE, WEB, ConsolaBase
from vulnipedia import consola, consola_escaneo, nmap, whatweb
from vulnipedia.ajustes import Ajustes

FALSO = DATOS / "nmap_falso.py"
_construir = nmap.construir_orden


class PruebasEscanear(ConsolaBase):
    def setUp(self) -> None:
        super().setUp()
        carpeta = tempfile.TemporaryDirectory()
        self.addCleanup(carpeta.cleanup)
        self.carpeta = Path(carpeta.name)
        def falso(ejecutable, *resto):
            return _construir([*ejecutable, str(FALSO)], *resto)

        for nombre, valor in (("localizar_nmap", lambda: sys.executable), ("construir_orden", falso),
                              ("ruta_nueva_xml", functools.partial(nmap.ruta_nueva_xml, self.carpeta))):
            parche = mock.patch.object(nmap, nombre, valor)
            parche.start()
            self.addCleanup(parche.stop)
        parche = mock.patch("vulnipedia.ajustes.leer", return_value=Ajustes())
        parche.start()
        self.addCleanup(parche.stop)

    def test_escanea_analiza_y_exporta_el_pdf(self) -> None:
        destino = self.carpeta / "informe.pdf"
        datos = self.documento(0, "escanear", "127.0.0.1", "-o", str(destino))
        self.assertEqual(datos["resumen"]["activos"], 2)
        self.assertTrue(destino.read_bytes().startswith(b"%PDF-"))
        guardados = list(self.carpeta.glob("*.xml"))
        self.assertEqual(len(guardados), 1)
        self.assertEqual(datos["archivo"], str(guardados[0]))

    def test_fallar_si_tambien_vale_para_escanear(self) -> None:
        self.local.versiones.return_value = [APACHE]
        self.local.cves_de_version.return_value = [WEB]
        self.kev.ids_explotados.return_value = {WEB.id}
        datos = self.documento(3, "escanear", "127.0.0.1", "--fallar-si", "kev")
        self.assertTrue(datos["cumple"])

    def test_sin_nmap_explica_como_instalarlo(self) -> None:
        with mock.patch.object(nmap, "localizar_nmap", return_value=None):
            datos = self.documento(1, "escanear", "127.0.0.1")
        self.assertIn("apt install nmap", datos["error"])
        self.assertEqual(list(self.carpeta.iterdir()), [])

    def test_ctrl_c_durante_el_escaneo_devuelve_130(self) -> None:
        with mock.patch.object(nmap, "Escaneo", autospec=True) as crear:
            proceso = crear.return_value
            proceso.en_marcha = True
            proceso.esperar.side_effect = [KeyboardInterrupt, None]
            self.documento(130, "escanear", "127.0.0.1")
            proceso.cancelar.assert_called_once_with()
            self.assertEqual(proceso.esperar.call_count, 2)

    def test_perfiles_compartidos_por_validacion_y_ejecucion(self) -> None:
        self.assertIs(consola.PERFILES, consola_escaneo.PERFILES)
        for nombre, opciones in consola_escaneo.PERFILES.items():
            args = consola._opciones(["escanear", "localhost", "--perfil", nombre])
            self.assertEqual(args.perfil, nombre)
            self.assertTrue(nmap.leer_opciones(opciones))

    def test_xml_parcial_conserva_el_error_y_la_prioridad_del_hallazgo(self) -> None:
        self.local.versiones.return_value = [APACHE]
        self.local.cves_de_version.return_value = [WEB]

        def parcial(orden: Sequence[str], *resto: object) -> int:
            ruta = Path(orden[orden.index("-oX") + 1])
            ruta.write_bytes((DATOS / "nmap_dos_hosts.xml").read_bytes())
            return 2

        with mock.patch.object(consola_escaneo, "_ejecutar", side_effect=parcial):
            for criterio, codigo in (("alta", 3), ("critica", 1)):
                datos = self.documento(codigo, "escanear", "localhost", "--fallar-si", criterio)
                self.assertIn("nmap ha fallado", " ".join(datos["errores"]))

    def test_fallo_de_whatweb_queda_en_el_balance(self) -> None:
        for programa, codigo in ((None, 0), ("simulado", 1), ("simulado", 0)):
            with self.subTest(programa=programa, codigo=codigo), \
                    mock.patch.object(whatweb, "localizar_whatweb", return_value=programa), \
                    mock.patch.object(whatweb, "urls_de_informe", return_value=("http://localhost/",)), \
                    mock.patch.object(whatweb, "construir_orden", return_value=["simulado"]), \
                    mock.patch.object(nmap, "Escaneo") as crear:
                def simular(orden: Sequence[str], linea: Callable[[str], None],
                            terminar: Callable[[int], None]) -> mock.Mock:
                    if "-oX" in orden:
                        ruta = Path(orden[orden.index("-oX") + 1])
                        ruta.write_bytes((DATOS / "nmap_dos_hosts.xml").read_bytes())
                        whatweb.ruta_web_de(ruta).write_bytes(b"[]")
                        terminar(0)
                    else:
                        terminar(codigo)
                    return mock.Mock(en_marcha=False)

                crear.side_effect = simular
                datos = self.documento(1, "escanear", "localhost", "--whatweb")
                self.assertIn("WhatWeb", " ".join(datos["errores"]))
                if codigo:
                    self.assertIn("código 1", " ".join(datos["errores"]))

    def test_error_incluye_solo_las_ultimas_doce_lineas_limpias(self) -> None:
        def fallar(orden: Sequence[str], linea: Callable[[str], None],
                   terminar: Callable[[int], None]) -> mock.Mock:
            for n in range(13):
                linea(f"mensaje-{n:02d}\x1b")
            terminar(1)
            return mock.Mock(en_marcha=False)

        with mock.patch.object(nmap, "Escaneo", side_effect=fallar):
            motivo = self.documento(1, "escanear", "localhost")["error"]
        self.assertNotIn("mensaje-00", motivo)
        self.assertIn("mensaje-01", motivo)
        self.assertIn("mensaje-12", motivo)
        self.assertNotIn("\x1b", motivo)

    def test_lector_sin_codigo_y_tuberia_cerrada(self) -> None:
        salida = mock.Mock()
        salida.progreso.side_effect = BrokenPipeError()

        def interrumpir(orden: Sequence[str], linea: Callable[[str], None],
                        terminar: Callable[[int], None]) -> mock.Mock:
            linea("Service scan Timing: About 52.17% done")
            return mock.Mock(en_marcha=False, esperar=mock.Mock(side_effect=AssertionError("Espera indebida")))

        with mock.patch.object(nmap, "Escaneo", side_effect=interrumpir):
            self.assertEqual(consola_escaneo._ejecutar(["simulado"], salida, "nmap"), 1)
        salida.progreso.assert_called_once()

    def test_nmap_con_error_y_sin_xml(self) -> None:
        with mock.patch.object(consola_escaneo, "_ejecutar", return_value=1):
            datos = self.documento(1, "escanear", "127.0.0.1")
        self.assertIn("nmap ha fallado (código 1)", datos["error"])

    def test_url_sin_whatweb_instalado(self) -> None:
        with mock.patch.object(whatweb, "localizar_whatweb", return_value=None):
            datos = self.documento(1, "escanear", "http://127.0.0.1/")
        self.assertIn("WhatWeb", datos["error"])

    def test_whatweb_sin_webs_no_se_lanza(self) -> None:
        lanzados = []
        real = consola_escaneo._ejecutar
        with mock.patch.object(consola_escaneo, "_ejecutar",
                               side_effect=lambda orden, *r: lanzados.append(orden) or real(orden, *r)), \
                mock.patch.object(whatweb, "urls_de_informe", return_value=()):
            self.documento(0, "escanear", "127.0.0.1", "--whatweb")
        self.assertEqual(len(lanzados), 1)

