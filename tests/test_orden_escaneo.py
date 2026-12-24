"""Ordenar el árbol de «Escanear» al pulsar una cabecera."""
import unittest
from dataclasses import replace
from unittest import mock

from test_pestana_escanear import ARCHIVO
from test_riesgo import resultado
from vulnipedia.analisis import CON_CVE, AnalisisServicio
from vulnipedia.interfaz.orden_escaneo import Orden, clave_cve, clave_puerto, ordenar, titulos
from vulnipedia.nmap_xml import leer_archivo
from vulnipedia.servicios import Servicios


def cve(cve_id, cvss=5.0, **cambios):
    r = resultado(cvss, "MEDIUM")
    return replace(r, cve=replace(r.cve, id=cve_id, **cambios))


class PruebasOrden(unittest.TestCase):
    def test_numeros_de_mas_a_menos_y_texto_de_la_a_a_la_z(self):
        self.assertEqual(Orden().siguiente("msf"), Orden("msf", True))
        self.assertEqual(Orden().siguiente("servicio"), Orden("servicio", False))
        self.assertEqual(Orden("msf", True).siguiente("msf"), Orden("msf", False))

    def test_flecha_solo_en_la_columna_elegida(self):
        columnas = (("msf", "MSF", 42), ("cvss", "CVSS", 50))
        self.assertEqual(titulos(columnas, Orden("msf", True)), {"msf": "MSF ▼", "cvss": "CVSS"})
        self.assertEqual(titulos(columnas, Orden()), {"msf": "MSF", "cvss": "CVSS"})

    def test_msf_exploit_antes_que_auxiliar(self):
        exploit = cve("CVE-1", metasploit=("exploit/unix/x",))
        aux = cve("CVE-2", metasploit=("auxiliary/scanner/x",))
        nada = cve("CVE-3")
        filas = {"a": nada, "b": aux, "c": exploit}
        orden = ordenar(filas, lambda i: clave_cve("msf", filas[i]), lambda i: False, True)
        self.assertEqual(orden, ["c", "b", "a"])

    def test_sin_dato_va_al_final_y_los_apartados_detras(self):
        filas = {"a": cve("CVE-1", epss=None), "b": cve("CVE-2", epss=0.9), "c": cve("CVE-3", epss=0.99),
                 "d": cve("CVE-4", epss=0.5)}
        orden = ordenar(filas, lambda i: clave_cve("epss", filas[i]), lambda i: i == "c", True)
        self.assertEqual(orden, ["b", "d", "a", "c"])
        orden = ordenar(filas, lambda i: clave_cve("epss", filas[i]), lambda i: i == "c", False)
        self.assertEqual(orden, ["d", "b", "a", "c"])          # al revés, pero sin dato sigue detrás

    def test_versiones_como_numeros(self):
        from vulnipedia.nmap_xml import Puerto
        nueve, diez = (Puerto(80, "tcp", "open", "http", "Apache httpd", v, "", ()) for v in ("2.4.9", "2.4.10"))
        filas = {"diez": diez, "nueve": nueve}
        self.assertEqual(ordenar(filas, lambda i: clave_puerto("version", filas[i], None, None), lambda i: False,
                                 False), ["nueve", "diez"])

    def test_empates_conservan_el_orden(self):
        filas = {"x": cve("CVE-9", 7.0), "y": cve("CVE-1", 7.0), "z": cve("CVE-5", 9.0)}
        self.assertEqual(ordenar(filas, lambda i: clave_cve("cvss", filas[i]), lambda i: False, True),
                         ["z", "x", "y"])
        self.assertEqual(ordenar(filas, lambda i: clave_cve("cvss", filas[i]), lambda i: False, False),
                         ["x", "y", "z"])

    def test_id_de_cve_en_orden_numerico(self):
        filas = {"a": cve("CVE-2021-41773"), "b": cve("CVE-2021-4104"), "c": cve("CVE-2019-0211")}
        self.assertEqual(ordenar(filas, lambda i: clave_cve("#0", filas[i]), lambda i: False, False),
                         ["c", "b", "a"])


class PruebasArbol(unittest.TestCase):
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
        self.servicios = mock.Mock(spec=Servicios)
        self.servicios.revisiones_de.return_value = {}
        self.servicios.wiki = mock.Mock()
        self.servicios.wiki.nombre.return_value = ""
        self.pestana = PestanaEscanear(self.raiz, self.servicios, mock.Mock())
        self.addCleanup(self.pestana.destroy)
        self.arbol = self.pestana._arbol
        self.pestana._mostrar(ARCHIVO, leer_archivo(ARCHIVO))
        self.equipo, self.otro = self.arbol.get_children()

    def _llegan_cves(self, fila, resultados, corregidos=()):
        equipo, puerto, _ = self.pestana._filas[fila]
        a = AnalisisServicio(equipo.direccion, puerto, None, puerto.version, CON_CVE, tuple(resultados),
                             corregidos=tuple(corregidos))
        self.pestana._servicio_listo(self.pestana._tanda, a)

    def _textos(self, padre):
        return [self.arbol.item(i, "text") for i in self.arbol.get_children(padre)]

    def test_pinchar_msf_sube_los_cves_y_el_puerto(self):
        ssh, web, base, filtrado = self.arbol.get_children(self.equipo)
        self._llegan_cves(ssh, [cve("CVE-2016-0001")])
        self._llegan_cves(web, [cve("CVE-2021-0001"), cve("CVE-2021-0002", metasploit=("exploit/multi/x",))],
                          corregidos=[cve("CVE-2021-0003", metasploit=("exploit/multi/y",), backport="1.0")])
        self.pestana._ordenar("msf")
        self.assertEqual(self.arbol.get_children(self.equipo), (web, ssh, base, filtrado))   # cerrado, al final
        self.assertEqual(self._textos(web), ["CVE-2021-0002", "CVE-2021-0001", "CVE-2021-0003"])
        self.assertEqual(self.arbol.heading("msf", "text"), "MSF ▼")
        self.pestana._ordenar("msf")                           # segundo clic: al revés
        self.assertEqual(self._textos(web), ["CVE-2021-0001", "CVE-2021-0002", "CVE-2021-0003"])
        self.assertEqual(self.arbol.heading("msf", "text"), "MSF ▲")

    def test_el_equipo_con_el_mejor_puerto_va_primero(self):
        segundo_puerto = self.arbol.get_children(self.otro)[0]
        self._llegan_cves(segundo_puerto, [cve("CVE-2020-0001", 9.8)])
        self._llegan_cves(self.arbol.get_children(self.equipo)[0], [cve("CVE-2020-0002", 5.0)])
        self.pestana._ordenar("cvss")
        self.assertEqual(self.arbol.get_children(), (self.otro, self.equipo))
        self.pestana._ordenar("servicio")                      # texto: los equipos, como en el XML
        self.assertEqual(self.arbol.get_children(), (self.equipo, self.otro))

    def test_los_cves_que_llegan_despues_tambien_se_ordenan(self):
        self.pestana._ordenar("epss")
        ssh = self.arbol.get_children(self.equipo)[0]
        self._llegan_cves(ssh, [cve("CVE-2016-0001", epss=0.1), cve("CVE-2016-0002", epss=0.8)])
        self.assertEqual(self._textos(ssh), ["CVE-2016-0002", "CVE-2016-0001"])

    def test_el_filtro_devuelve_los_puertos_a_su_sitio_en_el_orden(self):
        from vulnipedia.riesgo import ALTA, BAJA, Riesgo
        ssh, web, base, filtrado = self.arbol.get_children(self.equipo)
        self.pestana._riesgos.update({ssh: Riesgo(BAJA, (), ()), web: Riesgo(ALTA, (), ()),
                                      base: Riesgo(BAJA, (), ())})
        self.pestana._ordenar("riesgo")
        self.assertEqual(self.arbol.get_children(self.equipo)[0], web)
        self.pestana._filtro.valor.set(BAJA)
        self.pestana._filtrar()
        self.pestana._filtro.valor.set("todos")
        self.pestana._filtrar()
        self.assertEqual(self.arbol.get_children(self.equipo), (web, ssh, base, filtrado))

    def test_con_el_filtro_los_equipos_se_ordenan_por_lo_que_se_ve(self):
        from vulnipedia.riesgo import ALTA, BAJA, Riesgo
        ssh, web = self.arbol.get_children(self.equipo)[:2]
        ftp = self.arbol.get_children(self.otro)[0]
        self._llegan_cves(web, [cve("CVE-2021-0001", 9.8)])
        self._llegan_cves(ssh, [cve("CVE-2016-0001", 3.0)])
        self._llegan_cves(ftp, [cve("CVE-2011-0001", 5.0)])
        self.pestana._riesgos.update({ssh: Riesgo(BAJA, (), ()), web: Riesgo(ALTA, (), ()),
                                      ftp: Riesgo(BAJA, (), ())})
        self.pestana._ordenar("cvss")
        self.assertEqual(self.arbol.get_children(), (self.equipo, self.otro))
        self.pestana._filtro.valor.set(BAJA)                   # se oculta el 9.8: ahora gana el 5.0
        self.pestana._filtrar()
        self.assertEqual(self.arbol.get_children(), (self.otro, self.equipo))

    def test_abrir_otro_informe_quita_el_orden(self):
        self.pestana._ordenar("kev")
        self.pestana._mostrar(ARCHIVO, leer_archivo(ARCHIVO))
        self.assertEqual(self.arbol.heading("kev", "text"), "KEV")
        self.assertFalse(self.pestana._orden.activo)


if __name__ == "__main__":
    unittest.main()
