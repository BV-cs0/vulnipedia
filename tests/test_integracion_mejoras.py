"""Cómo encajan EPSS, Exploit-DB, backports y revisiones con el análisis, el riesgo y el informe."""
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from test_riesgo import analisis, resultado
from vulnipedia.analisis import SIN_CVE, Analizador
from vulnipedia.interfaz.comparar_vista import con_revisiones
from vulnipedia.nmap_xml import Puerto
from vulnipedia.revisiones import Revisiones
from vulnipedia.riesgo import ALTA, MEDIA, evaluar
from vulnipedia.servicios import Servicios


def con_id(r, cve_id, **cambios):
    return replace(r, cve=replace(r.cve, id=cve_id, **cambios))


class PruebasRiesgoNuevo(unittest.TestCase):
    def test_epss_alto_sube_a_alta(self):
        r = evaluar(analisis([con_id(resultado(6.5, "MEDIUM"), "CVE-2020-0001", epss=0.9)]))
        self.assertEqual(r.nivel, ALTA)
        self.assertIn("EPSS", " ".join(r.motivos))

    def test_exploitdb_en_un_cve_medio_no_sube(self):
        grave = con_id(resultado(7.5, "HIGH"), "CVE-2020-0001")
        medio = con_id(resultado(5.0, "MEDIUM"), "CVE-2020-0002", exploitdb=("1",))
        self.assertEqual(evaluar(analisis([grave, medio])).nivel, MEDIA)
        grave_con = con_id(grave, "CVE-2020-0001", exploitdb=("2",))
        self.assertEqual(evaluar(analisis([grave_con, medio])).nivel, ALTA)

    def test_todo_parcheado_lo_explica(self):
        a = replace(analisis([], estado=SIN_CVE), corregidos=(resultado(9.8, "CRITICAL"),))
        self.assertIn("parcheado", " ".join(evaluar(a).motivos))


class PruebasParcheados(unittest.TestCase):
    def test_el_analizador_aparta_los_parcheados(self):
        uno, dos = con_id(resultado(9.8, "CRITICAL"), "CVE-2016-6210"), con_id(resultado(7.5, "HIGH"), "CVE-2024-6387")
        llamadas = []

        def backports(p, ids):
            llamadas.append(ids)
            return {"CVE-2016-6210": "1:7.2p2-4ubuntu2.1"}, ""

        analizador = Analizador(mock.Mock(), mock.Mock(), backports)
        p = Puerto(22, "tcp", "open", "ssh", "OpenSSH", "7.2p2 Ubuntu 4ubuntu2.10", "", ())
        abiertos, cerrados = analizador._separar_parcheados(p, (uno, dos))
        self.assertEqual([r.cve.id for r in abiertos], ["CVE-2024-6387"])
        self.assertEqual(cerrados[0].cve.backport, "1:7.2p2-4ubuntu2.1")
        analizador._separar_parcheados(p, (uno, dos))
        self.assertEqual(len(llamadas), 1)                       # el mismo paquete no se consulta dos veces

    def test_servicios_sin_version_de_paquete_no_consulta(self):
        backports = mock.Mock()
        servicios = Servicios(mock.Mock(), mock.Mock(), mock.Mock(), mock.Mock(), backports=backports)
        apache = Puerto(80, "tcp", "open", "http", "Apache httpd", "2.4.41", "(Ubuntu)", ())
        self.assertEqual(servicios.marcar_backports(apache, ["CVE-2021-41773"]), ({}, ""))
        backports.corregidos.assert_not_called()


class PruebasInformeConRevisiones(unittest.TestCase):
    def test_revision_y_parcheados_salen_en_el_informe(self):
        with tempfile.TemporaryDirectory() as carpeta:
            revisiones = Revisiones(Path(carpeta) / "r.db")
            abierto = con_id(resultado(9.8, "CRITICAL"), "CVE-2021-41773")
            parcheado = con_id(resultado(7.5, "HIGH"), "CVE-2016-6210", backport="1:7.2p2-4ubuntu2.1")
            a = replace(analisis([abierto]), corregidos=(parcheado,))
            guardada = revisiones.guardar("10.0.0.1", 80, "tcp", "CVE-2021-41773", "Falso positivo", "Es un WAF")
            clave = (a.host, a.puerto.numero, a.puerto.protocolo)
            hechos = con_revisiones({clave: a}, {clave + ("CVE-2021-41773",): guardada})
            motivos = {r.cve.id: r.motivo for r in hechos[clave].resultados}
            self.assertIn("Falso positivo · Es un WAF", motivos["CVE-2021-41773"])
            self.assertIn("verificar", motivos["CVE-2016-6210"])
            self.assertEqual(len(a.resultados), 1)              # el análisis original no cambia


if __name__ == "__main__":
    unittest.main()
