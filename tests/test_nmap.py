import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from ayuda import DATOS
from vulnipedia.nmap import (PERFILES, Escaneo, construir_orden, detecta_versiones, leer_opciones, localizar_nmap,
                             progreso_de_linea, ruta_nueva_xml, validar_objetivos)

FALSO = [sys.executable, str(DATOS / "nmap_falso.py")]
RAPIDO = ["-sV", "-T4"]


class PruebasObjetivos(unittest.TestCase):
    def test_acepta(self):
        texto = "10.10.11.42, 192.168.1.0/24 10.0.0.1-20 172.16.0.0/16 scanme.nmap.org servidor-1"
        self.assertEqual(validar_objetivos(texto), ("10.10.11.42", "192.168.1.0/24", "10.0.0.1-20",
                                                    "172.16.0.0/16", "scanme.nmap.org", "servidor-1"))
        self.assertEqual(validar_objetivos("::1 fe80::1/120"), ("::1", "fe80::1/120"))

    def test_redes_demasiado_grandes(self):
        for grande in ("0.0.0.0/0", "10.0.0.0/8", "172.16.0.0/15", "fe80::/64"):
            with self.subTest(grande=grande):
                with self.assertRaisesRegex(ValueError, "demasiado grande"):
                    validar_objetivos(grande)

    def test_no_mezcla_ipv4_e_ipv6(self):
        with self.assertRaisesRegex(ValueError, "IPv4 e IPv6"):
            validar_objetivos("10.0.0.1 ::1")

    def test_rechaza_opciones_y_caracteres_de_consola(self):
        for malo in ("-oN /tmp/x", "--script=x", "a;rm -rf /", "$(id)", "`id`", "a|b", "10.0.0.1/33",
                     "10.0.0.5-2", "10.0.0.1-300", "a&&b", "x>y", "", "   ", "nombre-",
                     "10.0.0.1-\u0665", "10.0.0.0/\u0662\u0664", "servidor\u00b2"):
            with self.subTest(malo=malo):
                with self.assertRaises(ValueError):
                    validar_objetivos(malo)

    def test_como_mucho_64(self):
        validar_objetivos(" ".join(f"10.0.0.{i}" for i in range(64)))
        with self.assertRaises(ValueError):
            validar_objetivos(" ".join(f"10.0.0.{i}" for i in range(65)))

    def test_opciones_propias(self):
        self.assertEqual(leer_opciones("-p- -sV --open"), ["-p-", "-sV", "--open"])
        self.assertEqual(leer_opciones('--script "ftp-anon,http-title" -p 21,80'),
                         ["--script", "ftp-anon,http-title", "-p", "21,80"])
        for perfil in PERFILES.values():
            self.assertTrue(leer_opciones(perfil))

    def test_rechaza_objetivos_sueltos_incluso_tras_un_valor(self) -> None:
        for texto in ("-sV 8.0.0.0/1", "localhost", "-p 80 otro", "--top-ports=10 otro",
                      "-PS 8.0.0.0/1", "-sV; rm -rf /", "-p -sV", "-sI", "-T4 otro"):
            with self.subTest(texto=texto), self.assertRaises(ValueError):
                leer_opciones(texto)

    def test_valores_separados_y_puertos_de_sonda(self) -> None:
        texto = "-T 3 --top-ports 20 --host-timeout 2m --max-retries 1 --initial-rtt-timeout 1s"
        self.assertEqual(leer_opciones(texto), texto.split())
        for sonda in ("-PS", "-PA", "-PU"):
            self.assertEqual(leer_opciones(sonda + " 80,443"), [sonda + "80,443"])
            self.assertEqual(leer_opciones(sonda + " -sV"), [sonda, "-sV"])

    def test_opciones_que_chocan_con_la_app(self):
        for mala in ("-oN x.txt", "-oX otro.xml", "-oAtodo", "-iL lista.txt", "-iR 100", "--resume x",
                     "--stats-every=1s", "-sV\n-p-", '-sV "sin cerrar', "x" * 401):
            with self.subTest(mala=mala[:20]):
                with self.assertRaises(ValueError):
                    leer_opciones(mala.replace("\\n", "\n"))

    def test_abreviaturas_y_letras_juntas_no_cuelan(self):
        # nmap acepta «--oN», «-o archivo», prefijos («--stat») y letras juntas («-niarchivo» = -n -i archivo).
        for mala in ("--oN f", "--oG f", "--oA b", "-osalida.txt", "-o f", "-o../fuera.txt", "--iL l",
                     "-niarchivo", "--iR 5", "-ir 5", "-vo f", "-d9o f", "--stat 1s", "--", "-h", "--help",
                     "--iflist", "-V", "--version", "-p", "--stylesheet"):
            with self.subTest(mala=mala), self.assertRaises(ValueError):
                leer_opciones(mala)
        for buena in ("--ope", "-O --osscan-guess", "--osscan-limit", "--ip-options R", "-vv -d2",
                      "-sS -sU -p U:53,T:22", "-sV --version-intensity 9", "--script vuln"):
            with self.subTest(buena=buena):
                leer_opciones(buena)

    def test_detecta_versiones(self):
        for si in (["-sV"], ["-sCV"], ["-sS", "-sV"], ["-A"]):
            self.assertTrue(detecta_versiones(si), si)
        for no in (["-sS"], ["-p-", "--open"], ["--version-light"]):
            self.assertFalse(detecta_versiones(no), no)


class PruebasLocalizar(unittest.TestCase):
    def test_carpeta_de_windows_fuera_del_path(self):
        with tempfile.TemporaryDirectory() as carpeta:
            (Path(carpeta) / "Nmap").mkdir()
            (Path(carpeta) / "Nmap" / "nmap.exe").write_bytes(b"")
            with mock.patch("shutil.which", return_value=None):
                self.assertEqual(localizar_nmap({"ProgramFiles(x86)": carpeta}, "win32"),
                                 str(Path(carpeta) / "Nmap" / "nmap.exe"))
                self.assertIsNone(localizar_nmap({"ProgramFiles(x86)": carpeta}, "linux"))
                self.assertIsNone(localizar_nmap({}, "win32"))


class PruebasOrden(unittest.TestCase):
    def test_opciones_y_objetivos_al_final(self):
        orden = construir_orden(["nmap"], ("10.0.0.1",), ["-p-", "-sV", "--open"], Path("s.xml"))
        self.assertEqual(orden, ["nmap", "--stats-every", "5s", "-oX", "s.xml", "-p-", "-sV", "--open", "10.0.0.1"])

    def test_ipv6_lleva_menos_6(self):
        orden = construir_orden(["nmap"], ("::1",), RAPIDO, Path("s.xml"))
        self.assertEqual(orden.count("-6"), 1)
        self.assertEqual(construir_orden(["nmap"], ("::1",), RAPIDO + ["-6"], Path("s.xml")).count("-6"), 1)
        self.assertNotIn("-6", construir_orden(["nmap"], ("10.0.0.1",), RAPIDO, Path("s.xml")))

    def test_progreso(self):
        self.assertEqual(progreso_de_linea("Service scan Timing: About 52.17% done; ETC: 18:03"),
                         ("Service scan", 52.17))
        self.assertEqual(progreso_de_linea("Connect Scan Timing: About 23.45% done"), ("Connect Scan", 23.45))
        self.assertIsNone(progreso_de_linea("PORT   STATE SERVICE"))

    def test_ruta_nueva_no_pisa(self):
        with tempfile.TemporaryDirectory() as carpeta:
            primera = ruta_nueva_xml(Path(carpeta) / "escaneos")
            segunda = ruta_nueva_xml(Path(carpeta) / "escaneos")
            self.assertNotEqual(primera, segunda)
            self.assertTrue(primera.exists() and segunda.exists())
            self.assertEqual(segunda.suffix, ".xml")
            if os.name == "posix":
                self.assertEqual(primera.stat().st_mode & 0o777, 0o600)
                self.assertEqual(primera.parent.stat().st_mode & 0o777, 0o700)


class PruebasHistorial(unittest.TestCase):
    def test_lista_y_nombres(self):
        from vulnipedia.nmap import escaneos_guardados, nombre_de_escaneo, objetivos_de_escaneo
        with tempfile.TemporaryDirectory() as carpeta:
            base = Path(carpeta)
            (base / "20261223-180130.xml").write_text(
                '<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap -sV -oX C:\\x\\20261223-180130.xml '
                '10.0.2.5 10.0.2.6" start="1"/>', encoding="utf-8")
            (base / "20261222-090000.xml").write_text("<nmaprun/>", encoding="utf-8")
            (base / "vacio.xml").write_text("", encoding="utf-8")
            guardados = escaneos_guardados(base)
            self.assertEqual([r.name for r in guardados], ["20261223-180130.xml", "20261222-090000.xml"])
            self.assertEqual(objetivos_de_escaneo(guardados[0]), "10.0.2.5 10.0.2.6")
            self.assertEqual(nombre_de_escaneo(guardados[0]), "23/12 18:01:30 · 10.0.2.5 10.0.2.6")
            self.assertEqual(nombre_de_escaneo(guardados[1]), "22/12 09:00:00")
            self.assertEqual(escaneos_guardados(base / "no-existe"), [])


class PruebasEscaneo(unittest.TestCase):
    def lanzar(self, extra):
        carpeta = tempfile.TemporaryDirectory()
        self.addCleanup(carpeta.cleanup)
        salida = Path(carpeta.name) / "s.xml"
        lineas, codigos, fin = [], [], threading.Event()

        def terminar(codigo):
            codigos.append(codigo)
            fin.set()
        escaneo = Escaneo(FALSO + extra + ["-oX", str(salida), "10.0.0.1"], lineas.append, terminar)
        return escaneo, salida, lineas, codigos, fin

    def test_escaneo_completo(self):
        escaneo, salida, lineas, codigos, fin = self.lanzar([])
        self.assertTrue(fin.wait(30))
        escaneo.esperar(5)
        self.assertEqual(codigos, [0])
        self.assertTrue(salida.exists())
        self.assertIn(("Service scan", 52.17), [progreso_de_linea(x) for x in lineas])
        self.assertFalse(escaneo.cancelado)

    def test_codigo_de_error(self):
        escaneo, _salida, _l, codigos, fin = self.lanzar(["--codigo", "1"])
        self.assertTrue(fin.wait(30))
        self.assertEqual(codigos, [1])

    def test_cancelar(self):
        escaneo, salida, _l, codigos, fin = self.lanzar(["--tarda"])
        self.assertTrue(escaneo.en_marcha)
        escaneo.cancelar()
        self.assertTrue(fin.wait(15))
        self.assertTrue(escaneo.cancelado)
        self.assertNotEqual(codigos, [0])
        self.assertFalse(salida.exists())


if __name__ == "__main__":
    unittest.main()
