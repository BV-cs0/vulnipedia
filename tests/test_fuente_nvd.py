import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from ayuda import RedFalsa, Reloj, cargar
from vulnipedia.ajustes import Ajustes, guardar, leer
from vulnipedia.backports import Backports, paquete_de_nmap
from vulnipedia.base_local import BaseLocal, EstadoBase
from vulnipedia.cache import DIA, Cache
from vulnipedia.fuente_nvd import FuenteNvd
from vulnipedia.kev import URL_KEV, CatalogoKev
from vulnipedia.nvd import ClienteNvd, ErrorNvd
from vulnipedia.servicios import Servicios


class PruebasFuente(unittest.TestCase):
    def setUp(self) -> None:
        temporal = tempfile.TemporaryDirectory()
        self.addCleanup(temporal.cleanup)
        self.raiz = Path(temporal.name)
        self.local = Mock(spec=BaseLocal)
        self.local.lista = False
        self.cliente = Mock(spec=ClienteNvd)
        self.fuente = FuenteNvd(self.cliente, self.local)

    def test_auto_revisa_cada_consulta(self) -> None:
        self.assertIs(self.fuente.cve("id"), self.cliente.cve.return_value)
        self.local.lista = True
        self.assertIs(self.fuente.cve("id"), self.local.cve.return_value)
        self.assertTrue(self.fuente.usa_local)
        self.assertIs(self.fuente.con_modo("en_linea").cve("id"), self.cliente.cve.return_value)
        self.assertEqual(self.fuente.modo, "auto")

    def test_sin_conexion_no_recurre_a_api(self) -> None:
        fuente = self.fuente.con_modo("sin_conexion")
        with self.assertRaisesRegex(ErrorNvd, "vulnipedia actualizar"):
            fuente.cve("id")
        self.local.lista = True
        self.assertIs(fuente.buscar_productos("x"), self.local.buscar_productos.return_value)
        self.assertFalse(self.cliente.mock_calls)

    def test_base_danada_en_auto_usa_la_api_y_avisa(self) -> None:
        danada = BaseLocal(self.raiz / "danada.db")
        danada.ruta.write_bytes(b"esto no es SQLite" * 200)
        fuente = FuenteNvd(self.cliente, danada)
        self.assertFalse(fuente.usa_local)
        self.assertIs(fuente.cve("id"), self.cliente.cve.return_value)
        self.assertIn("dañada", fuente.aviso)
        self.assertIn("en línea", fuente.aviso)
        with self.assertRaisesRegex(ErrorNvd, "dañada"):
            fuente.con_modo("sin_conexion").cve("CVE-2018-7600")
        self.assertEqual(fuente.con_modo("en_linea").aviso, "")
        self.assertEqual(len(self.cliente.cve.mock_calls), 1)

    def test_aviso_de_base_caducada(self) -> None:
        ahora = datetime(2026, 12, 25, 12, tzinfo=timezone.utc)
        fuente = FuenteNvd(self.cliente, self.local, "auto", ahora=lambda: ahora)
        for actualizada, aviso in (("2026-12-20T10:00:00+00:00", ""),
                                   ("2026-12-17T10:00:00+00:00", "La base sin conexión es del 17/12/2026: actualízala.")):
            with self.subTest(actualizada=actualizada):
                self.local.estado.return_value = EstadoBase(True, "completa", 9, 3, 2, actualizada, 1)
                self.assertEqual(fuente.aviso, aviso)
                self.assertEqual(fuente.con_modo("sin_conexion").aviso, aviso)
        self.local.estado.return_value = EstadoBase(False, "vacia", 0, 0, 0, "", 0)
        self.assertEqual(fuente.aviso, "")
        self.assertEqual(FuenteNvd(self.cliente, None).aviso, "")

    def test_ajustes_y_clave(self) -> None:
        ruta = self.raiz / "ajustes.json"
        ruta.write_bytes(b'{"modo_nvd":"otro","actualizar_solo":"no","auditor":false}')
        self.assertEqual(leer(ruta), Ajustes())
        guardar(ruta, Ajustes(organizacion="Prueba", actualizar_solo=False))
        fuente = FuenteNvd(ClienteNvd(Cache(self.raiz), abrir_url=RedFalsa([])), self.local)
        servicios = Servicios(fuente, Mock(), Mock(), Mock())
        with patch("vulnipedia.servicios.ruta_ajustes", return_value=ruta):
            servicios.cambiar_modo("sin_conexion")
            servicios.cambiar_clave_api("ejemplo")
        self.assertTrue(servicios.nvd.tiene_clave)
        self.assertEqual(servicios.nvd.modo, "sin_conexion")
        self.assertIs(servicios.base_local, self.local)
        self.assertEqual(leer(ruta), Ajustes(clave_api_nvd="ejemplo", modo_nvd="sin_conexion",
                                             organizacion="Prueba", actualizar_solo=False))

    def test_kev_caducada(self) -> None:
        reloj = Reloj(datetime(2025, 1, 2, 12).timestamp())
        cache = Cache(self.raiz, reloj)
        cache.guardar(URL_KEV, cargar("kev.json"))
        reloj.ahora += 90 * DIA
        catalogo = CatalogoKev(cache, RedFalsa([OSError()]), intentos=1)
        catalogo.cargar()
        self.assertIn("CVE-2018-7600", catalogo.ids_explotados())
        self.assertEqual(catalogo.aviso, "Sin conexión: se usa la lista KEV descargada el 02/01/2025.")
        self.assertIsNone(cache.leer(URL_KEV, DIA))

    def test_osv_y_kev_en_modo_sin_conexion(self) -> None:
        red = RedFalsa([])
        cache = Cache(self.raiz)
        cache.guardar(URL_KEV, cargar("kev.json"))
        CatalogoKev(cache, red, sin_conexion=lambda: True).cargar(refrescar=True)
        parches = Backports(cache, red, sin_conexion=lambda: True)
        paquete = paquete_de_nmap("OpenSSH", "7.2p2 Ubuntu 4ubuntu2.10")
        self.assertIn("Sin conexión", parches.corregidos(paquete, ["CVE-2018-7600"])[1])
        self.assertFalse(red.peticiones)
