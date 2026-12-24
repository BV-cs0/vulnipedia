import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from vulnipedia.revisiones import Revision, Revisiones, marca


class PruebasRevisiones(unittest.TestCase):
    def setUp(self) -> None:
        temporal = tempfile.TemporaryDirectory()
        self.addCleanup(temporal.cleanup)
        self.ruta = Path(temporal.name) / "revisiones.db"
        self.revisiones = Revisiones(self.ruta, lambda: datetime(2026, 1, 2, 3, 4, 5, 123))
        self.clave = ("uno", 443, "tcp", "CVE-2025-1234")

    def test_guardar_y_obtener(self) -> None:
        nota = "Primera línea\n\tSegunda"
        esperada = Revision(*self.clave, "Revisado", nota, "2026-01-02T03:04:05")
        self.assertEqual(self.revisiones.guardar(*self.clave, "Revisado", nota), esperada)
        self.assertEqual(Revisiones(self.ruta).obtener(*self.clave), esperada)

    def test_actualizar_estado(self) -> None:
        self.revisiones.guardar(*self.clave, "Revisado", "")
        self.revisiones.guardar(*self.clave, "Confirmado", "Verificado")
        esperada = Revision(*self.clave, "Confirmado", "Verificado", "2026-01-02T03:04:05")
        self.assertEqual(self.revisiones.obtener(*self.clave), esperada)

    def test_vaciar_borra_la_fila(self) -> None:
        self.assertIsNotNone(self.revisiones.guardar(*self.clave, "", "Pendiente"))
        self.assertIsNone(self.revisiones.guardar(*self.clave, "", ""))
        self.assertIsNone(self.revisiones.obtener(*self.clave))

    def test_datos_invalidos(self) -> None:
        datos = dict(zip(("host", "puerto", "protocolo", "cve"), self.clave))
        datos.update(estado="Revisado", nota="")
        for campo, valor in [
            ("estado", "Raro"), ("cve", "CVE-2025-1234x"), ("nota", "a" * 2001),
            ("nota", "a\x00b"), ("nota", "\x85"), ("puerto", -1), ("puerto", 65536),
            ("host", ""), ("host", "a" * 256), ("protocolo", "a" * 41),
        ]:
            with self.subTest(campo=campo, valor=valor), self.assertRaises(ValueError):
                self.revisiones.guardar(**{**datos, campo: valor})

    def test_de_equipos(self) -> None:
        segunda = ("dos", *self.clave[1:])
        primera = self.revisiones.guardar(*self.clave, "Confirmado", "")
        otra = self.revisiones.guardar(*segunda, "Falso positivo", "")
        self.revisiones.guardar("ajeno", *self.clave[1:], "Revisado", "")
        esperadas = {self.clave: primera, segunda: otra}
        self.assertEqual(self.revisiones.de_equipos(["uno", "dos"]), esperadas)
        self.assertEqual(self.revisiones.de_equipos([]), {})
        equipos = ["uno", *(str(i) for i in range(499)), "dos"]
        self.assertEqual(self.revisiones.de_equipos(iter(equipos)), esperadas)

    def test_host_literal(self) -> None:
        host = "equipo'); DROP TABLE revisiones; --"
        clave = (host, *self.clave[1:])
        guardada = self.revisiones.guardar(*clave, "Revisado", "")
        self.assertEqual(self.revisiones.de_equipos([host]), {clave: guardada})

    def test_borrar_solo_un_protocolo(self) -> None:
        otra = ("uno", 443, "udp", self.clave[3])
        self.revisiones.guardar(*self.clave, "Confirmado", "")
        guardada = self.revisiones.guardar(*otra, "Revisado", "")
        self.assertTrue(self.revisiones.borrar(*self.clave))
        self.assertFalse(self.revisiones.borrar(*self.clave))
        self.assertEqual(self.revisiones.obtener(*otra), guardada)

    def test_marcas(self) -> None:
        estados = ("", "Revisado", "Confirmado", "Falso positivo", "Otro")
        self.assertEqual(list(map(marca, estados)), ["", "✓", "!", "✗", ""])
