import hashlib
import io
import json
import unittest
from unittest.mock import patch

from vulnipedia import lector_json
from vulnipedia.lector_json import DemasiadoGrande, Tramo, Verificador, elementos_de_lista, lineas_acotadas


class _Contador(io.StringIO):
    def __init__(self, texto: str) -> None:
        super().__init__(texto)
        self.lecturas = 0

    def read(self, cantidad: int = -1) -> str:
        self.lecturas += 1
        return super().read(cantidad)


class PruebasLector(unittest.TestCase):
    def test_lista_vacia(self) -> None:
        self.assertEqual(list(elementos_de_lista(io.StringIO('{"lista": []}'), "lista", 1)), [])

    def test_objetos_partidos(self) -> None:
        lista = [{"texto": 'ñ ] { " \\ か', "otra": [{"x": True}]}, {"b": 2}]
        datos = {"n": 123.45, "cabecera": {"lista": []}, "lista": lista, "fin": None}
        for trozo in (1, 2, 7, 23, 1000):
            flujo = io.StringIO(json.dumps(datos, ensure_ascii=False))
            self.assertEqual(list(elementos_de_lista(flujo, "lista", trozo)), lista)

    def test_no_lee_todo_para_entregar_el_primero(self) -> None:
        flujo = io.StringIO('{"lista":[{},' + '{"dato":1},' * 1000 + '{}]}')
        lector = elementos_de_lista(flujo, "lista", 7)
        self.assertEqual(next(lector), {})
        self.assertLess(flujo.tell(), 30)
        self.assertEqual(sum(1 for _ in lector), 1001)

    def test_formato_incorrecto(self) -> None:
        for roto in ("", "{}", '{"lista":3}', '{"lista":[{}', '{"lista":[{}]', '{"lista":[{"a":"x',
                     '{"lista":[{},]}', '{"lista":[{}{}]}', '{"lista":[null]}', '{"lista":[]}x',
                     '{"lista":[],"x":}', '{"lista":[],"lista":[]}'):
            with self.subTest(roto=roto), self.assertRaises(ValueError):
                list(elementos_de_lista(io.StringIO(roto), "lista", 7))


class PruebasTopes(unittest.TestCase):
    def test_elemento_demasiado_grande(self) -> None:
        texto = json.dumps({"lista": [{"a": "x" * 5000}, {}]})
        with patch.object(lector_json, "MAX_ELEMENTO", 1000), self.assertRaisesRegex(ValueError, "grande"):
            list(elementos_de_lista(io.StringIO(texto), "lista", 7))
        self.assertEqual(len(list(elementos_de_lista(io.StringIO(texto), "lista", 7))), 2)

    def test_el_bufer_crece_de_forma_geometrica(self) -> None:
        flujo = _Contador(json.dumps({"lista": [{"a": "x" * 200_000}]}))
        self.assertEqual(len(list(elementos_de_lista(flujo, "lista", 7))), 1)
        self.assertLess(flujo.lecturas, 60)          # con trozos fijos de 7 serían unas 28 000

    def test_anidamiento_profundo_da_value_error(self) -> None:
        texto = '{"lista": [{"a": ' + "[" * 200_000 + "]" * 200_000 + "}]}"
        with self.assertRaises(ValueError):
            list(elementos_de_lista(io.StringIO(texto), "lista"))

    def test_clave_con_espacios_y_cabecera(self) -> None:
        cabecera = {}
        texto = '{ "format" : "NVD_CVE" , "n": 2, "obj": {"x": 1}, "lista" : [ {"a": 1} ] , "version":"2.0" }'
        self.assertEqual(list(elementos_de_lista(io.StringIO(texto), "lista", 3, cabecera=cabecera)), [{"a": 1}])
        self.assertEqual(cabecera, {"format": "NVD_CVE", "n": 2, "version": "2.0"})

    def test_lineas_acotadas(self) -> None:
        self.assertEqual(list(lineas_acotadas(io.StringIO("a\nb\n"), 2, 5)), ["a\n", "b\n"])
        for texto, lineas, largo in (("a\nb\nc\n", 2, 5), ("abcdefgh\n", 5, 4)):
            with self.subTest(texto=texto), self.assertRaises(DemasiadoGrande):
                list(lineas_acotadas(io.StringIO(texto), lineas, largo))

    def test_verificador_y_tramos(self) -> None:
        datos = b"hola mundo"
        verificador = Verificador(io.BytesIO(datos), len(datos))
        self.assertEqual(io.BufferedReader(verificador).read(), datos)
        self.assertTrue(verificador.coincide(len(datos), hashlib.sha256(datos).hexdigest().upper()))
        with self.assertRaises(DemasiadoGrande):
            io.BufferedReader(Verificador(io.BytesIO(datos), 3)).read()
        comun = Verificador(io.BytesIO(), 100)
        for trozo in (b"uno", b"dos"):
            with io.BufferedReader(Tramo(comun, io.BytesIO(trozo))) as lector:
                self.assertEqual(lector.read(), trozo)
        self.assertTrue(comun.coincide(6, hashlib.sha256(b"unodos").hexdigest()))
