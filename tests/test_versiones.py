import unittest

from vulnipedia.versiones import comparar, en_rango, texto_rango


class PruebasComparar(unittest.TestCase):
    def test_ceros_finales_no_cuentan(self):
        self.assertEqual(comparar("8.5", "8.5.0"), 0)
        self.assertEqual(comparar("8", "8.0.0"), 0)

    def test_numeros_se_comparan_como_numeros(self):
        self.assertEqual(comparar("8.10", "8.9"), 1)
        self.assertEqual(comparar("7.57", "7.58"), -1)

    def test_prelanzamientos_van_antes_de_la_final(self):
        self.assertEqual(comparar("8.5.0-rc1", "8.5.0"), -1)
        self.assertEqual(comparar("8.5.0-beta1", "8.5.0-rc1"), -1)
        self.assertEqual(comparar("8.5.0-alpha1", "8.5.0-beta1"), -1)
        self.assertEqual(comparar("1.0-dev", "1.0-alpha"), -1)

    def test_letras_de_parche_van_despues(self):
        # OpenSSL: 1.0.1 < 1.0.1a < 1.0.1b < 1.0.1g. Si «a» fuera alpha, Heartbleed quedaría oculto.
        self.assertEqual(comparar("1.0.1", "1.0.1a"), -1)
        self.assertEqual(comparar("1.0.1a", "1.0.1b"), -1)
        self.assertEqual(comparar("1.0.1b", "1.0.1g"), -1)
        self.assertTrue(en_rango("1.0.1a", desde_incluida="1.0.1", hasta_excluida="1.0.1g"))
        self.assertFalse(en_rango("1.0.1g", desde_incluida="1.0.1", hasta_excluida="1.0.1g"))

    def test_a_y_b_con_numero_son_alpha_y_beta(self):
        self.assertEqual(comparar("2.0a1", "2.0"), -1)
        self.assertEqual(comparar("2.0a1", "2.0b1"), -1)
        self.assertEqual(comparar("2.0b2", "2.0rc1"), -1)

    def test_parches_de_openssh(self):
        self.assertEqual(comparar("9.8p1", "9.8"), 1)
        self.assertEqual(comparar("9.7p1", "9.8p1"), -1)

    def test_etiqueta_desconocida_va_despues_de_la_final(self):
        self.assertEqual(comparar("2.0 SP1", "2.0"), 1)

    def test_versiones_raras_no_lanzan_excepcion(self):
        for a, b in (("7.x-1.0", "7.0"), ("", "1.0"), ("*", "-"), ("2.0 SP1", "2.0.1"), ("abc", "1")):
            with self.subTest(a=a, b=b):
                self.assertIn(comparar(a, b), (-1, 0, 1))
                self.assertEqual(comparar(a, b), -comparar(b, a))

    def test_mayusculas_iguales(self):
        self.assertEqual(comparar("1.0RC1", "1.0rc1"), 0)


class PruebasRango(unittest.TestCase):
    def test_sin_limites(self):
        self.assertTrue(en_rango("1.0"))

    def test_desde_incluida(self):
        self.assertTrue(en_rango("8.5.0", desde_incluida="8.5.0"))
        self.assertFalse(en_rango("8.4.9", desde_incluida="8.5.0"))

    def test_desde_excluida(self):
        self.assertFalse(en_rango("8.5.0", desde_excluida="8.5.0"))
        self.assertTrue(en_rango("8.5.1", desde_excluida="8.5.0"))

    def test_hasta_incluida(self):
        self.assertTrue(en_rango("7.57", hasta_incluida="7.57"))
        self.assertFalse(en_rango("7.58", hasta_incluida="7.57"))

    def test_hasta_excluida(self):
        self.assertTrue(en_rango("8.5.0", hasta_excluida="8.5.1"))
        self.assertFalse(en_rango("8.5.1", hasta_excluida="8.5.1"))

    def test_rango_completo(self):
        self.assertTrue(en_rango("8.5.0", "8.5.0", None, None, "8.5.1"))
        self.assertFalse(en_rango("8.6.0", "8.5.0", None, None, "8.5.1"))

    def test_texto_rango(self):
        self.assertEqual(texto_rango("8.5.0", None, None, "8.5.1"), "8.5.0 ≤ v < 8.5.1")
        self.assertEqual(texto_rango(None, None, "7.57", None), "v ≤ 7.57")
        self.assertEqual(texto_rango(None, "1.0", None, None), "1.0 < v")
        self.assertEqual(texto_rango(), "todas las versiones")


if __name__ == "__main__":
    unittest.main()
