import unittest

from vulnipedia.cpe import Cpe
from vulnipedia.interpretar import (SUFIJO_RAMA, elegir_version, interpretar, limpiar, opciones_de_version,
                                    ramas_principales, separar_version, sugerencias)
from vulnipedia.modelos import Producto, Rama

DRUPAL = Producto(Cpe("a", "drupal", "drupal"), "Drupal", 780)
VERSIONES = [Cpe("a", "drupal", "drupal", v, u) for v, u in (
    ("7.57", "*"), ("7.58", "*"), ("8.4.5", "*"), ("8.5.0", "*"), ("8.5.0", "rc1"), ("8.5.1", "*"),
    ("8.6.0", "*"), ("10.1.0", "*"))]


class PruebasLimpiar(unittest.TestCase):
    def test_quita_el_producto_y_palabras_sobrantes(self):
        self.assertEqual(limpiar("Drupal 8", DRUPAL), "8")
        self.assertEqual(limpiar("drupal versión 8.5.0", DRUPAL), "8.5.0")
        self.assertEqual(limpiar("v8.5", DRUPAL), "8.5")
        self.assertEqual(limpiar(f"8.x{SUFIJO_RAMA}", DRUPAL), "8.x")
        self.assertEqual(limpiar("  ", DRUPAL), "")

    def test_nombre_pegado_a_la_version(self):
        self.assertEqual(limpiar("drupal8", DRUPAL), "8")
        self.assertEqual(limpiar("Drupal9.x", DRUPAL), "9.x")
        self.assertEqual(limpiar("DRUPAL8.5.0", DRUPAL), "8.5.0")
        self.assertEqual(limpiar("joomla8", DRUPAL), "joomla8")   # otro nombre no se quita


class PruebasInterpretar(unittest.TestCase):
    def test_drupal_8_es_la_rama(self):
        self.assertEqual(interpretar("Drupal 8", VERSIONES, DRUPAL), Rama(DRUPAL.cpe, "8"))
        self.assertEqual(interpretar("8", VERSIONES, DRUPAL), Rama(DRUPAL.cpe, "8"))
        self.assertEqual(interpretar("drupal8", VERSIONES, DRUPAL), Rama(DRUPAL.cpe, "8"))

    def test_rama_explicita(self):
        self.assertEqual(interpretar("8.x", VERSIONES, DRUPAL), Rama(DRUPAL.cpe, "8"))
        self.assertEqual(interpretar("8.5.*", VERSIONES, DRUPAL), Rama(DRUPAL.cpe, "8.5"))
        self.assertEqual(interpretar(f"8.x{SUFIJO_RAMA}", VERSIONES, DRUPAL), Rama(DRUPAL.cpe, "8"))

    def test_8_5_sin_entrada_propia_es_rama(self):
        self.assertEqual(interpretar("8.5", VERSIONES, DRUPAL), Rama(DRUPAL.cpe, "8.5"))

    def test_version_exacta(self):
        self.assertEqual(interpretar("8.5.0", VERSIONES, DRUPAL), VERSIONES[3])
        self.assertEqual(interpretar("Drupal 8.5.0", VERSIONES, DRUPAL), VERSIONES[3])
        self.assertEqual(interpretar("8.5.0-RC1", VERSIONES, DRUPAL), VERSIONES[4])
        self.assertEqual(interpretar("7.57", VERSIONES, DRUPAL), VERSIONES[0])

    def test_lo_que_no_existe(self):
        self.assertIsNone(interpretar("9.9.9", VERSIONES, DRUPAL))
        self.assertIsNone(interpretar("Drupal", VERSIONES, DRUPAL))
        self.assertIsNone(interpretar("", VERSIONES, DRUPAL))

    def test_rama_que_no_existe(self):
        self.assertIsNone(interpretar("9", VERSIONES, DRUPAL))

    def test_rama_tiene_limites(self):
        self.assertEqual((Rama(DRUPAL.cpe, "8").desde, Rama(DRUPAL.cpe, "8").hasta), ("8", "9"))
        self.assertEqual(Rama(DRUPAL.cpe, "8.5").hasta, "8.6")
        self.assertEqual(Rama(DRUPAL.cpe, "8.9").hasta, "8.10")
        self.assertEqual(Rama(DRUPAL.cpe, "8").texto, "8.x")


class PruebasSepararVersion(unittest.TestCase):
    def test_con_espacio_se_busca_todo(self):
        self.assertEqual(separar_version("drupal 8"), ("drupal 8", "8"))
        self.assertEqual(separar_version("Drupal 8.5.0"), ("Drupal 8.5.0", "8.5.0"))
        self.assertEqual(separar_version("apache tomcat 9.x"), ("apache tomcat 9.x", "9.x"))
        self.assertEqual(separar_version("drupal v8"), ("drupal v8", "8"))
        self.assertEqual(separar_version("drupal 8.5.0-rc1"), ("drupal 8.5.0-rc1", "8.5.0-rc1"))

    def test_pegado_se_busca_solo_el_nombre(self):
        self.assertEqual(separar_version("drupal8"), ("drupal", "8"))
        self.assertEqual(separar_version("php7.4"), ("php", "7.4"))

    def test_sin_version(self):
        for texto in ("drupal", "log4j", "apache http server", "  drupal  ", "x8"):
            with self.subTest(texto=texto):
                self.assertEqual(separar_version(texto), (texto.strip(), ""))


class PruebasLista(unittest.TestCase):
    def test_ramas_principales(self):
        self.assertEqual(ramas_principales(VERSIONES), ["10", "8", "7"])

    def test_opciones_con_ramas_arriba(self):
        opciones = opciones_de_version(VERSIONES, "")
        self.assertEqual(opciones[:3], [f"10.x{SUFIJO_RAMA}", f"8.x{SUFIJO_RAMA}", f"7.x{SUFIJO_RAMA}"])
        self.assertEqual(opciones[3], "10.1.0")
        self.assertEqual(opciones[-1], "7.57")

    def test_opciones_filtradas(self):
        self.assertEqual(opciones_de_version(VERSIONES, "Drupal 8.5", DRUPAL), ["8.5.1", "8.5.0", "8.5.0 rc1"])
        self.assertIn(f"8.x{SUFIJO_RAMA}", opciones_de_version(VERSIONES, "8", DRUPAL))

    def test_sugerencias(self):
        self.assertIn("8.5.1", sugerencias("8.5.9", VERSIONES))
        self.assertEqual(sugerencias("9.1", VERSIONES)[:1], ["10.x"])

    def test_elegir_version(self):
        self.assertEqual(elegir_version("8.5", VERSIONES), VERSIONES[3])
        self.assertIsNone(elegir_version("9.0", VERSIONES))


if __name__ == "__main__":
    unittest.main()
