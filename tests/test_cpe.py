import unittest

from vulnipedia.cpe import Cpe, desde_uri, partir, producto_de_texto


class PruebasCpe(unittest.TestCase):
    def test_desde_uri_con_y_sin_version(self):
        self.assertEqual(desde_uri("cpe:/a:openbsd:openssh:7.2p2"), Cpe("a", "openbsd", "openssh", "7.2p2"))
        self.assertEqual(desde_uri("cpe:/a:mysql:mysql"), Cpe("a", "mysql", "mysql", "*"))
        self.assertEqual(desde_uri("cpe:/o:linux:linux_kernel:"), Cpe("o", "linux", "linux_kernel"))

    def test_desde_uri_decodifica_despues_de_separar(self):
        self.assertEqual(desde_uri("cpe:/a:pe%C3%B1a:uno%3Ados:1%2E0:p2::es"),
                         Cpe("a", "peña", "uno:dos", "1.0", "p2"))

    def test_desde_uri_descarta_otros_formatos(self):
        for uri in (None, "", "texto", "cpe:2.3:a:x:y", "cpe:/z:x:y", "cpe:/a:x", "cpe:/a::y"):
            with self.subTest(uri=uri):
                self.assertIsNone(desde_uri(uri))

    def test_partir_nombre_completo(self):
        cpe = partir("cpe:2.3:a:drupal:drupal:8.5.0:rc1:*:*:*:*:*:*")
        self.assertEqual(cpe, Cpe("a", "drupal", "drupal", "8.5.0", "rc1"))
        self.assertEqual(cpe.clave_producto, "a:drupal:drupal")

    def test_partir_respeta_dos_puntos_escapados(self):
        cpe = partir(r"cpe:2.3:a:fabricante:prod\:uno:1.0:*:*:*:*:*:*:*")
        self.assertEqual(cpe.producto, r"prod\:uno")
        self.assertEqual(cpe.version, "1.0")

    def test_partir_rechaza_lo_que_no_es_cpe(self):
        for texto in ("", "drupal", "cpe:2.2:a:x:y", "cpe:2.3:z:x:y:1", None):
            with self.subTest(texto=texto):
                self.assertIsNone(partir(texto))

    def test_nombre_tiene_13_campos(self):
        nombre = Cpe("a", "drupal", "drupal", "8.5.0").nombre()
        self.assertEqual(nombre, "cpe:2.3:a:drupal:drupal:8.5.0:*:*:*:*:*:*:*")
        self.assertEqual(len(nombre.split(":")), 13)

    def test_producto_de_texto(self):
        self.assertEqual(producto_de_texto("Drupal:Drupal"), Cpe("a", "drupal", "drupal"))
        self.assertEqual(producto_de_texto("o:linux:linux_kernel"), Cpe("o", "linux", "linux_kernel"))
        self.assertIsNone(producto_de_texto("drupal"))
        self.assertIsNone(producto_de_texto("a:b:c:d"))
        self.assertIsNone(producto_de_texto("drupal:dru pal"))


if __name__ == "__main__":
    unittest.main()
