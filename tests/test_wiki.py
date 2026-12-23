import json
import unittest

from ayuda import DATOS
from vulnipedia.wiki import Wiki, numero_cwe, url_mitre

CLAVES = {"id", "nombre", "nombre_en", "resumen", "que_es", "como_reconocerlo", "ejemplo",
          "como_arreglarlo", "owasp", "relacionados"}


class PruebasWiki(unittest.TestCase):
    def setUp(self):
        self.wiki = Wiki.cargar(DATOS / "cwe_prueba.json")

    def test_carga(self):
        self.assertEqual(len(self.wiki), 3)
        self.assertEqual([e.id for e in self.wiki.todas()], ["CWE-20", "CWE-79", "CWE-89"])

    def test_entrada_y_nombre(self):
        self.assertEqual(self.wiki.entrada("cwe-89").nombre, "Inyección SQL")
        self.assertEqual(self.wiki.nombre("CWE-89"), "Inyección SQL")
        self.assertIsNone(self.wiki.entrada("CWE-1"))
        self.assertEqual(self.wiki.nombre("CWE-1"), "")

    def test_buscar(self):
        self.assertEqual([e.id for e in self.wiki.buscar("inyeccion")], ["CWE-89"])     # sin tilde
        self.assertEqual([e.id for e in self.wiki.buscar("SCRIPTING")], ["CWE-79"])     # en inglés
        self.assertEqual([e.id for e in self.wiki.buscar("89")], ["CWE-89"])
        self.assertEqual([e.id for e in self.wiki.buscar("CWE-20")], ["CWE-20"])
        self.assertEqual(len(self.wiki.buscar("")), 3)

    def test_sin_archivo_la_wiki_esta_vacia(self):
        self.assertEqual(len(Wiki.cargar(DATOS / "no-existe.json")), 0)

    def test_mitre(self):
        self.assertEqual(numero_cwe("CWE-89"), 89)
        self.assertEqual(numero_cwe("NVD-CWE-Other"), 0)
        self.assertEqual(url_mitre("CWE-89"), "https://cwe.mitre.org/data/definitions/89.html")


class PruebasWikiDelPaquete(unittest.TestCase):
    """La wiki que va dentro del paquete: bien formada y sin tildes rotas."""

    def test_formato(self):
        wiki = Wiki.cargar()
        if not len(wiki):
            self.skipTest("Todavía no hay datos/cwe.json")
        from importlib import resources
        datos = json.loads(resources.files("vulnipedia").joinpath("datos/cwe.json").read_text(encoding="utf-8"))
        ids = [d["id"] for d in datos]
        self.assertEqual(len(ids), len(set(ids)))
        for d in datos:
            with self.subTest(cwe=d.get("id")):
                self.assertEqual(set(d), CLAVES)
                self.assertNotIn("?", d["nombre"])
                self.assertTrue(all(r.startswith("CWE-") for r in d["relacionados"]))


if __name__ == "__main__":
    unittest.main()
