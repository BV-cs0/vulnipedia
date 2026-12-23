import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from vulnipedia.hallazgos import Hallazgos, exportar_markdown


class PruebasHallazgos(unittest.TestCase):
    def setUp(self):
        self.carpeta = tempfile.TemporaryDirectory()
        self.addCleanup(self.carpeta.cleanup)
        self.momento = datetime(2026, 12, 23, 10, 0, 0)
        self.db = Hallazgos(Path(self.carpeta.name) / "sub" / "h.db", lambda: self.momento)

    def test_crear_y_obtener(self):
        h = self.db.crear(objetivo="10.10.10.5", producto="Drupal", version="8.5.0", cve="CVE-2018-7600")
        self.assertEqual(h.estado, "Por confirmar")
        self.assertEqual(h.creado, "2026-12-23T10:00:00")
        self.assertEqual(self.db.obtener(h.id), h)

    def test_listar_recientes_primero_y_filtrar(self):
        self.db.crear(objetivo="viejo")
        self.momento = datetime(2026, 12, 24)
        self.db.crear(objetivo="nuevo", cve="CVE-2019-6340")
        self.assertEqual([h.objetivo for h in self.db.listar()], ["nuevo", "viejo"])
        self.assertEqual([h.objetivo for h in self.db.listar("6340")], ["nuevo"])

    def test_inyeccion_sql_imposible(self):
        self.db.crear(objetivo="a")
        malicioso = "x' OR '1'='1"
        self.assertEqual(self.db.listar(malicioso), [])
        h = self.db.crear(objetivo="'); DROP TABLE hallazgos; --")
        self.assertEqual(self.db.obtener(h.id).objetivo, "'); DROP TABLE hallazgos; --")
        self.assertEqual(len(self.db.listar()), 2)
        with self.assertRaises(ValueError):
            self.db.actualizar(h.id, {"objetivo = 'x', notas": "y"})

    def test_actualizar_y_borrar(self):
        h = self.db.crear(objetivo="a")
        cambiado = self.db.actualizar(h.id, {"estado": "Reportado", "notas": " nota "})
        self.assertEqual((cambiado.estado, cambiado.notas), ("Reportado", "nota"))
        with self.assertRaises(ValueError):
            self.db.actualizar(h.id, {"estado": "Inventado"})
        self.assertTrue(self.db.borrar(h.id))
        self.assertFalse(self.db.borrar(h.id))
        self.assertIsNone(self.db.obtener(h.id))

    def test_reabrir_la_base_conserva_los_datos(self):
        self.db.crear(objetivo="a")
        otra = Hallazgos(self.db.ruta)
        self.assertEqual(len(otra.listar()), 1)

    def test_exportar_markdown(self):
        h = self.db.crear(objetivo="máquina | CTF", producto="Drupal", version="8.5.0", cve="CVE-2018-7600",
                          cwe="CWE-20", gravedad="Crítica", notas="RCE sin autenticación.")
        texto = exportar_markdown([h], lambda c: "Validación de entrada incorrecta" if c == "CWE-20" else "")
        self.assertIn("## CVE-2018-7600 en máquina | CTF", texto)
        self.assertIn("| CWE | CWE-20 (Validación de entrada incorrecta) |", texto)
        self.assertIn("| Fecha | 2026-12-23 |", texto)
        self.assertIn("RCE sin autenticación.", texto)
        self.assertTrue(texto.endswith("\n"))

    def test_exportar_celdas_vacias_y_barras(self):
        h = self.db.crear(objetivo="a", producto="x|y")
        texto = exportar_markdown([h])
        self.assertIn("| Producto | x\\|y |", texto)
        self.assertIn("| CVE | — |", texto)
        self.assertIn("## Hallazgo en a", texto)


if __name__ == "__main__":
    unittest.main()
