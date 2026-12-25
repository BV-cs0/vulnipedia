import json
import sqlite3
import zlib
from unittest.mock import Mock

from ayuda import cargar
from test_descarga_local import DRUPAL, EntornoLocal
from vulnipedia.base_local import BaseLocal, guardar_cve, mensaje_sqlite
from vulnipedia.bloqueo import bloqueo
from vulnipedia.cache import Cache
from vulnipedia.cpe import Cpe
from vulnipedia.epss import Epss, FuenteEpss
from vulnipedia.modelos import Rama, cve_de_json
from vulnipedia.nvd import ErrorNvd


class PruebasBase(EntornoLocal):
    def setUp(self) -> None:
        super().setUp()
        self.actualizar()

    def test_productos_y_versiones(self) -> None:
        self.assertEqual(self.base.estado().productos, 3)
        for texto in ("Drupal", "DRUPAL 8", "drupal8"):
            resultado = self.base.buscar_productos(texto)
            self.assertEqual(len(resultado.productos), 1)
            producto = resultado.productos[0]
            self.assertEqual((producto.titulo, producto.entradas), ("Drupal", 2))
            self.assertEqual([v.version for v in self.base.versiones(producto.cpe)], ["8.4.9", "8.5.0"])
        self.assertEqual(self.base.buscar_productos("apache server").productos[0].cpe.producto, "http_server")
        self.assertFalse(self.base.buscar_productos("%").productos)

    def test_versiones_y_rama(self) -> None:
        for cpe, identificador in ((DRUPAL, "CVE-2018-7600"),
                                   (Cpe("a", "apache", "http_server", "2.4.49"), "CVE-2021-41773"),
                                   (Cpe("a", "openssl", "openssl", "1.0.1f"), "CVE-2014-0160")):
            with self.subTest(cpe=cpe):
                self.assertIn(identificador, [c.id for c in self.base.cves_de_version(cpe)])
        corregida = Cpe("a", "openssl", "openssl", "1.0.1g")
        self.assertNotIn("CVE-2014-0160", [c.id for c in self.base.cves_de_version(corregida)])
        rama = Rama(Cpe("a", "drupal", "drupal"), "8")
        self.assertEqual([c.id for c in self.base.cves_de_rama(rama)].count("CVE-2018-7600"), 1)

    def test_criterios_explicitos_y_comodines(self) -> None:
        producto = Cpe("a", "ejemplo", "producto", "1.0", "rc1")
        with self.base.escritura() as db:
            for numero, version, revision, vulnerable in ((1, "1", "RC1", True), (2, "1", "-", True),
                                                         (3, "*", "*", True), (4, "1", "*", False)):
                criterio = Cpe("a", "ejemplo", "producto", version, revision)
                datos = {"criteria": criterio.nombre(), "vulnerable": vulnerable}
                guardar_cve(db, {"id": f"CVE-2020-{numero:04}",
                                 "configurations": [{"nodes": [{"cpeMatch": [datos, datos]}]}]})
        self.assertEqual([c.id for c in self.base.cves_de_version(producto)], ["CVE-2020-0001", "CVE-2020-0003"])

    def test_recorte_y_validacion(self) -> None:
        original = next(e["cve"] for e in cargar("local/2018.json")["vulnerabilities"]
                        if e["cve"]["id"] == "CVE-2018-7600")
        self.assertEqual(self.base.cve(" cve-2018-7600 "), cve_de_json(original))
        with self.assertRaisesRegex(ErrorNvd, "identificador"):
            self.base.cve("hola")

    def test_puntuaciones_sin_red(self) -> None:
        red = Mock(side_effect=AssertionError("Se intentó conectar"))
        fuente = FuenteEpss(Cache(self.raiz), red, base=self.base, usar_local=lambda: True)
        datos, aviso = fuente.puntuaciones(["cve-2018-7600", "CVE-2000-9999"])
        self.assertEqual(datos, {"CVE-2018-7600": Epss(0.87, 0.98, "2026-12-25")})
        self.assertEqual(aviso, "")
        red.assert_not_called()

    def test_borrar(self) -> None:
        self.base.borrar()
        self.assertFalse(self.base.lista)
        self.assertFalse(self.base.estado().existe)
        # Solo queda el fichero del bloqueo: borrarlo permitiría dos dueños a la vez.
        self.assertEqual([p.name for p in self.raiz.glob("base.db*")], ["base.db.lock"])

    def test_no_borra_mientras_se_actualiza(self) -> None:
        with bloqueo(self.base.ruta):
            with self.assertRaisesRegex(ErrorNvd, "Espera a que termine"):
                self.base.borrar()
        self.assertTrue(self.base.lista)

    def test_base_danada_avisa_y_se_puede_borrar(self) -> None:
        self.base.ruta.write_bytes(b"esto no es una base de SQLite" * 100)
        for consulta in (lambda: self.base.lista, self.base.estado, lambda: self.base.cve("CVE-2018-7600")):
            with self.assertRaisesRegex(ErrorNvd, "dañada"):
                consulta()
        self.base.borrar()
        self.assertFalse(self.base.estado().existe)

    def test_mensajes_de_sqlite(self) -> None:
        self.assertIn("espacio", mensaje_sqlite(sqlite3.OperationalError("database or disk is full")))
        self.assertIn("dañada", mensaje_sqlite(sqlite3.DatabaseError("database disk image is malformed")))
        self.assertIn("dañada", mensaje_sqlite(sqlite3.DatabaseError("file is not a database")))
        self.assertIn("ocupada", mensaje_sqlite(sqlite3.OperationalError("database is locked")))

    def test_una_version_no_oculta_el_producto(self) -> None:
        with self.base.escritura() as db:
            db.execute("INSERT INTO productos VALUES ('a:acme:drupal_8_theme','Drupal 8 Theme',1)")
        for texto in ("drupal 8", "drupal8", "Drupal 8.5"):
            with self.subTest(texto=texto):
                claves = [p.cpe.clave_producto for p in self.base.buscar_productos(texto).productos]
                self.assertEqual(claves[0], "a:drupal:drupal")
                self.assertIn("a:acme:drupal_8_theme", claves)

    def test_topes_de_busqueda(self) -> None:
        for texto in ("x" * 201, "a b c d e f g h i"):
            with self.subTest(texto=texto), self.assertRaisesRegex(ErrorNvd, "Acorta"):
                self.base.buscar_productos(texto)
        self.assertEqual(self.base.buscar_productos("a b c d e f g h").productos, ())

    def test_limpia_lo_ajeno_al_importar(self) -> None:
        sucio = "\u0007\u200b\ud800"
        cve = {"id": "CVE-2020-0009", "lastModified": "2026-01-01T00:00:00.000",
               "weaknesses": [{"source": "x", "type": "Primary",
                               "description": [{"lang": "en", "value": "CWE-79" + sucio}]}],
               "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
                   "baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N" + sucio}}]},
               "configurations": [{"nodes": [{"cpeMatch": [
                   {"criteria": "cpe:2.3:a:ejemplo:limpio:1.0:*:*:*:*:*:*:*" + sucio, "vulnerable": True}]}]}]}
        with self.base.escritura() as db:
            guardar_cve(db, cve)
            datos = zlib.decompress(db.execute("SELECT datos FROM cves WHERE id='CVE-2020-0009'").fetchone()[0])
        texto = json.loads(datos)
        self.assertNotRegex(json.dumps(texto, ensure_ascii=False), "[\\x07\\u200b]|\\\\u")
        guardado = self.base.cve("CVE-2020-0009")
        self.assertEqual(guardado.cwes, ("CWE-79",))
        self.assertEqual(guardado.vector, "CVSS:3.1/AV:N")
        self.assertEqual([c.id for c in self.base.cves_de_version(Cpe("a", "ejemplo", "limpio", "1.0"))],
                         ["CVE-2020-0009"])

    def test_solo_aplica_cambios_iguales_o_posteriores(self) -> None:
        def version(fecha: str, estado: str = "Analyzed", texto: str = "") -> dict:
            return {"id": "CVE-2020-0010", "lastModified": fecha, "vulnStatus": estado,
                    "descriptions": [{"lang": "en", "value": texto or fecha}]}

        with self.base.escritura() as db:
            self.assertEqual(guardar_cve(db, version("2026-02-01T00:00:00.000")), (1, 0))
            self.assertEqual(guardar_cve(db, version("2026-01-01T00:00:00.000")), (0, 0))
            self.assertEqual(guardar_cve(db, version("2026-02-01T00:00:00.000", texto="igual")), (0, 0))
            self.assertEqual(guardar_cve(db, version("2026-03-01T00:00:00.000", "Rejected")), (0, 1))
            self.assertEqual(guardar_cve(db, version("2026-02-15T00:00:00.000")), (0, 0))    # no resucita
        self.assertIsNone(self.base.cve("CVE-2020-0010"))
        with self.base.escritura() as db:
            self.assertEqual(guardar_cve(db, version("2026-04-01T00:00:00.000")), (1, 0))
            self.assertFalse(db.execute("SELECT 1 FROM rechazados WHERE id='CVE-2020-0010'").fetchone())
        self.assertEqual(self.base.cve("CVE-2020-0010").descripcion, "2026-04-01T00:00:00.000")

    def test_fichero_vacio_es_base_sin_descargar(self) -> None:
        vacia = BaseLocal(self.raiz / "vacia.db")
        vacia.ruta.write_bytes(b"")
        self.assertFalse(vacia.lista)
        self.assertFalse(vacia.estado().existe)
