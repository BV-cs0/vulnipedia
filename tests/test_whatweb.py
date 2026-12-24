"""WhatWeb: objetivos, opciones, lectura de su JSON y cómo se cuelga del informe de nmap."""
import sys
import tempfile
import unittest
from pathlib import Path

from ayuda import DATOS
from vulnipedia import inventario, whatweb
from vulnipedia.analisis import SIN_VERSION, Analizador
from vulnipedia.nmap import Escaneo, escaneos_guardados, nombre_de_escaneo
from vulnipedia.nmap_xml import leer_archivo
from vulnipedia.riesgo import evaluar

JSON = DATOS / "whatweb.json"
XML = DATOS / "nmap_dos_hosts.xml"
FALSO = [sys.executable, str(DATOS / "whatweb_falso.py")]


class PruebasObjetivosYOpciones(unittest.TestCase):
    def test_urls_validas(self):
        self.assertEqual(whatweb.validar_urls("http://10.0.2.5, https://web.htb:8443/app/"),
                         ("http://10.0.2.5", "https://web.htb:8443/app/"))
        self.assertTrue(whatweb.es_url("http://x"))
        self.assertFalse(whatweb.es_url("10.0.2.5"))

    def test_urls_que_no_valen(self):
        for mala in ("ftp://10.0.2.5", "http://", "http://user:clave@web.htb", "http://web.htb:99999",
                     "http://web.htb/a b", "http://web.htb/?q=1", "http://-x.htb", "http://wéb.htb",
                     "javascript:alert(1)", "http://web.htb/#x", "http://web.htb/`id`"):
            with self.subTest(mala=mala), self.assertRaises(ValueError):
                whatweb.validar_urls(mala)
        with self.assertRaises(ValueError):
            whatweb.validar_urls(" ".join(f"http://10.0.0.{i}" for i in range(65)))

    def test_opciones(self):
        self.assertEqual(whatweb.leer_opciones('-a 3 --user-agent "Mozilla 5" -v'),
                         ["-a", "3", "--user-agent", "Mozilla 5", "-v"])
        self.assertEqual(whatweb.leer_opciones("-a3"), ["-a3"])
        self.assertEqual(whatweb.leer_opciones("-p +WordPress,-Title --plugins=Apache"),
                         ["-p", "+WordPress,-Title", "--plugins=Apache"])
        for mala in ("--log-json=x", "--log-brief x", "--lo x", "-i lista", "--input-file=l", "--url-prefix x",
                     "--custom-plugin x", "-h", "--help", "--list-plugins", "http://otra.web", "-v otra.web",
                     "--", "-a", "-vq", "--dork wordpress", "--cu=x.rb", "--c x", "--do x", "--li",
                     "-p +/tmp/x.rb", "-p", "--plugins=../x", "--plu=+a/b", "-p WordPress;id"):
            with self.subTest(mala=mala), self.assertRaises(ValueError):
                whatweb.leer_opciones(mala)

    def test_orden_pone_un_nivel_suave_por_defecto(self):
        orden = whatweb.construir_orden(["whatweb"], ["http://a.htb"], [], Path("s.web.json"))
        self.assertEqual(orden, ["whatweb", "--color=never", "--no-errors", "--log-json=s.web.json", "-a", "1",
                                 "--follow-redirect=same-site", "http://a.htb"])
        propias = whatweb.construir_orden(["whatweb"], ["http://a.htb"], ["--follow-redirect", "always"],
                                          Path("s.web.json"))
        self.assertNotIn("--follow-redirect=same-site", propias)
        propio = whatweb.construir_orden(["whatweb"], ["http://a.htb"], ["-a", "3"], Path("s.web.json"))
        self.assertEqual(propio.count("-a"), 1)
        self.assertEqual(propio[-3:], ["-a", "3", "http://a.htb"])

    def test_urls_de_las_webs_que_vio_nmap(self):
        self.assertEqual(whatweb.urls_de_informe(leer_archivo(XML)), ("http://10.10.11.42:80/",))


class PruebasResultado(unittest.TestCase):
    def test_lee_tecnologias_con_version_o_conocidas(self):
        urls, tecnologias = whatweb.leer_json(JSON)
        self.assertEqual(len(urls), 3)
        nombres = {(t.nombre, t.version) for t in tecnologias}
        self.assertIn(("WordPress", "5.8.1"), nombres)
        self.assertIn(("Bootstrap", ""), nombres)            # conocida aunque sin versión
        self.assertFalse({"Title", "Country", "X-Powered-By", "HTTPServer"} & {t.nombre for t in tecnologias})
        apache = [t for t in tecnologias if t.nombre == "Apache"]
        self.assertEqual(len(apache), 1)                        # la redirección no la repite

    def test_json_cortado_a_medias(self):
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = Path(carpeta) / "x.web.json"
            texto = JSON.read_text(encoding="utf-8")
            ruta.write_text(texto[: texto.index('"http://10.10.11.50')] + '{"target":"http://10.10.11.50:9999/",'
                            '"plugins":{"ngi', encoding="utf-8")
            urls, tecnologias = whatweb.leer_json(ruta)
            self.assertEqual(len(urls), 2)
            self.assertIn("WordPress", {t.nombre for t in tecnologias})

    def test_datos_raros_no_rompen(self):
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = Path(carpeta) / "x.web.json"
            ruta.write_text('[{"target":5},{"target":"http://a b/","plugins":{}},'
                            '{"target":"http://ok.htb/","plugins":{"PHP":{"version":["7.2;rm -rf"]},'
                            '"WordPress":{"version":[5]}}}]', encoding="utf-8")
            _urls, tecnologias = whatweb.leer_json(ruta)
            # La versión rara se descarta; PHP y WordPress salen igual porque son productos conocidos.
            self.assertEqual({(t.nombre, t.version) for t in tecnologias}, {("WordPress", ""), ("PHP", "")})


class PruebasUnir(unittest.TestCase):
    def setUp(self):
        self.tecnologias = whatweb.leer_json(JSON)[1]
        self.informe = whatweb.unir(leer_archivo(XML), self.tecnologias)

    def test_tecnologias_detras_de_su_puerto_sin_repetir_lo_de_nmap(self):
        equipo = self.informe.hosts[0]
        nombres = [inventario.nombre_puerto(p) + " " + p.producto for p in equipo.puertos]
        self.assertEqual(nombres[1:4], ["80/tcp Apache httpd", "80/web WordPress", "80/web PHP"])
        self.assertNotIn("80/web Apache", nombres)
        self.assertEqual(inventario.resumen(self.informe).abiertos, 5)   # lo de WhatWeb no son puertos

    def test_la_tecnologia_se_analiza_como_un_servicio(self):
        equipo = self.informe.hosts[0]
        wordpress = next(p for p in equipo.puertos if p.producto == "WordPress")
        self.assertEqual(wordpress.cpes, ("cpe:/a:wordpress:wordpress:5.8.1",))
        bootstrap = next(p for p in equipo.puertos if p.producto == "Bootstrap")
        a = Analizador(nvd=None, marcar_kev=None).servicio(equipo, bootstrap)
        self.assertEqual(a.estado, SIN_VERSION)
        self.assertIn("WhatWeb", a.mensaje)
        self.assertIn("WhatWeb", " ".join(evaluar(a).motivos))

    def test_whatweb_aporta_la_version_que_nmap_no_tiene(self):
        from vulnipedia.nmap_xml import Host, Informe, Puerto
        sin_version = Puerto(80, "tcp", "open", "http", "Apache httpd", "", "", ("cpe:/a:apache:http_server",))
        informe = Informe((Host("10.0.0.1", ("web.htb",), "up", (sin_version,)),), "", "", "")
        tecnologias = [whatweb.Tecnologia("http://10.0.0.1/", "10.0.0.1", 80, "Apache", "2.4.41"),
                       whatweb.Tecnologia("http://web.htb/", "web.htb", 80, "WordPress", ""),
                       whatweb.Tecnologia("http://10.0.0.1/", "10.0.0.1", 80, "WordPress", "5.8.1"),
                       whatweb.Tecnologia("http://otra.com/", "otra.com", 80, "PHP", "8.1.0")]
        unido = whatweb.unir(informe, tecnologias)
        self.assertEqual(len(unido.hosts), 1)                            # otra.com no es del escaneo
        web = [(p.producto, p.version) for p in unido.hosts[0].puertos if inventario.es_tecnologia(p)]
        self.assertEqual(web, [("Apache", "2.4.41"), ("WordPress", "5.8.1")])

    def test_nginx_con_otro_fabricante_no_se_repite(self):
        from vulnipedia.nmap_xml import Host, Informe, Puerto
        nginx = Puerto(80, "tcp", "open", "http", "nginx", "1.14.0", "", ("cpe:/a:igor_sysoev:nginx:1.14.0",))
        informe = Informe((Host("10.0.0.1", (), "up", (nginx,)),), "", "", "")
        unido = whatweb.unir(informe, [whatweb.Tecnologia("http://10.0.0.1/", "10.0.0.1", 80, "nginx", "1.14.0")])
        self.assertEqual(len(unido.hosts[0].puertos), 1)

    def test_web_que_no_responde_sale_caida(self):
        informe = whatweb.informe_solo_web(["http://10.0.0.9/"], [], "", respondidas=[])
        self.assertEqual([(h.direccion, h.estado) for h in informe.hosts], [("10.0.0.9", "down")])

    def test_solo_web(self):
        informe = whatweb.informe_solo_web(["http://10.10.11.42/wp/", "https://caida.htb/"], self.tecnologias,
                                           "2026-12-24 10:00:00")
        direcciones = [h.direccion for h in informe.hosts]
        self.assertEqual(direcciones[:2], ["10.10.11.42", "caida.htb"])
        caida = informe.hosts[1]
        self.assertEqual([(p.numero, p.estado) for p in caida.puertos], [(443, "web")])


class PruebasGuardado(unittest.TestCase):
    def test_historial_y_reabrir(self):
        with tempfile.TemporaryDirectory() as carpeta:
            base = Path(carpeta)
            xml = base / "20261224-100000.xml"
            xml.write_bytes(XML.read_bytes())
            whatweb.ruta_web_de(xml).write_bytes(JSON.read_bytes())
            solo = base / "20261224-110000.web.json"
            solo.write_bytes(JSON.read_bytes())
            self.assertEqual([r.name for r in escaneos_guardados(base)], [solo.name, xml.name])   # el más reciente primero
            self.assertTrue(nombre_de_escaneo(solo).startswith("24/12 11:00:00 · web: http://10.10.11.42"))
            con_web = whatweb.leer_escaneo(xml)
            self.assertIn("WordPress", {p.producto for h in con_web.hosts for p in h.puertos})
            web = whatweb.leer_escaneo(solo)
            self.assertEqual(web.inicio, "2026-12-24 11:00:00")
            self.assertIn("nginx", {p.producto for h in web.hosts for p in h.puertos})


class PruebasProceso(unittest.TestCase):
    def test_whatweb_de_mentira_deja_su_json(self):
        with tempfile.TemporaryDirectory() as carpeta:
            salida = Path(carpeta) / "x.web.json"
            orden = whatweb.construir_orden(FALSO, ["http://10.10.11.42/"], [], salida)
            lineas, codigos = [], []
            escaneo = Escaneo(orden, lineas.append, codigos.append)
            escaneo.esperar()
            self.assertEqual(codigos, [0])
            self.assertIn("WordPress[5.8.1]", " ".join(lineas))
            self.assertIn("WordPress", {t.nombre for t in whatweb.leer_json(salida)[1]})


if __name__ == "__main__":
    unittest.main()
