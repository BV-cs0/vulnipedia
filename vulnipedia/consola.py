"""Argumentos y despacho de Vulnipedia. La terminal no necesita tkinter."""
import argparse
import shutil
import sys
from pathlib import Path
from typing import Any, NoReturn, Optional, Sequence, Tuple

from . import __version__, consola_ordenes, interpretar, nmap, whatweb
from .consola_escaneo import PERFILES
from .consola_salida import Salida, preparar_flujos
from .exportar import _limpio
from .nvd import es_id_cve
from .servicios import Servicios


class _UsoIncorrecto(ValueError):
    """Error de argumentos, antes de crear los servicios."""


class _Ayuda(Exception):
    """Ayuda solicitada en cualquier nivel del analizador."""


class _Analizador(argparse.ArgumentParser):
    def __init__(self, **opciones: Any) -> None:
        if sys.version_info >= (3, 14):
            opciones["color"] = False
        super().__init__(add_help=False, allow_abbrev=False, argument_default=argparse.SUPPRESS, **opciones)
        self._positionals.title = "Argumentos"
        self._optionals.title = "Opciones"
        self.add_argument("-h", "--help", action="help", help="muestra esta ayuda y termina")

    def format_help(self) -> str:
        return super().format_help().replace("usage: ", "Uso: ", 1)

    def print_help(self, file: Any = None) -> NoReturn:
        raise _Ayuda(self.format_help())

    def error(self, message: str) -> NoReturn:
        traducciones = (("unrecognized arguments", "opciones desconocidas"),
                        ("the following arguments are required", "faltan argumentos"),
                        ("expected one argument", "falta un valor"), ("invalid choice", "valor no válido"),
                        ("choose from", "elige entre"), ("expected at least one argument", "falta un valor"),
                        ("not allowed with argument", "incompatible con"),
                        ("ignored explicit argument", "valor inesperado"), ("argument ", "argumento "))
        for original, traduccion in traducciones:
            message = message.replace(original, traduccion)
        raise _UsoIncorrecto(f"{self.prog}: {message}. Consulta «{self.prog} --help».")


def _nota(texto: str) -> float:
    try:
        valor = float(texto)
    except ValueError:
        valor = -1
    if not 0 <= valor <= 10:
        raise argparse.ArgumentTypeError("usa una puntuación entre 0 y 10")
    return valor


def _comunes(p: argparse.ArgumentParser) -> None:
    p.add_argument("--json", action="store_true", help="escribe un documento JSON en la salida estándar")
    p.add_argument("--sin-color", action="store_true", help="desactiva los colores")
    p.add_argument("--sin-conexion", action="store_true", help="consulta solo las copias locales")
    p.add_argument("--en-linea", action="store_true", help="consulta NVD en línea para esta orden")
    p.add_argument("--todas", action="store_true", help="incluye coincidencias dudosas")
    p.add_argument("--solo-kev", action="store_true", help="muestra solo CVE del catálogo KEV")
    p.add_argument("--min-cvss", type=_nota, metavar="N", help="muestra puntuaciones desde N (0 a 10)")
    p.add_argument("--fallar-si", choices=(*consola_ordenes.UMBRALES, "kev"),
                   help="devuelve 3 al alcanzar esa gravedad o encontrar un KEV, aunque se oculte al filtrar")
    p.add_argument("--organizacion", metavar="NOMBRE", help="organización para el PDF")
    p.add_argument("--auditor", metavar="NOMBRE", help="auditor para el PDF")
    p.add_argument("--version", action="store_true", help="muestra la versión y termina")


def _validar_escaneo(args: argparse.Namespace) -> None:
    texto = " ".join(args.objetivos)
    nmap.leer_opciones(args.opciones if args.opciones is not None else PERFILES[args.perfil])
    whatweb.leer_opciones(args.opciones_whatweb or "")
    if whatweb.es_url(texto):
        whatweb.validar_urls(texto)
        if args.opciones is not None:
            raise ValueError("Las opciones de nmap no se aplican a las URL.")
    else:
        nmap.validar_objetivos(texto)
        if args.opciones_whatweb is not None and not args.whatweb:
            raise ValueError("Usa --opciones-whatweb junto con --whatweb.")


def _argumentos() -> _Analizador:
    p = _Analizador(prog="vulnipedia", description="Sin argumentos abre la ventana de Vulnipedia.",
                    usage="vulnipedia [opciones] [ORDEN ...]",
                    epilog="Usa «vulnipedia ORDEN --help» para ver ejemplos y opciones. "
                           "Códigos de salida: 0 correcto, 1 error, 2 uso incorrecto, 3 hallazgo, 130 cancelado.")
    _comunes(p)
    p.add_argument("--crear-acceso", action="store_true", help="crea el acceso al menú de aplicaciones de Linux")
    ordenes = p.add_subparsers(title="Órdenes", dest="orden", metavar="ORDEN", prog=p.prog)

    def orden(nombre: str, ayuda: str) -> argparse.ArgumentParser:
        sub = ordenes.add_parser(nombre, help=ayuda, description=ayuda)
        _comunes(sub)
        return sub

    buscar = orden("buscar", 'consulta un producto y versión, por ejemplo «drupal 8.5.0» o «"drupal 8"»')
    buscar.add_argument("producto", help="nombre o fabricante:producto")
    buscar.add_argument("version_producto", metavar="versión", nargs="?", help="versión exacta o rama (8.x)")
    orden("cve", "muestra la ficha de un CVE").add_argument("identificador", metavar="CVE")
    orden("wiki", "consulta la wiki en español").add_argument("identificador", metavar="CWE")
    escanear = orden("escanear", "lanza nmap -sV (y WhatWeb si se pide), busca los CVE y genera el informe")
    escanear.add_argument("objetivos", nargs="+", metavar="OBJETIVO", help="IP, nombre, red o URL web")
    escanear.add_argument("--perfil", choices=tuple(PERFILES), help="perfil de nmap")
    escanear.add_argument("--opciones", metavar="TEXTO",
                          help="opciones de nmap. Con un valor que empieza por guion usa --opciones=-sV")
    escanear.add_argument("--whatweb", action="store_true", help="analiza también con WhatWeb las webs que vea nmap")
    escanear.add_argument("--opciones-whatweb", metavar="TEXTO", help="opciones de WhatWeb")
    escanear.add_argument("-o", "--salida", type=Path, metavar="RUTA",
                          help="informe .pdf, .html, .md, .csv o .json")
    analizar = orden("analizar", "analiza un inventario guardado y permite exportar el informe")
    analizar.add_argument("archivo", type=Path, help="archivo .xml o .web.json")
    analizar.add_argument("-o", "--salida", type=Path, metavar="RUTA", help="informe .pdf, .html, .md, .csv o .json")
    actualizar = orden("actualizar", "descarga o actualiza la base sin conexión")
    actualizar.add_argument("--completa", action="store_true", help="comprueba todos los años y el diccionario")
    base = orden("base", "muestra el estado de la base sin conexión")
    base.add_argument("--borrar", action="store_true", help="elimina la base local")
    orden("programar", "muestra cómo actualizar cada dos horas con cron o systemd, sin instalar nada")
    return p


_OPCIONES_LIBRES = ("--opciones", "--opciones-whatweb")


def _separador_suelto(argv: Sequence[str]) -> bool:
    """argparse borra un valor «--» exacto (--opciones=--) y la opción llegaría vacía: se rechaza antes."""
    for i, argumento in enumerate(argv):
        nombre, igual, valor = argumento.partition("=")
        if nombre in _OPCIONES_LIBRES and (valor == "--" if igual else argv[i + 1:i + 2] == ["--"]):
            return True
    return False


def _opciones(argv: Sequence[str]) -> argparse.Namespace:
    p = _argumentos()
    if _separador_suelto(argv):
        p.error("quita «--» de las opciones: la app pone ella misma los objetivos al final de la orden")
    valores = argparse.Namespace(orden=None, crear_acceso=False, version=False, json=False, sin_color=False,
                                 sin_conexion=False, en_linea=False, todas=False, solo_kev=False, min_cvss=None,
                                 fallar_si=None, auditor=None, organizacion=None, version_producto=None,
                                 salida=None, completa=False, borrar=False, opciones=None, perfil="rapido",
                                 whatweb=False, opciones_whatweb=None)
    args = p.parse_args(argv, namespace=valores)
    if args.sin_conexion and args.en_linea:
        p.error("--sin-conexion y --en-linea son incompatibles")
    if args.crear_acceso and args.orden:
        p.error("usa --crear-acceso sin otra orden")
    if not (args.orden or args.crear_acceso or args.version):
        p.error("falta la orden")
    if args.orden == "actualizar" and args.sin_conexion:
        p.error("actualizar necesita conexión")
    if args.fallar_si and args.orden not in ("buscar", "cve", "analizar", "escanear"):
        p.error("--fallar-si requiere una consulta de CVE o un análisis")
    if args.salida is not None:
        if args.salida.suffix.lower() not in (".pdf", ".html", ".md", ".csv", ".json"):
            p.error("la salida debe tener extensión .pdf, .html, .md, .csv o .json")
        if not args.salida.parent.is_dir() or args.salida.is_dir():
            p.error("elige un archivo de salida en una carpeta existente")
    if args.orden == "buscar":
        if args.version_producto is None:
            args.producto, args.version_producto = interpretar.separar_version(args.producto)
        if not args.producto.strip() or not args.version_producto.strip():
            p.error("indica el producto y la versión o rama")
    if args.orden == "cve" and not es_id_cve(args.identificador):
        p.error("usa un identificador como CVE-2018-7600")
    if args.orden == "escanear":
        try:
            _validar_escaneo(args)
        except ValueError as error:
            p.error(str(error))
    return args


def _ejecutable() -> Tuple[str, ...]:
    encontrado = shutil.which("vulnipedia")
    if not encontrado and Path(sys.argv[0]).name == "__main__.py":
        return str(Path(sys.executable).absolute()), "-m", "vulnipedia"
    return (str(Path(encontrado or sys.argv[0]).resolve()),)


def _programar(salida: Salida) -> None:
    ruta, *argumentos = _ejecutable()
    if _limpio(ruta) != ruta:
        raise ValueError("La ruta del ejecutable contiene controles o espacios que no se pueden reproducir.")
    final = " ".join((*argumentos, "actualizar"))
    cron = "'" + ruta.replace("'", "'\"'\"'").replace("%", r"\%") + "'"
    unidad = ruta.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
    lineas = ("Elige solo una opción. No uses sudo. Un XDG_DATA_HOME propio no se hereda.",
              "1. En crontab -e", f"0 */2 * * * {cron} {final} >/dev/null 2>&1", "",
              "2. En ~/.config/systemd/user/vulnipedia-actualizar.service",
              "[Unit]", "Description=Actualizar la base de Vulnipedia", "[Service]", "Type=oneshot",
              f'ExecStart="{unidad}" {final}', "",
              "~/.config/systemd/user/vulnipedia-actualizar.timer",
              "[Unit]", "Description=Actualizar Vulnipedia cada dos horas", "[Timer]",
              "OnCalendar=*-*-* 00/2:00:00", "Persistent=true", "[Install]", "WantedBy=timers.target", "",
              "systemctl --user daemon-reload", "systemctl --user enable --now vulnipedia-actualizar.timer")
    for linea in lineas:
        salida.escribir(linea)
    salida.escribir({"codigo": 0, "instrucciones": lineas}, documento=True)


def _despachar(args: argparse.Namespace, salida: Salida, servicios: Optional[Servicios]) -> int:
    if args.version:
        salida.escribir(f"Vulnipedia {__version__}")
        salida.escribir({"codigo": 0, "version": __version__}, documento=True)
        raise SystemExit(0)
    if args.crear_acceso:
        from .acceso import crear_acceso
        ruta = crear_acceso()
        salida.escribir(f"Acceso creado en {ruta}")
        salida.escribir({"codigo": 0, "acceso": str(ruta)}, documento=True)
        return 0
    if args.orden == "programar":
        _programar(salida)
        return 0
    if servicios is None:
        servicios = Servicios.por_defecto()
    if not (args.sin_conexion or args.en_linea):
        return consola_ordenes.ejecutar(args, servicios, salida)
    anterior = servicios.nvd
    try:
        servicios.nvd = anterior.con_modo("sin_conexion" if args.sin_conexion else "en_linea")
        return consola_ordenes.ejecutar(args, servicios, salida)
    finally:
        servicios.nvd = anterior


def main(argv: Optional[Sequence[str]] = None, servicios: Optional[Servicios] = None) -> int:
    preparar_flujos()
    argumentos = tuple(sys.argv[1:] if argv is None else argv)
    salida = Salida("--json" in argumentos, "--sin-color" in argumentos)
    try:
        if not argumentos:
            try:
                from .interfaz.ventana import abrir
            except ImportError as error:
                raise RuntimeError(f"No se puede cargar la ventana. Comprueba que tienes tkinter: {error}") from error
            return abrir(servicios) if servicios is not None else abrir()
        args = _opciones(argumentos)
        salida = Salida(args.json, args.sin_color)
        return _despachar(args, salida, servicios)
    except _Ayuda as ayuda:
        salida.ayuda(str(ayuda))
        raise SystemExit(0) from None
    except _UsoIncorrecto as error:
        codigo, mensaje = 2, str(error)
    except KeyboardInterrupt:
        codigo, mensaje = 130, "Operación cancelada."
    except Exception as error:  # En el límite de la terminal se comunica el error sin traza.
        codigo, mensaje = 1, f"No se ha podido completar la orden: {error}"
    salida.progreso(mensaje)
    salida.escribir({"codigo": codigo, "error": mensaje}, documento=True)
    if codigo == 2:
        raise SystemExit(2)
    return codigo
