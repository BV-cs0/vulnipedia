"""Lectura local de informes XML de nmap."""
import xml.etree.ElementTree as arbol
from xml.parsers import expat
from dataclasses import dataclass
from pathlib import Path
from typing import Tuple

MAX_BYTES = 50 * 1024 * 1024
MAX_SALIDA_SCRIPT = 4000          # caracteres por script: basta para leerlo y no llena la memoria
EXCESO = "El informe de nmap supera el límite de 50 MB."


@dataclass(frozen=True)
class Puerto:
    numero: int
    protocolo: str
    estado: str
    servicio: str
    producto: str
    version: str
    extra: str
    cpes: Tuple[str, ...]
    scripts: Tuple[Tuple[str, str], ...] = ()      # (id, salida) de los scripts de nmap (-sC): «ftp-anon»…
    tunel: str = ""                                 # «ssl» si nmap lo ha visto cifrado (https, imaps…)


@dataclass(frozen=True)
class Host:
    direccion: str
    nombres: Tuple[str, ...]
    estado: str
    puertos: Tuple[Puerto, ...]
    scripts: Tuple[Tuple[str, str], ...] = ()      # <hostscript>: p. ej. smb-vuln-ms17-010


@dataclass(frozen=True)
class Informe:
    hosts: Tuple[Host, ...]
    orden: str
    inicio: str
    resumen: str


def _atributo(nodo: arbol.Element, ruta: str, nombre: str) -> str:
    hijo = nodo.find(ruta)
    return hijo.get(nombre, "") if hijo is not None else ""


def _puerto(nodo: arbol.Element) -> Puerto:
    numero = nodo.get("portid", "")
    if not (1 <= len(numero) <= 5 and numero.isascii() and numero.isdigit() and int(numero) <= 65535):
        raise ValueError(f"Número de puerto no válido en el XML de nmap («{numero[:30]}»).")
    servicio = nodo.find("service")
    datos = servicio.attrib if servicio is not None else {}
    cpes = tuple(c.text.strip() for c in nodo.findall("service/cpe") if c.text and c.text.strip())
    return Puerto(int(numero), nodo.get("protocol", ""), _atributo(nodo, "state", "state"),
                  datos.get("name", ""), datos.get("product", ""), datos.get("version", ""),
                  datos.get("extrainfo", ""), cpes, _scripts(nodo, "script"), datos.get("tunnel", ""))


def _scripts(nodo: arbol.Element, camino: str) -> Tuple[Tuple[str, str], ...]:
    return tuple((s.get("id", ""), s.get("output", "").strip()[:MAX_SALIDA_SCRIPT])
                 for s in nodo.findall(camino) if s.get("id"))


def _host(nodo: arbol.Element) -> Host:
    direccion = next((a.get("addr", "") for a in nodo.findall("address")
                      if a.get("addrtype") in ("ipv4", "ipv6") and a.get("addr")), "")
    nombres = tuple(n.attrib["name"] for n in nodo.findall("hostnames/hostname") if n.get("name"))
    estado = _atributo(nodo, "status", "state")
    puertos = () if estado == "down" else tuple(_puerto(p) for p in nodo.findall("ports/port"))
    scripts = () if estado == "down" else _scripts(nodo, "hostscript/script")
    return Host(direccion, nombres, estado, puertos, scripts)


class _Fin(Exception):
    """Para la lectura previa en cuanto empieza el primer elemento: ya se sabe lo que hacía falta."""


def _sin_declaraciones_propias(texto: str) -> None:
    """Rechaza el XML que trae su propio DTD («<!DOCTYPE x [ ... ]>»): con <!ENTITY> o con valores por
    defecto de <!ATTLIST> unos pocos KB se convierten en cientos de MB en memoria. nmap nunca lo usa."""
    lector = expat.ParserCreate()

    def doctype(_nombre: str, _sistema: str, _publico: str, tiene_subconjunto: int) -> None:
        if tiene_subconjunto:
            raise ValueError("El XML trae declaraciones propias (DTD interno). Un XML de nmap no las lleva.")

    def primer_elemento(*_: object) -> None:
        raise _Fin

    lector.StartDoctypeDeclHandler = doctype
    lector.StartElementHandler = primer_elemento
    try:
        lector.Parse(texto, True)
    except _Fin:
        return
    except expat.ExpatError as e:
        raise ValueError(f"XML no válido en la línea {e.lineno}, columna {e.offset + 1}.") from e


def leer(texto: str) -> Informe:
    """Acepta la declaración de tipo de nmap, pero nunca definiciones de entidades."""
    if len(texto) > MAX_BYTES or len(texto.encode("utf-8")) > MAX_BYTES:
        raise ValueError(EXCESO)
    if "<!ENTITY" in texto:
        raise ValueError("El XML contiene declaraciones de entidades. No se puede abrir.")
    if "\x00" in texto:
        raise ValueError("El XML contiene caracteres nulos. Comprueba que esté en UTF-8.")
    _sin_declaraciones_propias(texto)
    try:
        raiz = arbol.fromstring(texto)
    except arbol.ParseError as e:
        linea, columna = e.position
        raise ValueError(f"XML no válido en la línea {linea}, columna {columna + 1}.") from e
    if raiz.tag != "nmaprun":
        raise ValueError("El XML no es de nmap. La raíz debe ser «nmaprun».")
    return Informe(tuple(_host(h) for h in raiz.findall("host")), raiz.get("args", ""),
                   raiz.get("startstr") or raiz.get("start", ""), _atributo(raiz, "runstats/finished", "summary"))


def leer_archivo(ruta: Path) -> Informe:
    """Limita la lectura incluso si el archivo crece mientras se abre."""
    with Path(ruta).open("rb") as archivo:
        datos = archivo.read(MAX_BYTES + 1)
    if len(datos) > MAX_BYTES:
        raise ValueError(EXCESO)
    try:
        texto = datos.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        raise ValueError("El informe de nmap debe estar en UTF-8.") from e
    return leer(texto)
