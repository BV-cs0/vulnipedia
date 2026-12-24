"""WhatWeb: qué hay dentro de cada web (WordPress 5.8, PHP 7.2, jQuery 1.12…) para buscar también sus CVE.

Cada tecnología se convierte en un `Puerto` más del equipo (protocolo «web:wordpress», servicio «web»), colocado
justo detrás del puerto en el que está la web. Así el análisis de CVE, el riesgo, el filtro, las recomendaciones
y el informe la tratan igual que a un servicio de nmap, sin código aparte.
"""
import json
import re
import shlex
import shutil
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from .nmap import _objetivo_valido, familia
from .nmap_xml import Host, Informe, Puerto, leer_archivo

SERVICIO = "web"
PREFIJO = "web:"
EXTENSION = ".web.json"
MAX_URLS = 64
MAX_OPCIONES = 300
MAX_JSON = 5 * 1024 * 1024
MAX_ENTRADAS = 500
INSTALAR = "WhatWeb no está instalado («sudo apt install whatweb»): solo se usa nmap."

# Nombre del plugin de WhatWeb (en minúsculas) → fabricante y producto en el diccionario CPE de NVD.
# Los que no están aquí y traen versión se prueban como «nombre:nombre»: el análisis solo lo acepta si NVD
# tiene ese producto con un único fabricante (y avisa de que hay que comprobarlo).
CPE_DE_PLUGIN: Dict[str, Tuple[str, str]] = {
    "apache": ("apache", "http_server"), "apache-tomcat": ("apache", "tomcat"), "tomcat": ("apache", "tomcat"),
    "nginx": ("f5", "nginx"), "microsoft-iis": ("microsoft", "internet_information_services"),
    "lighttpd": ("lighttpd", "lighttpd"), "openssl": ("openssl", "openssl"), "php": ("php", "php"),
    "python": ("python", "python"), "wordpress": ("wordpress", "wordpress"), "drupal": ("drupal", "drupal"),
    "joomla": ("joomla", "joomla%21"), "moodle": ("moodle", "moodle"), "mediawiki": ("mediawiki", "mediawiki"),
    "phpmyadmin": ("phpmyadmin", "phpmyadmin"), "jquery": ("jquery", "jquery"),
    "jquery-ui": ("jquery", "jquery_ui"), "bootstrap": ("getbootstrap", "bootstrap"),
    "jenkins": ("jenkins", "jenkins"), "grafana": ("grafana", "grafana"), "roundcube": ("roundcube", "webmail"),
    "miniserv": ("webmin", "webmin"), "webmin": ("webmin", "webmin"), "typo3": ("typo3", "typo3"),
    "prestashop": ("prestashop", "prestashop"), "nextcloud": ("nextcloud", "nextcloud_server"),
    "gitlab": ("gitlab", "gitlab"), "ruby-on-rails": ("rubyonrails", "rails"), "openresty": ("openresty", "openresty"),
}
# Opciones de WhatWeb que chocan con la app (Ruby acepta abreviaturas: se comparan por prefijo).
_PROHIBIDAS = {"log": "la app guarda ella misma el resultado (--log-json)",
               "input-file": "las webs van en el campo «Objetivo»",
               "url-prefix": "las webs van en el campo «Objetivo»", "url-suffix": "las webs van en el campo «Objetivo»",
               "url-pattern": "las webs van en el campo «Objetivo»", "custom-plugin": "no se ejecuta código de plugins",
               "help": "con ella WhatWeb no analiza nada", "version": "con ella WhatWeb no analiza nada",
               "list-plugins": "con ella WhatWeb no analiza nada", "info-plugins": "con ella WhatWeb no analiza nada",
               "search-plugins": "con ella WhatWeb no analiza nada", "dorks": "con ella WhatWeb no analiza nada"}
_CORTAS_PROHIBIDAS = {"i": "input-file", "h": "help", "l": "list-plugins", "I": "info-plugins"}
_PIDEN_VALOR = ("a", "aggression", "U", "user-agent", "H", "header", "follow-redirect", "max-redirects", "t",
                "max-threads", "open-timeout", "read-timeout", "wait", "p", "plugins", "g", "grep", "c", "cookie",
                "u", "user", "proxy", "proxy-user")
_RE_RUTA = re.compile(r"^[A-Za-z0-9._~/%-]*$")
# -p/--plugins solo con nombres de plugin («+WordPress,-Title»): con una ruta cargaría código Ruby de ese archivo.
_RE_PLUGINS = re.compile(r"^[+-]?[A-Za-z0-9_-]{1,40}(?:,[+-]?[A-Za-z0-9_-]{1,40})*$")


@dataclass(frozen=True)
class Tecnologia:
    url: str            # «http://10.10.11.42/» tal como la analizó WhatWeb
    host: str           # «10.10.11.42» o «drupal.htb»
    puerto: int
    nombre: str         # «WordPress», como lo llama el plugin
    version: str        # «5.8.1» o "" si WhatWeb no la ha visto


def localizar_whatweb() -> Optional[str]:
    return shutil.which("whatweb")


# ---------- objetivos y opciones ----------

def es_url(texto: str) -> bool:
    return "://" in texto


def validar_urls(texto: str) -> Tuple[str, ...]:
    """«http://10.0.2.5 https://web.htb:8443/app» → esas URL, o ValueError con la que no vale."""
    urls = tuple(u for u in re.split(r"[\s,]+", texto.strip()) if u)
    if not urls:
        raise ValueError("Escribe al menos una URL (http://… o https://…).")
    if len(urls) > MAX_URLS:
        raise ValueError(f"Como mucho {MAX_URLS} webs por análisis (has escrito {len(urls)}).")
    for url in urls:
        _validar_url(url)
    return urls


def _validar_url(url: str) -> None:
    malo = ValueError(f"«{url[:60]}» no es una URL válida: usa http://equipo[:puerto][/ruta].")
    if not url.isascii() or any(ord(c) < 33 for c in url):
        raise malo
    try:
        partes = urlsplit(url)
        puerto = partes.port
    except ValueError:
        raise malo from None
    host = partes.hostname or ""
    if partes.scheme not in ("http", "https") or partes.username or partes.password or not host:
        raise malo
    if not _objetivo_valido(host) or "/" in host or (puerto is not None and not 1 <= puerto <= 65535):
        raise malo
    if not _RE_RUTA.match(partes.path) or partes.fragment or partes.query:
        raise malo


def leer_opciones(texto: str) -> List[str]:
    """«-a 3 --user-agent "Mozilla"» → sus trozos. ValueError si chocan con la app o meten otra web."""
    if len(texto) > MAX_OPCIONES:
        raise ValueError(f"Las opciones de WhatWeb no pueden pasar de {MAX_OPCIONES} caracteres.")
    if any(ord(c) < 32 for c in texto):
        raise ValueError("Las opciones de WhatWeb van en una sola línea.")
    try:
        opciones = shlex.split(texto, posix=True)
    except ValueError as e:
        raise ValueError(f"No se entienden las opciones de WhatWeb ({e}): revisa las comillas.") from e
    anterior = ""
    for opcion in opciones:
        problema = _problema_de_opcion(opcion, anterior) or _problema_de_plugins(opcion, anterior)
        if problema:
            raise ValueError(f"Quita «{opcion[:60]}» de las opciones de WhatWeb: {problema}.")
        anterior = opcion if opcion.startswith("-") and "=" not in opcion else ""
    if anterior and anterior.lstrip("-") in _PIDEN_VALOR:
        raise ValueError(f"A «{anterior[:60]}» le falta su valor (por ejemplo «-a 3»).")
    return opciones


def _es_plugins(opcion: str) -> bool:
    nombre = opcion.lstrip("-").split("=", 1)[0]
    if not opcion.startswith("--"):
        return nombre == "p"
    return len(nombre) >= 2 and "plugins".startswith(nombre)


def _problema_de_plugins(opcion: str, anterior: str) -> str:
    if opcion.startswith("-") and _es_plugins(opcion) and "=" in opcion:
        valor = opcion.split("=", 1)[1]
    elif not opcion.startswith("-") and anterior and _es_plugins(anterior):
        valor = opcion
    else:
        return ""
    return "" if _RE_PLUGINS.match(valor) else "en -p solo van nombres de plugin (por ejemplo «+WordPress»), no rutas"


def _problema_de_opcion(opcion: str, anterior: str) -> str:
    if not opcion.startswith("-"):
        # Un trozo suelto solo vale como valor de la opción anterior; si no, WhatWeb lo tomaría por otra web.
        return "" if anterior.lstrip("-") in _PIDEN_VALOR else "las webs van en el campo «Objetivo»"
    nombre = opcion.lstrip("-").split("=", 1)[0]
    if not nombre:
        return "la app pone ella misma las webs al final"
    if not opcion.startswith("--"):
        if re.fullmatch(r"a[1-4]", nombre):
            return ""
        if len(nombre) != 1:
            return "escribe cada opción corta por separado (por ejemplo «-a 3»)"
        if nombre not in _CORTAS_PROHIBIDAS:
            return ""                           # las cortas no se abrevian: «-v» es -v (verbose), no --version
        nombre = _CORTAS_PROHIBIDAS[nombre]
    for prohibida, motivo in _PROHIBIDAS.items():
        # Ruby acepta cualquier abreviatura sin ambigüedad («--cu» = --custom-plugin): sin longitud mínima.
        if nombre.startswith(prohibida) or prohibida.startswith(nombre):
            return motivo
    return ""


def construir_orden(ejecutable: Sequence[str], urls: Sequence[str], opciones: Sequence[str],
                    salida_json: Path) -> List[str]:
    """Lo de la app va primero; «-a 1» (una sola petición por web) y sin seguir redirecciones a otros sitios,
    salvo que la persona ponga otro nivel u otra forma de seguirlas."""
    agresividad = [] if any(o.startswith(("-a", "--ag")) for o in opciones) else ["-a", "1"]
    redirecciones = [] if any(o.startswith("--f") for o in opciones) else ["--follow-redirect=same-site"]
    return [*ejecutable, "--color=never", "--no-errors", f"--log-json={salida_json}", *agresividad,
            *redirecciones, *opciones, *urls]


def urls_de_informe(informe: Informe) -> Tuple[str, ...]:
    """Las webs que ha visto nmap: puertos abiertos con servicio http(s) o http-proxy."""
    urls = []
    for equipo in informe.hosts:
        if equipo.estado != "up" or not equipo.direccion:
            continue
        for p in equipo.puertos:
            if p.estado != "open" or p.protocolo != "tcp" or "http" not in p.servicio:
                continue
            seguro = p.tunel == "ssl" or p.servicio in ("https", "ssl/http", "https-alt")
            host = f"[{equipo.direccion}]" if familia(equipo.direccion) == 6 else equipo.direccion
            urls.append(f"{'https' if seguro else 'http'}://{host}:{p.numero}/")
    return tuple(urls[:MAX_URLS])


# ---------- resultado ----------

def leer_json(ruta: Path) -> Tuple[List[str], List[Tecnologia]]:
    """El --log-json de WhatWeb: las webs analizadas y lo que tienen dentro.
    Si se cortó a medias (cancelado), se aprovecha lo que esté completo."""
    with Path(ruta).open("r", encoding="utf-8", errors="replace") as archivo:
        texto = archivo.read(MAX_JSON)              # si es más grande, se aprovecha lo que quepa
    urls: List[str] = []
    tecnologias: List[Tecnologia] = []
    for entrada in _entradas(texto):
        objetivo = entrada.get("target")
        if isinstance(objetivo, str) and objetivo not in urls and _url_aceptable(objetivo):
            urls.append(objetivo[:200])
        tecnologias.extend(_tecnologias(entrada))
    return urls, _sin_repetir(tecnologias)


def _entradas(texto: str) -> Iterable[dict]:
    decodificador = json.JSONDecoder()
    posicion, leidas = 0, 0
    while posicion < len(texto) and leidas < MAX_ENTRADAS:
        while posicion < len(texto) and texto[posicion] in " \t\r\n[],":
            posicion += 1
        if posicion >= len(texto):
            return
        try:
            entrada, posicion = decodificador.raw_decode(texto, posicion)
        except (ValueError, RecursionError):
            return                                    # lo que queda está cortado (o es un JSON trampa)
        leidas += 1
        if isinstance(entrada, dict):
            yield entrada


def _tecnologias(entrada: dict) -> List[Tecnologia]:
    url, plugins = entrada.get("target"), entrada.get("plugins")
    if not isinstance(url, str) or not isinstance(plugins, dict):
        return []
    try:
        partes = urlsplit(url)
        puerto = partes.port or (443 if partes.scheme == "https" else 80)
    except ValueError:
        return []
    host = (partes.hostname or "").lower()
    if not host or not _objetivo_valido(host):
        return []
    hallados = []
    for nombre, datos in plugins.items():
        if not isinstance(nombre, str) or not isinstance(datos, dict) or len(nombre) > 60:
            continue
        version = _primera_version(datos.get("version"))
        if version or nombre.lower() in CPE_DE_PLUGIN:
            hallados.append(Tecnologia(url[:200], host, puerto, nombre, version))
    return hallados


def _primera_version(valor: object) -> str:
    versiones = valor if isinstance(valor, list) else [valor]
    for v in versiones:
        if isinstance(v, str) and re.fullmatch(r"[0-9][0-9A-Za-z._+-]{0,39}", v.strip()):
            return v.strip()
    return ""


def _sin_repetir(tecnologias: List[Tecnologia]) -> List[Tecnologia]:
    """Una por equipo, puerto y producto (tras una redirección WhatWeb repite la web): la que trae versión."""
    elegidas: Dict[Tuple[str, int, str], Tecnologia] = {}
    for t in tecnologias:
        clave = (t.host, t.puerto, t.nombre.lower())
        if clave not in elegidas or (t.version and not elegidas[clave].version):
            elegidas[clave] = t
    return list(elegidas.values())


# ---------- unir con el informe de nmap ----------

def _corto(nombre: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", nombre.lower()).strip("_") or "x"


def cpe_de(t: Tecnologia) -> str:
    fabricante, producto = CPE_DE_PLUGIN.get(t.nombre.lower(), (_corto(t.nombre), _corto(t.nombre)))
    return f"cpe:/a:{fabricante}:{producto}" + (f":{t.version}" if t.version else "")


def a_puerto(t: Tecnologia) -> Puerto:
    return Puerto(t.puerto, PREFIJO + _corto(t.nombre), "open", SERVICIO, t.nombre, t.version, t.url,
                  (cpe_de(t),))


def es_web(puerto: Puerto) -> bool:
    return puerto.protocolo.startswith(PREFIJO)


def _producto_de(puerto: Puerto) -> Tuple[str, str]:
    """(producto, versión) del primer CPE del puerto: «http_server», «2.4.49». Solo el producto, sin el
    fabricante, porque nmap y NVD no siempre lo llaman igual («igor_sysoev:nginx» y «f5:nginx»)."""
    for cpe in puerto.cpes:
        trozos = cpe.split(":")
        if len(trozos) >= 4:
            return trozos[3], (trozos[4] if len(trozos) >= 5 else "")
    return "", ""


def unir(informe: Informe, tecnologias: Sequence[Tecnologia]) -> Informe:
    """El mismo informe con cada tecnología colgada detrás de su puerto. Lo que WhatWeb haya visto en un
    equipo que no es del escaneo (tras una redirección a otro sitio) se deja fuera: no se ha pedido."""
    equipos = []
    for equipo in informe.hosts:
        nombres = {equipo.direccion.lower(), *(n.lower() for n in equipo.nombres)} - {""}
        suyas = [t for t in tecnologias if t.host in nombres]
        equipos.append(_con_tecnologias(equipo, suyas) if suyas and equipo.estado == "up" else equipo)
    return replace(informe, hosts=tuple(equipos))


def _una_por_producto(tecnologias: Sequence[Tecnologia]) -> List[Tecnologia]:
    """Por IP y por nombre WhatWeb puede ver dos veces el mismo WordPress: una por puerto y producto."""
    elegidas: Dict[Tuple[int, str], Tecnologia] = {}
    for t in tecnologias:
        clave = (t.puerto, _corto(t.nombre))
        if clave not in elegidas or (t.version and not elegidas[clave].version):
            elegidas[clave] = t
    return list(elegidas.values())


def _con_tecnologias(equipo: Host, tecnologias: Sequence[Tecnologia]) -> Host:
    pendientes = _una_por_producto(tecnologias)
    puertos: List[Puerto] = []
    for p in equipo.puertos:
        puertos.append(p)
        if p.protocolo != "tcp":
            continue
        producto, version = _producto_de(p)
        for t in [t for t in pendientes if t.puerto == p.numero]:
            pendientes.remove(t)
            nuevo = a_puerto(t)
            # Si nmap ya tiene ese producto CON versión, no se repite; si no la tiene, WhatWeb la aporta.
            if not (_producto_de(nuevo)[0] == producto and (version or p.version)):
                puertos.append(nuevo)
    return replace(equipo, puertos=tuple(puertos + [a_puerto(t) for t in pendientes]))


def informe_solo_web(urls: Sequence[str], tecnologias: Sequence[Tecnologia], inicio: str,
                     respondidas: Optional[Sequence[str]] = None) -> Informe:
    """Para un análisis sin nmap: un equipo por web, con su puerto (estado «web») y sus tecnologías.
    Las webs que no aparecen en `respondidas` (las URL del JSON de WhatWeb) salen como equipos caídos."""
    vivos = None if respondidas is None else {_host_y_puerto(u) for u in respondidas}
    puertos: Dict[str, List[Puerto]] = {}
    caidos = set()
    for url in urls:
        host, numero = _host_y_puerto(url)
        if vivos is not None and (host, numero) not in vivos:
            caidos.add(host)
            continue
        lista = puertos.setdefault(host, [])
        if all(p.numero != numero for p in lista):
            lista.append(Puerto(numero, "tcp", SERVICIO, urlsplit(url).scheme, "", "", url, ()))
    hosts = [Host(h, (), "up", tuple(ps)) for h, ps in puertos.items()]
    hosts += [Host(h, (), "down", ()) for h in caidos if h not in puertos]
    return unir(Informe(tuple(hosts), "whatweb " + " ".join(urls), inicio, "Solo WhatWeb, sin nmap"), tecnologias)


def _host_y_puerto(url: str) -> Tuple[str, int]:
    partes = urlsplit(url)
    try:
        puerto = partes.port
    except ValueError:
        puerto = None
    return (partes.hostname or "").lower(), puerto or (443 if partes.scheme == "https" else 80)


def ruta_web_de(xml: Path) -> Path:
    """El resultado de WhatWeb que acompaña a un XML de nmap: «20261224-101500.web.json»."""
    return xml.with_name(xml.stem + EXTENSION)


def leer_escaneo(ruta: Path) -> Informe:
    """Un escaneo guardado: el XML de nmap (con lo de WhatWeb a su lado, si lo hay) o un análisis solo web."""
    ruta = Path(ruta)
    if ruta.name.endswith(EXTENSION):
        urls, tecnologias = leer_json(ruta)
        validas = [u for u in urls if _url_aceptable(u)]
        return informe_solo_web(validas, tecnologias, _fecha_de(ruta))
    informe = leer_archivo(ruta)
    web = ruta_web_de(ruta)
    try:
        if web.is_file() and web.stat().st_size > 0:
            informe = unir(informe, leer_json(web)[1])
    except (OSError, ValueError, RecursionError):
        pass                    # lo de WhatWeb es un añadido: si no se puede leer, se abre lo de nmap
    return informe


def _url_aceptable(url: str) -> bool:
    try:
        _validar_url(url)
    except ValueError:
        return False
    return True


def _fecha_de(ruta: Path) -> str:
    """«20261224-101500.web.json» → «2026-12-24 10:15:00»."""
    trozos = ruta.name.split(".")[0].split("-")
    if len(trozos) >= 2 and len(trozos[0]) == 8 and len(trozos[1]) == 6:
        d, h = trozos[0], trozos[1]
        return f"{d[:4]}-{d[4:6]}-{d[6:]} {h[:2]}:{h[2:4]}:{h[4:]}"
    return ""
