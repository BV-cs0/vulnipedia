"""Lanzar nmap con detección de versiones (-sV) sin pasar por una consola.

Lo que escribe la persona nunca llega a una consola: la orden se pasa como lista a `subprocess` y cada
objetivo se valida antes. Un objetivo que empiece por «-» sería una opción de nmap (`-oN /ruta`, `--script`),
así que se rechaza.
"""
import html
import ipaddress
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from .rutas import carpeta_datos

# Cada perfil rellena el campo «Opciones», que la persona puede cambiar a su gusto (p. ej. «-p- -sV --open»).
PERFILES: Dict[str, str] = {
    "Rápido (-sV, 1000 puertos)": "-sV -T4 --top-ports 1000 --open",
    "Estándar (-sC -sV)": "-sC -sV -T4 --open",
    "Completo (todos los puertos)": "-sV -sC -T4 -p- --open",
    "Discreto (más lento)": "-sV -T2 --top-ports 1000 --open",
}
PERSONALIZADO = "Personalizado"
MAX_OPCIONES = 400                    # caracteres
# La app decide dónde se guarda el resultado y de dónde salen los objetivos: estas opciones chocan con eso.
# nmap entiende «-oN», «--oN», «-o archivo», abreviaturas («--stat») y letras juntas («-niarchivo»):
# por eso se mira el nombre sin guiones y por prefijos, no una lista de textos exactos.
_SALIDA = "la app guarda ella misma el resultado (-oX), no se pueden poner otras salidas (-oN, -oG, -oA, -o…)"
_ENTRADA = "los objetivos van en el campo «Objetivo» (-iL lee otra lista y -iR escanea equipos al azar de Internet)"
_SIN_ARGUMENTO = "46AFfnRrVvdqhI"          # letras sueltas que pueden ir juntas antes de otra («-nvo archivo»)
_TERMINAN = ("help", "version", "resume")   # salen sin escanear o sin el XML que espera la app
_CON_VALOR = frozenset(("-p", "-T", "--top-ports", "--script", "--script-args", "-e", "--max-retries",
                        "--host-timeout", "--min-rate", "--max-rate", "-D", "-S", "--source-port", "-g",
                        "--data-length", "--ttl", "--exclude", "--version-intensity", "-sI", "--dns-servers",
                        "--scan-delay", "--max-scan-delay", "--min-hostgroup", "--max-hostgroup",
                        "--min-parallelism", "--max-parallelism", "--initial-rtt-timeout", "--max-rtt-timeout",
                        "--min-rtt-timeout", "--ip-options"))
# El historial también puede contener opciones antiguas que aquí no aceptan valor separado.
_PIDEN_VALOR = frozenset(o.lstrip("-") for o in _CON_VALOR).union((
    "b", "M", "m", "P", "s", "stylesheet", "datadir", "servicedb", "versiondb", "script-args-file",
    "excludefile", "exclude-ports", "port-ratio", "data", "data-string", "spoof-mac", "proxies", "mtu",
    "script-timeout", "scanflags"))
_SONDAS = ("-PS", "-PA", "-PU")
MAX_OBJETIVOS = 64
ESPERA_CANCELAR = 3.0
MASCARA_MINIMA = {4: 16, 6: 112}      # como mucho 65 536 direcciones por red: «0.0.0.0/0» es todo Internet

_RE_NOMBRE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})$")
_RE_RANGO = re.compile(r"^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.)([0-9]{1,3})-([0-9]{1,3})$")
_RE_PROGRESO = re.compile(r"^(.+?) Timing: About (\d+(?:\.\d+)?)% done")


_RUTAS_WINDOWS = ("ProgramFiles(x86)", "ProgramFiles")      # el instalador de nmap.org no lo pone en el PATH


def localizar_nmap(entorno: Optional[Dict[str, str]] = None, plataforma: str = sys.platform) -> Optional[str]:
    encontrado = shutil.which("nmap")
    if encontrado or plataforma != "win32":
        return encontrado
    entorno = os.environ if entorno is None else entorno
    for variable in _RUTAS_WINDOWS:
        base = entorno.get(variable)
        if base and (Path(base) / "Nmap" / "nmap.exe").is_file():
            return str(Path(base) / "Nmap" / "nmap.exe")
    return None


def _es_ip(texto: str) -> bool:
    try:
        ipaddress.ip_address(texto)
        return True
    except ValueError:
        return False


def familia(objetivo: str) -> int:
    """6 si es IPv6 (dirección o red), 4 en lo demás (IPv4, rangos y nombres de equipo)."""
    return 6 if ":" in objetivo else 4


def _red_valida(objetivo: str) -> bool:
    base, _, mascara = objetivo.partition("/")
    if not (mascara.isascii() and mascara.isdigit()):
        return False
    try:
        red = ipaddress.ip_network(f"{base}/{mascara}", strict=False)
    except ValueError:
        return False
    if red.prefixlen < MASCARA_MINIMA[red.version]:
        raise ValueError(f"«{objetivo}» es una red demasiado grande: como mucho /{MASCARA_MINIMA[red.version]} "
                         f"({2 ** (red.max_prefixlen - MASCARA_MINIMA[red.version])} direcciones).")
    return True


def _objetivo_valido(objetivo: str) -> bool:
    if objetivo.startswith("-") or not objetivo.isascii():
        return False
    if _es_ip(objetivo):
        return True
    if "/" in objetivo:
        return _red_valida(objetivo)
    rango = _RE_RANGO.match(objetivo)
    if rango:
        inicio, fin = int(rango.group(2)), int(rango.group(3))
        return _es_ip(rango.group(1) + rango.group(2)) and inicio <= fin <= 255
    return bool(_RE_NOMBRE.match(objetivo)) and not objetivo.endswith("-")


def validar_objetivos(texto: str) -> Tuple[str, ...]:
    """«10.10.11.42, 192.168.1.0/24 servidor.local» → sus objetivos, o ValueError con el que no vale."""
    objetivos = tuple(o for o in re.split(r"[\s,]+", texto.strip()) if o)
    if not objetivos:
        raise ValueError("Escribe al menos un objetivo: una IP, una red (192.168.1.0/24) o un nombre de equipo.")
    if len(objetivos) > MAX_OBJETIVOS:
        raise ValueError(f"Como mucho {MAX_OBJETIVOS} objetivos por escaneo (has escrito {len(objetivos)}).")
    for objetivo in objetivos:
        if not _objetivo_valido(objetivo):
            raise ValueError(f"«{objetivo[:60]}» no es una IP, una red ni un nombre de equipo válido.")
    if len({familia(o) for o in objetivos}) > 1:
        raise ValueError("nmap no mezcla IPv4 e IPv6 en un mismo escaneo: lánzalos por separado.")
    return objetivos


def leer_opciones(texto: str) -> List[str]:
    """«-p- -sV --open» → ["-p-", "-sV", "--open"]. ValueError si choca con lo que hace la app.
    Solo se aceptan valores separados tras opciones conocidas. Los objetivos se validan aparte."""
    if len(texto) > MAX_OPCIONES:
        raise ValueError(f"Las opciones de nmap no pueden pasar de {MAX_OPCIONES} caracteres.")
    if any(ord(c) < 32 for c in texto):
        raise ValueError("Las opciones de nmap van en una sola línea.")
    try:
        opciones = shlex.split(texto, posix=True)
    except ValueError as e:
        raise ValueError(f"No se entienden las opciones de nmap ({e}): revisa las comillas.") from e
    validadas: List[str] = []
    anterior = ""
    for opcion in opciones:
        if not opcion or opcion == "-":
            raise ValueError("Hay una opción de nmap vacía o incompleta.")
        if not opcion.startswith("-"):
            if anterior in _SONDAS and re.fullmatch(r"[0-9]+(?:[-,][0-9]+)*", opcion):
                # nmap espera estos puertos unidos a la opción. Separados serían otro objetivo.
                validadas[-1] += opcion
                anterior = ""
                continue
            if anterior not in _CON_VALOR:
                raise ValueError(f"Quita «{opcion[:60]}»: los objetivos van en el campo «Objetivo».")
        elif anterior in _CON_VALOR:
            raise ValueError(f"A «{anterior}» le falta su valor.")
        problema = _problema_de_opcion(opcion)
        if problema:
            raise ValueError(f"Quita «{opcion[:60]}»: {problema}.")
        validadas.append(opcion)
        anterior = opcion
    if opciones and opciones[-1].startswith("-") and "=" not in opciones[-1] \
            and opciones[-1].lstrip("-") in _PIDEN_VALOR:
        raise ValueError(f"A «{opciones[-1][:60]}» le falta su valor (por ejemplo «-p 1-1000»).")
    return validadas


def _problema_de_opcion(opcion: str) -> str:
    """Por qué no vale una opción, o "" si vale. Los valores se comprueban en leer_opciones."""
    if not opcion.startswith("-") or opcion == "-":
        return ""
    nombre = opcion.lstrip("-").split("=", 1)[0]
    if not nombre:
        return "la app pone ella misma los objetivos al final de la orden"
    if nombre.startswith("o") and not (len(nombre) >= 2 and any(t.startswith(nombre) or nombre.startswith(t)
                                                                for t in ("open", "osscan-limit", "osscan-guess"))):
        return _SALIDA
    if nombre.startswith("i") and not nombre.startswith("ip") and opcion.split("=", 1)[0] != "--initial-rtt-timeout":
        return _ENTRADA
    if len(nombre) >= 3 and "stats-every".startswith(nombre):
        return "la app ya lo pone para la barra de progreso"
    if nombre in ("h", "V") or any(len(nombre) >= 3 and t.startswith(nombre) for t in _TERMINAN):
        return "con ella nmap no escanea o no deja el XML que lee la app"
    if not opcion.startswith("--"):
        sueltas = len(nombre) - len(nombre.lstrip(_SIN_ARGUMENTO + "0123456789"))     # «-d9o» = -d9 -o
        if 0 < sueltas < len(nombre) and nombre[sueltas] in "oi":
            return _SALIDA if nombre[sueltas] == "o" else _ENTRADA
    return ""


def detecta_versiones(opciones: Sequence[str]) -> bool:
    """Si nmap va a sacar versiones (-sV, -sCV, -A): sin ellas no se pueden buscar CVE."""
    return any(o == "-A" or (o.startswith("-s") and not o.startswith("--") and "V" in o[2:]) for o in opciones)


def construir_orden(ejecutable: Sequence[str], objetivos: Sequence[str], opciones: Sequence[str],
                    salida_xml: Path) -> List[str]:
    """Lo de la app va antes que las opciones de la persona: así una opción suya no se «come» el -oX."""
    seis = ["-6"] if any(familia(o) == 6 for o in objetivos) and "-6" not in opciones else []
    return [*ejecutable, *seis, "--stats-every", "5s", "-oX", str(salida_xml), *opciones, *objetivos]


def progreso_de_linea(linea: str) -> Optional[Tuple[str, float]]:
    """«Service scan Timing: About 52.17% done; ETC…» → («Service scan», 52.17)."""
    encontrado = _RE_PROGRESO.match(linea.strip())
    return (encontrado.group(1), float(encontrado.group(2))) if encontrado else None


def ruta_nueva_xml(carpeta: Optional[Path] = None, extension: str = ".xml") -> Path:
    """Crea vacío carpeta_datos()/escaneos/AAAAMMDD-HHMMSS.xml, solo legible por la persona (0600 en Linux;
    nmap lo sobrescribe y conserva los permisos). Nunca pisa uno anterior del mismo segundo."""
    carpeta = carpeta or carpeta_datos() / "escaneos"
    carpeta.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        carpeta.chmod(0o700)
    base = time.strftime("%Y%m%d-%H%M%S")
    for n in range(1, 1000):
        nombre = base if n == 1 else f"{base}-{n}"
        ruta = carpeta / f"{nombre}{extension}"
        # Un análisis solo web no puede llevarse el nombre de un XML (se tomaría por su WhatWeb), ni al revés.
        if any((carpeta / f"{nombre}{otra}").exists() for otra in (".xml", ".web.json") if otra != extension):
            continue
        try:
            os.close(os.open(ruta, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        except FileExistsError:
            continue
        return ruta
    raise OSError(f"No se ha podido crear el archivo del escaneo en {carpeta}.")


_RE_ARGS = re.compile(r'<nmaprun[^>]*\sargs="([^"]*)"')
MAX_HISTORIAL = 40


def escaneos_guardados(carpeta: Optional[Path] = None) -> List[Path]:
    """Los escaneos anteriores, del más reciente al más antiguo: los XML de nmap y los análisis solo web
    («….web.json» sin XML al lado; los que lo tienen se abren junto con su XML)."""
    carpeta = carpeta or carpeta_datos() / "escaneos"
    try:
        archivos = [r for r in carpeta.glob("*.xml") if r.is_file() and r.stat().st_size > 0]
        archivos += [r for r in carpeta.glob("*.web.json") if r.is_file() and r.stat().st_size > 0
                     and not (carpeta / (r.name[:-len(".web.json")] + ".xml")).exists()]
    except OSError:
        return []
    return sorted(archivos, key=lambda r: r.name, reverse=True)[:MAX_HISTORIAL]


_RE_TARGET = re.compile(r'"target"\s*:\s*"([^"]{1,200})"')
_RE_URL_SEGURA = re.compile(r"^https?://[A-Za-z0-9.:\[\]/_~%-]+$")


def objetivos_de_escaneo(ruta: Path) -> str:
    """«10.0.2.5» sacado de la orden guardada en el XML (lo que va detrás de «-oX archivo»)."""
    try:
        with Path(ruta).open("r", encoding="utf-8", errors="replace") as archivo:
            cabecera = archivo.read(8192)
    except OSError:
        return ""
    if Path(ruta).name.endswith(".web.json"):
        webs = [w for w in dict.fromkeys(_RE_TARGET.findall(cabecera)) if _RE_URL_SEGURA.match(w)]
        return ("web: " + " ".join(webs))[:80] if webs else "web"
    encontrado = _RE_ARGS.search(cabecera)
    if not encontrado:
        return ""
    trozos = html.unescape(encontrado.group(1)).split()
    if "-oX" not in trozos:
        return ""
    # La app pone «-oX archivo» y, tras las opciones de la persona, los objetivos: los que no empiezan por «-».
    resto = trozos[trozos.index("-oX") + 2:]
    objetivos = [t for n, t in enumerate(resto) if not t.startswith("-")
                 and not (n and resto[n - 1].lstrip("-") in _PIDEN_VALOR)]
    return " ".join(objetivos)[:80]


def nombre_de_escaneo(ruta: Path) -> str:
    """«23/12 18:01:59 · 127.0.0.1» para la lista del historial."""
    base = ruta.name.split(".")[0].split("-")
    fecha = (f"{base[0][6:8]}/{base[0][4:6]} {base[1][:2]}:{base[1][2:4]}:{base[1][4:6]}"
             if len(base) >= 2 and len(base[0]) == 8 and len(base[1]) == 6 else ruta.stem)
    objetivos = objetivos_de_escaneo(ruta)
    return f"{fecha} · {objetivos}" if objetivos else fecha


class Escaneo:
    """Un nmap en marcha. `al_linea` y `al_terminar` se llaman desde un hilo aparte."""

    def __init__(self, orden: Sequence[str], al_linea: Callable[[str], None], al_terminar: Callable[[int], None]):
        extra = {"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}
        self._proceso = subprocess.Popen(list(orden), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                         stdin=subprocess.DEVNULL, text=True, encoding="utf-8",
                                         errors="replace", **extra)
        self.cancelado = False
        self._hilo = threading.Thread(target=self._leer, args=(al_linea, al_terminar), daemon=True)
        self._hilo.start()

    def _leer(self, al_linea: Callable[[str], None], al_terminar: Callable[[int], None]) -> None:
        assert self._proceso.stdout is not None
        with self._proceso.stdout as salida:
            for linea in salida:
                al_linea(linea.rstrip("\r\n"))
        al_terminar(self._proceso.wait())

    @property
    def en_marcha(self) -> bool:
        return self._proceso.poll() is None or self._hilo.is_alive()

    def cancelar(self) -> None:
        """Pide a nmap que pare; si a los 3 s sigue vivo, lo mata. No bloquea a quien llama."""
        if self._proceso.poll() is not None:
            return
        self.cancelado = True
        self._proceso.terminate()
        threading.Thread(target=self._rematar, daemon=True).start()

    def _rematar(self) -> None:
        try:
            self._proceso.wait(ESPERA_CANCELAR)
        except subprocess.TimeoutExpired:
            self._proceso.kill()

    def esperar(self, tiempo: Optional[float] = None) -> None:
        self._hilo.join(tiempo)
