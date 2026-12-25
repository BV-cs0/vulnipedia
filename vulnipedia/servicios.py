"""Junta NVD, KEV, la wiki y los hallazgos para la interfaz, y ejecuta las consultas en segundo plano.

tkinter no se puede tocar desde otros hilos: las tareas van en hilos aparte y dejan el resultado en una
cola que la ventana revisa cada 100 ms (`atender`).
"""
import queue
import sqlite3
import threading
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple, Union

from . import ajustes as modulo_ajustes
from .cache import Cache
from .base_local import BaseLocal
from .fuente_nvd import FuenteNvd
from .filtro import Objetivo, Resultado, filtrar
from .hallazgos import Hallazgos
from .kev import CatalogoKev, ErrorKev
from .backports import Backports, paquete_de_nmap
from .epss import FuenteEpss
from .exploitdb import CatalogoExploitDb
from .metasploit import CatalogoMetasploit
from .modelos import Cve, Rama
from .nmap_xml import Puerto
from .revisiones import Clave, Revision, Revisiones
from .nvd import ClienteNvd
from .rutas import carpeta_ajustes, carpeta_cache, carpeta_datos
from .wiki import Wiki


MAX_AVISOS_POR_VUELTA = 500


@dataclass(frozen=True)
class Busqueda:
    objetivo: Objetivo
    producto: str                # «Drupal»
    version: str                 # «8.5.0» o «8.5.0 rc1»
    cves: tuple                  # todos los CVE de la versión, ya marcados con KEV
    aviso_kev: str               # mensaje si no se pudo cargar la lista KEV

    @property
    def titulo(self) -> str:
        return f"{self.producto} {self.version}"

    @property
    def es_rama(self) -> bool:
        return isinstance(self.objetivo, Rama)

    def resultados(self, mostrar_dudosos: bool = False, solo_kev: bool = False,
                   cwe: Optional[str] = None) -> List[Resultado]:
        return filtrar(self.cves, self.objetivo, mostrar_dudosos, solo_kev, cwe)


def _abrir_revisiones(ruta: Path) -> Optional[Revisiones]:
    """Si la base de revisiones está dañada o bloqueada, la app abre igual (sin poder marcar CVE)."""
    try:
        return Revisiones(ruta)
    except (OSError, sqlite3.Error):
        return None


class Servicios:
    def __init__(self, nvd: Union[ClienteNvd, FuenteNvd], kev: CatalogoKev, wiki: Wiki, hallazgos: Hallazgos,
                 metasploit: Optional[CatalogoMetasploit] = None, exploitdb: Optional[CatalogoExploitDb] = None,
                 epss: Optional[FuenteEpss] = None, backports: Optional[Backports] = None,
                 revisiones: Optional[Revisiones] = None):
        """Los catálogos opcionales que falten no marcan nada (así las pruebas no tocan la red ni el disco)."""
        self.nvd = nvd
        self.base_local = nvd.local if isinstance(nvd, FuenteNvd) else None
        self.kev = kev
        self.metasploit = metasploit if metasploit is not None else CatalogoMetasploit(buscar=False)
        self.exploitdb = exploitdb if exploitdb is not None else CatalogoExploitDb(buscar=False)
        self.epss = epss
        self.backports = backports
        self.revisiones = revisiones
        self.wiki = wiki
        self.hallazgos = hallazgos
        self._cola: "queue.Queue[Callable[[], None]]" = queue.Queue()

    @classmethod
    def por_defecto(cls) -> "Servicios":
        ajustes = modulo_ajustes.leer(ruta_ajustes())
        cache = Cache(carpeta_cache())
        base = BaseLocal(carpeta_datos() / "nvd-local.db")
        fuente = FuenteNvd(ClienteNvd(cache, ajustes.clave_api_nvd), base, ajustes.modo_nvd)
        servicios = cls(fuente, CatalogoKev(cache, sin_conexion=lambda: servicios.nvd.modo == "sin_conexion"),
                        Wiki.cargar(), Hallazgos(carpeta_datos() / "hallazgos.db"),
                        CatalogoMetasploit(carpeta_cache() / "metasploit-indice.json"),
                        CatalogoExploitDb(carpeta_cache() / "exploitdb-indice.json"),
                        FuenteEpss(cache, base=base, usar_local=lambda: servicios.nvd.usa_local),
                        Backports(cache, sin_conexion=lambda: servicios.nvd.modo == "sin_conexion"),
                        _abrir_revisiones(carpeta_datos() / "revisiones.db"))
        return servicios

    def cambiar_modo(self, modo: str) -> None:
        fuente = self.nvd if isinstance(self.nvd, FuenteNvd) else FuenteNvd(self.nvd, self.base_local)
        nueva = fuente.con_modo(modo)
        actuales = modulo_ajustes.leer(ruta_ajustes())
        modulo_ajustes.guardar(ruta_ajustes(), replace(actuales, modo_nvd=modo))
        self.nvd = nueva

    def cambiar_clave_api(self, clave: str) -> None:
        actuales = modulo_ajustes.leer(ruta_ajustes())
        modulo_ajustes.guardar(ruta_ajustes(), replace(actuales, clave_api_nvd=clave.strip()))
        self.nvd = self.nvd.con_clave(clave)

    # ---------- hilos y cola ----------

    def en_segundo_plano(self, tarea: Callable[[], Any], al_acabar: Callable[[Any], None],
                         al_fallar: Callable[[Exception], None]) -> threading.Thread:
        """Ejecuta `tarea` en otro hilo; `al_acabar`/`al_fallar` se llaman luego desde el hilo de la ventana."""

        def ejecutar() -> None:
            try:
                resultado = tarea()
            except Exception as e:       # noqa: BLE001 - se le pasa a la interfaz para que lo enseñe
                self._cola.put(lambda e=e: al_fallar(e))
                return
            self._cola.put(lambda: al_acabar(resultado))

        hilo = threading.Thread(target=ejecutar, daemon=True)
        hilo.start()
        return hilo

    def avisar(self, funcion: Callable[[], None]) -> None:
        """Para que otro hilo pida algo a la ventana (mensajes de progreso, aviso de versión)."""
        self._cola.put(funcion)

    def atender(self, al_fallar: Callable[[Exception], None]) -> None:
        """Lo llama la ventana: ejecuta lo que hayan dejado los hilos. Si una de esas funciones falla,
        se avisa con `al_fallar` y se sigue con las demás (la cola nunca se queda atascada)."""
        for _ in range(MAX_AVISOS_POR_VUELTA):     # si un hilo manda sin parar (nmap -d9), la ventana sigue viva
            try:
                funcion = self._cola.get_nowait()
            except queue.Empty:
                return
            try:
                funcion()
            except Exception as e:      # noqa: BLE001 - un fallo de la interfaz no debe parar la cola
                al_fallar(e)

    # ---------- consultas ----------

    def _marcar_kev(self, cves: List[Cve], refrescar: bool) -> Tuple[List[Cve], str]:
        """Los mismos CVE con la marca de KEV, y un aviso si no se pudo cargar la lista."""
        aviso = ""
        try:
            if refrescar or not self.kev.cargado:
                self.kev.cargar(refrescar)
        except ErrorKev as e:
            aviso = f"{e} Se usa la que ya estaba descargada." if self.kev.cargado else \
                f"{e} Los CVE salen sin la marca de explotado."
        aviso_kev = getattr(self.kev, "aviso", "")
        if isinstance(aviso_kev, str) and aviso_kev:
            aviso = aviso_kev        # «Sin conexión: se usa la lista KEV descargada el …»
        explotados = self.kev.ids_explotados() if self.kev.cargado else set()
        marcados = [self._con_catalogos(c.con_kev(c.id in explotados)) for c in cves]
        marcados, aviso_epss = self._con_epss(marcados)
        avisos = (aviso, self.metasploit.aviso, self.exploitdb.aviso, aviso_epss)
        return marcados, " ".join(dict.fromkeys(a for a in avisos if a))

    def _con_catalogos(self, cve: Cve) -> Cve:
        """Metasploit y Exploit-DB, leídos de los catálogos que hay en el propio equipo."""
        modulos = tuple(m.nombre for m in self.metasploit.modulos(cve.id))
        return cve.con_metasploit(modulos).con_exploitdb(tuple(e.id for e in self.exploitdb.exploits(cve.id)))

    def _con_epss(self, cves: List[Cve]) -> Tuple[List[Cve], str]:
        if self.epss is None or not cves:
            return cves, ""
        puntuaciones, aviso = self.epss.puntuaciones([c.id for c in cves])
        marcados = [c.con_epss(puntuaciones[c.id].probabilidad, puntuaciones[c.id].percentil)
                    if c.id in puntuaciones else c for c in cves]
        return marcados, aviso

    def marcar_backports(self, puerto: Puerto, cve_ids: List[str]) -> Tuple[Dict[str, str], str]:
        """Qué CVE ya corrige el paquete de Debian/Ubuntu que dice nmap («7.2p2 Ubuntu 4ubuntu2.10»)."""
        paquete = paquete_de_nmap(puerto.producto, puerto.version)
        if self.backports is None or paquete is None:
            return {}, ""
        return self.backports.corregidos(paquete, cve_ids)

    def revisiones_de(self, hosts: Iterable[str]) -> Dict[Clave, Revision]:
        if self.revisiones is None:
            return {}
        try:
            return self.revisiones.de_equipos(list(hosts))
        except (OSError, ValueError, sqlite3.Error):
            return {}                 # sin la base de revisiones, el escaneo se ve igual (sin marcas)

    def marcar_kev(self, cves: List[Cve]) -> Tuple[List[Cve], str]:
        """Para el análisis de un escaneo: la lista KEV se descarga una vez y luego se reutiliza."""
        return self._marcar_kev(cves, False)

    def buscar_cves(self, objetivo: Objetivo, producto: str, version: str, refrescar: bool = False,
                    progreso: Optional[Callable[[str], None]] = None) -> Busqueda:
        """Los CVE de una versión exacta (Cpe) o de toda una rama (Rama, «8.x»)."""
        if isinstance(objetivo, Rama):
            cves = self.nvd.cves_de_rama(objetivo, refrescar, progreso)
        else:
            cves = self.nvd.cves_de_version(objetivo, refrescar, progreso)
        if progreso:
            progreso("Cruzando con la lista KEV de la CISA…")
        cves, aviso = self._marcar_kev(cves, refrescar)
        return Busqueda(objetivo, producto, version, tuple(cves), aviso)

    def buscar_cve(self, cve_id: str, refrescar: bool = False) -> Tuple[Optional[Cve], str]:
        """El CVE (o None si NVD no lo tiene) y un aviso si no se pudo cargar la lista KEV."""
        cve = self.nvd.cve(cve_id, refrescar)
        if cve is None:
            return None, ""
        marcados, aviso = self._marcar_kev([cve], refrescar)
        return marcados[0], aviso


def ruta_ajustes() -> Path:
    return carpeta_ajustes() / "ajustes.json"
