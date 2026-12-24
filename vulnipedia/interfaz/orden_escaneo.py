"""Ordenar el árbol de «Escanear» al pulsar una cabecera.

Se ordenan los puertos dentro de cada equipo y los CVE dentro de cada puerto; con las columnas de números
(riesgo, KEV, MSF, EPSS…) también los equipos, por su mejor puerto. Los puertos cerrados y los CVE ya
parcheados por la distribución quedan siempre al final de su grupo."""
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .. import inventario
from ..analisis import AnalisisServicio
from ..filtro import Resultado
from ..nmap_xml import Puerto
from ..riesgo import Riesgo
from ..versiones import clave

# Primer clic: de más a menos en estas columnas; en las de texto, de la A a la Z. El segundo clic invierte.
NUMERICAS = frozenset(("riesgo", "cve", "kev", "msf", "edb", "epss", "cvss"))
FLECHA = {True: " ▼", False: " ▲"}
NIVELES_RIESGO = 3                      # ALTA, MEDIA y BAJA: orden 0, 1 y 2


@dataclass(frozen=True)
class Orden:
    columna: str = ""
    descendente: bool = False

    @property
    def activo(self) -> bool:
        return bool(self.columna)

    def siguiente(self, columna: str) -> "Orden":
        if columna == self.columna:
            return Orden(columna, not self.descendente)
        return Orden(columna, columna in NUMERICAS)


def titulos(columnas: Sequence[Tuple[str, str, int]], orden: Orden) -> Dict[str, str]:
    """El título de cada cabecera, con la flecha en la que manda el orden."""
    return {nombre: titulo + (FLECHA[orden.descendente] if nombre == orden.columna else "")
            for nombre, titulo, _ancho in columnas}


Clave = Optional[tuple]                 # None: la fila no tiene ese dato y va detrás, en los dos sentidos


def _numero(valor: Optional[float]) -> Clave:
    return None if valor is None else (float(valor),)


def _texto(valor: Optional[str]) -> Clave:
    return (valor.lower(),) if valor else None


def _msf(r: Resultado) -> int:
    return 2 if r.cve.exploit_publico else (1 if r.cve.metasploit else 0)   # exploit > solo auxiliar > nada


def clave_cve(columna: str, r: Resultado) -> Clave:
    cve = r.cve
    claves: Dict[str, Callable[[], Clave]] = {
        "#0": lambda: clave(cve.id), "riesgo": lambda: _numero(cve.cvss),
        # «Servicio / gravedad» es de texto (A-Z en el primer clic): A-Z aquí es de más a menos grave.
        "servicio": lambda: _numero(-cve.cvss if cve.cvss is not None else None),
        "version": lambda: _texto(cve.cwes[0] if cve.cwes else None), "estado": lambda: _texto(r.motivo),
        "kev": lambda: (cve.kev,), "msf": lambda: (_msf(r),), "edb": lambda: (len(cve.exploitdb),),
        "epss": lambda: _numero(cve.epss), "cvss": lambda: _numero(cve.cvss)}
    return claves.get(columna, lambda: ())()


def clave_puerto(columna: str, puerto: Puerto, a: Optional[AnalisisServicio], riesgo: Optional[Riesgo]) -> Clave:
    if columna == "#0":
        return (puerto.numero, puerto.protocolo)
    if columna == "servicio":
        return _texto(puerto.servicio)
    if columna == "estado":
        return _texto(inventario.estado_puerto(puerto))
    if columna == "version":                        # «httpd 2.4.9» antes que «httpd 2.4.10»
        if not (puerto.producto or puerto.version):
            return None
        return ((puerto.producto or "").lower(), clave(puerto.version))
    if columna == "riesgo":
        return (float(NIVELES_RIESGO - riesgo.orden),) if riesgo else None
    if a is None:
        return None
    epss = [r.cve.epss for r in a.resultados if r.cve.epss is not None]
    numeros = {"cve": len(a.resultados), "kev": a.explotados, "msf": a.con_exploit, "edb": a.con_exploitdb,
               "epss": max(epss) if epss else None, "cvss": a.peor_cvss}
    return _numero(numeros.get(columna))


def _por_clave(lista: List[str], clave_de: Callable[[str], Clave], descendente: bool) -> List[str]:
    claves = {i: clave_de(i) for i in lista}
    con_dato = sorted((i for i in lista if claves[i] is not None), key=claves.__getitem__, reverse=descendente)
    return con_dato + [i for i in lista if claves[i] is None]


def ordenar(elementos: Iterable[str], clave_de: Callable[[str], Clave], al_final: Callable[[str], bool],
            descendente: bool) -> List[str]:
    """Ordena por la clave, estable. Detrás, los que no tienen el dato; y al final del todo, los `al_final`
    (puertos cerrados, CVE parcheados), ordenados igual entre ellos."""
    lista = list(elementos)
    return (_por_clave([i for i in lista if not al_final(i)], clave_de, descendente)
            + _por_clave([i for i in lista if al_final(i)], clave_de, descendente))


class OrdenEscaneo:
    """Mezcla para la pestaña «Escanear». Usa su `_arbol`, `_filas`, `_analisis`, `_riesgos` y `_posiciones`;
    `_original` guarda el sitio con el que se insertó cada fila, para deshacer empates siempre igual."""
    _orden: Orden = Orden()

    def _recordar_sitio(self, iid: str) -> None:
        self._original[iid] = len(self._original)

    def _ordenar(self, columna: str) -> None:
        self._orden = self._orden.siguiente(columna)
        self._pintar_cabeceras()
        self._reordenar()
        seleccion = self._arbol.selection()
        if seleccion:
            self._arbol.see(seleccion[0])            # la fila elegida sigue a la vista tras moverse

    def _quitar_orden(self) -> None:
        self._orden = Orden()
        self._pintar_cabeceras()

    def _pintar_cabeceras(self) -> None:
        for nombre, titulo in titulos(self._columnas_orden, self._orden).items():
            self._arbol.heading(nombre, text=titulo)

    def _por_original(self, iids: Iterable[str]) -> List[str]:
        return sorted(iids, key=lambda i: self._original.get(i, len(self._original)))

    def _reordenar(self, puerto: Optional[str] = None) -> None:
        """Todo el árbol, o solo lo que cambia cuando llegan los CVE de un puerto."""
        if not self._orden.activo:
            return
        por_equipo = self._puertos_por_equipo()
        if puerto is not None:
            self._ordenar_cves(puerto)
            equipo = self._posiciones[puerto][0]
            self._ordenar_puertos(equipo, por_equipo.get(equipo, []))
        else:
            for iid in self._posiciones:
                self._ordenar_cves(iid)
            for equipo, puertos in por_equipo.items():
                self._ordenar_puertos(equipo, puertos)
        self._ordenar_equipos(por_equipo)

    def _puertos_por_equipo(self) -> Dict[str, List[str]]:
        """Cada equipo con todos sus puertos, también los que el filtro tiene ocultos."""
        grupos: Dict[str, List[str]] = {i: [] for i, (_e, p, _r) in self._filas.items() if p is None}
        for iid, (padre, _n) in self._posiciones.items():
            grupos.setdefault(padre, []).append(iid)
        return grupos

    def _ordenar_cves(self, puerto: str) -> None:
        hijas = self._por_original(self._arbol.get_children(puerto))
        ordenadas = ordenar(hijas, lambda i: clave_cve(self._orden.columna, self._filas[i][2]),
                            lambda i: bool(self._filas[i][2].cve.backport), self._orden.descendente)
        for sitio, iid in enumerate(ordenadas):
            self._arbol.move(iid, puerto, sitio)

    def _clave_puerto(self, iid: str) -> Clave:
        equipo, puerto, _r = self._filas[iid]
        hecho = self._analisis.get(inventario.clave_servicio(equipo, puerto))
        return clave_puerto(self._orden.columna, puerto, hecho, self._riesgos.get(iid))

    def _ordenar_puertos(self, equipo: str, puertos: List[str]) -> None:
        """También los ocultos por el filtro: al volver a enseñarlos, van a su sitio en el orden."""
        todos = self._por_original(puertos)
        ordenados = ordenar(todos, self._clave_puerto, lambda i: self._filas[i][1].estado != "open",
                            self._orden.descendente)
        base = min((self._posiciones[i][1] for i in ordenados), default=0)
        self._posiciones.update({iid: (equipo, base + n) for n, iid in enumerate(ordenados)})
        visibles = set(self._arbol.get_children(equipo))
        for sitio, iid in enumerate(i for i in ordenados if i in visibles):
            self._arbol.move(iid, equipo, sitio)

    def _ordenar_equipos(self, por_equipo: Dict[str, List[str]]) -> None:
        """Con un número, el equipo con el mejor puerto visible va antes; con texto, quedan como en el XML."""
        en_orden = self._por_original(por_equipo)
        if self._orden.columna in NUMERICAS:
            def mejor(equipo: str) -> Clave:
                claves = [c for c in map(self._clave_puerto, self._arbol.get_children(equipo)) if c is not None]
                return max(claves) if claves else None
            en_orden = ordenar(en_orden, mejor, lambda _i: False, self._orden.descendente)
        for sitio, iid in enumerate(en_orden):
            self._arbol.move(iid, "", sitio)

    def _reordenar_equipos(self) -> None:
        """Tras cambiar el filtro: los puertos que se ven son otros."""
        if self._orden.activo:
            self._ordenar_equipos(self._puertos_por_equipo())
