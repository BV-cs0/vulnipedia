"""Qué ha cambiado entre dos escaneos del mismo objetivo: equipos, puertos, servicios, CVE y riesgo.

Solo cuentan los puertos abiertos. Las tecnologías que ha visto WhatWeb (protocolo «web:…») se comparan
como un puerto más: aparecen, desaparecen o cambian de versión igual que un servicio de nmap.
"""
import unicodedata
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .analisis import BUSCANDO, CON_CVE, ERROR, SIN_CVE, AnalisisServicio
from .inventario import (Analisis, _literal, clave_servicio, destino, es_tecnologia, nombre_puerto,
                         titulo_equipo)
from .modelos import Cve
from .nmap_xml import Host, Informe, Puerto
from .riesgo import NIVELES, evaluar

ABIERTOS = ("open", "web")             # «web»: la web de un análisis sin nmap, que WhatWeb sí ha visto
CAMPOS = (("servicio", "servicio"), ("producto", "producto"), ("version", "versión"))
CONCLUYENTES = (CON_CVE, SIN_CVE)      # con un error de NVD no se sabe qué CVE tiene: no se compara
MAX_CVE_POR_PUERTO = 10
NUEVO, CERRADO, CAMBIO, MEJOR, PEOR = "nuevo", "cerrado", "cambio", "mejor", "peor"

ClavePuerto = Tuple[int, str]


@dataclass(frozen=True)
class CambioServicio:
    campo: str                          # «servicio», «producto» o «versión»
    antes: str
    despues: str


@dataclass(frozen=True)
class PuertoNuevo:
    puerto: Puerto
    cves: Tuple[Cve, ...] = ()
    riesgo: str = ""                    # «alta», «media», «baja» o «» si no hay análisis


@dataclass(frozen=True)
class CambioPuerto:
    """Un puerto abierto en los dos escaneos. Los riesgos quedan en «» si falta alguno de los análisis."""
    antes: Puerto
    despues: Puerto
    servicio: Tuple[CambioServicio, ...] = ()
    cves_nuevos: Tuple[Cve, ...] = ()
    cves_resueltos: Tuple[Cve, ...] = ()
    riesgo_antes: str = ""
    riesgo_despues: str = ""

    @property
    def cambia_riesgo(self) -> bool:
        return bool(self.riesgo_antes and self.riesgo_despues) and self.riesgo_antes != self.riesgo_despues

    @property
    def empeora(self) -> bool:
        return self.cambia_riesgo and NIVELES.index(self.riesgo_despues) < NIVELES.index(self.riesgo_antes)

    @property
    def vacio(self) -> bool:
        return not (self.servicio or self.cves_nuevos or self.cves_resueltos or self.cambia_riesgo)


@dataclass(frozen=True)
class CambiosEquipo:
    equipo: Host                        # tal como está en el escaneo de después
    abiertos: Tuple[PuertoNuevo, ...] = ()
    cerrados: Tuple[Puerto, ...] = ()
    cambiados: Tuple[CambioPuerto, ...] = ()

    @property
    def vacio(self) -> bool:
        return not (self.abiertos or self.cerrados or self.cambiados)


@dataclass(frozen=True)
class Cambios:
    equipos_nuevos: Tuple[Host, ...] = ()
    equipos_caidos: Tuple[Host, ...] = ()          # respondían antes y ahora no
    equipos: Tuple[CambiosEquipo, ...] = ()        # solo los que están en los dos y tienen algún cambio

    @property
    def vacio(self) -> bool:
        return not (self.equipos_nuevos or self.equipos_caidos or self.equipos)


def _clave_equipo(equipo: Host) -> str:
    return equipo.direccion or next(iter(equipo.nombres), "")


def _activos(informe: Informe) -> Dict[str, Host]:
    return {_clave_equipo(h): h for h in informe.hosts if h.estado == "up" and _clave_equipo(h)}


def _abiertos(equipo: Host) -> Dict[ClavePuerto, Puerto]:
    return {(p.numero, p.protocolo): p for p in equipo.puertos if p.estado in ABIERTOS}


def _analisis_de(analisis: Analisis, equipo: Host, puerto: Puerto) -> Optional[AnalisisServicio]:
    return analisis.get(clave_servicio(equipo, puerto))


def _riesgo(a: Optional[AnalisisServicio]) -> str:
    """El nivel de riesgo, o «» si no hay análisis o NVD no ha respondido (sería un «baja» engañoso)."""
    return evaluar(a).nivel if a is not None and a.estado not in (ERROR, BUSCANDO) else ""


def _diferencia(a: Optional[AnalisisServicio], b: Optional[AnalisisServicio]) -> Tuple[Tuple[Cve, ...], ...]:
    """(los CVE de b que no están en a, los de a que no están en b), si los dos análisis son fiables."""
    if a is None or b is None or a.estado not in CONCLUYENTES or b.estado not in CONCLUYENTES:
        return (), ()
    ids_a = {r.cve.id for r in a.resultados}
    ids_b = {r.cve.id for r in b.resultados}
    return (tuple(r.cve for r in b.resultados if r.cve.id not in ids_a),
            tuple(r.cve for r in a.resultados if r.cve.id not in ids_b))


def _cambio_puerto(antes: Tuple[Host, Puerto, Analisis], despues: Tuple[Host, Puerto, Analisis]) -> CambioPuerto:
    (equipo_a, pa, analisis_a), (equipo_d, pd, analisis_d) = antes, despues
    servicio = tuple(CambioServicio(nombre, getattr(pa, campo), getattr(pd, campo))
                     for campo, nombre in CAMPOS if getattr(pa, campo) != getattr(pd, campo))
    aa, ad = _analisis_de(analisis_a, equipo_a, pa), _analisis_de(analisis_d, equipo_d, pd)
    nuevos, resueltos = _diferencia(aa, ad)
    return CambioPuerto(pa, pd, servicio, nuevos, resueltos, _riesgo(aa), _riesgo(ad))


def _puerto_nuevo(equipo: Host, puerto: Puerto, analisis: Analisis) -> PuertoNuevo:
    a = _analisis_de(analisis, equipo, puerto)
    cves = tuple(r.cve for r in a.resultados) if a is not None and a.estado in CONCLUYENTES else ()
    return PuertoNuevo(puerto, cves, _riesgo(a))


def _cambios_equipo(antes: Host, despues: Host, analisis_a: Analisis, analisis_d: Analisis) -> CambiosEquipo:
    pa, pd = _abiertos(antes), _abiertos(despues)
    abiertos = tuple(_puerto_nuevo(despues, pd[c], analisis_d) for c in sorted(pd.keys() - pa.keys()))
    cerrados = tuple(pa[c] for c in sorted(pa.keys() - pd.keys()))
    comunes = (_cambio_puerto((antes, pa[c], analisis_a), (despues, pd[c], analisis_d))
               for c in sorted(pa.keys() & pd.keys()))
    return CambiosEquipo(despues, abiertos, cerrados, tuple(c for c in comunes if not c.vacio))


def comparar(antes: Informe, despues: Informe, analisis_antes: Optional[Analisis] = None,
             analisis_despues: Optional[Analisis] = None) -> Cambios:
    """Las diferencias de `despues` respecto a `antes`. Los equipos se emparejan por dirección (o por su
    primer nombre si no tienen) y los puertos por número y protocolo."""
    analisis_a, analisis_d = analisis_antes or {}, analisis_despues or {}
    vivos_a, vivos_d = _activos(antes), _activos(despues)
    nuevos = tuple(h for c, h in vivos_d.items() if c not in vivos_a)
    caidos = tuple(h for c, h in vivos_a.items() if c not in vivos_d)
    comunes = (_cambios_equipo(vivos_a[c], h, analisis_a, analisis_d) for c, h in vivos_d.items() if c in vivos_a)
    return Cambios(nuevos, caidos, tuple(e for e in comunes if not e.vacio))


# --- Texto -------------------------------------------------------------------------------------------------

def _plano(texto: str) -> str:
    """Una línea sin caracteres de control ni de formato (los que invierten el texto, U+202E...)."""
    return "".join(c for c in " ".join(texto.split()) if unicodedata.category(c) not in ("Cc", "Cf"))


def _sitio(equipo: Host, puerto: Puerto) -> str:
    """«10.0.0.5:8080/tcp» o, para una tecnología de WhatWeb, «10.0.0.5:80/web»."""
    return f"{destino(equipo, puerto)}/{'web' if es_tecnologia(puerto) else puerto.protocolo}"


def _descripcion(puerto: Puerto) -> str:
    """«http (Apache httpd 2.4.49)», o «WordPress 5.8 (tecnología web)» para lo que ha visto WhatWeb."""
    programa = " ".join(x for x in (puerto.producto, puerto.version) if x)
    if es_tecnologia(puerto):
        return f"{programa or puerto.protocolo[4:]} (tecnología web)"
    return f"{puerto.servicio or 'desconocido'} ({programa})" if programa else (puerto.servicio or "desconocido")


def _texto_cve(cve: Cve) -> str:
    datos = [f"CVSS {cve.cvss:.1f}"] if cve.cvss is not None else []
    datos += ["KEV"] * cve.kev + ["Metasploit"] * cve.exploit_publico
    return f"{cve.id} ({', '.join(datos)})" if datos else cve.id


def _ids(cves: Tuple[Cve, ...]) -> str:
    texto = ", ".join(c.id for c in cves[:MAX_CVE_POR_PUERTO])
    resto = len(cves) - MAX_CVE_POR_PUERTO
    return texto + (f" y {resto} más" if resto > 0 else "")


def _extra_nuevo(nuevo: PuertoNuevo) -> str:
    partes = ([f"{len(nuevo.cves)} CVE"] if nuevo.cves else []) + ([f"riesgo {nuevo.riesgo}"] if nuevo.riesgo else [])
    return f" · {', '.join(partes)}" if partes else ""


def _lineas_cves(sitio: str, cambio: CambioPuerto) -> List[Tuple[str, str]]:
    lineas = [(PEOR, f"+ {sitio} {_texto_cve(c)}: CVE nuevo") for c in cambio.cves_nuevos[:MAX_CVE_POR_PUERTO]]
    if len(cambio.cves_nuevos) > MAX_CVE_POR_PUERTO:
        lineas.append((PEOR, f"+ {sitio} …y {len(cambio.cves_nuevos) - MAX_CVE_POR_PUERTO} CVE nuevos más"))
    lineas += [(MEJOR, f"- {sitio} {c.id}: ya no aparece") for c in cambio.cves_resueltos[:MAX_CVE_POR_PUERTO]]
    if len(cambio.cves_resueltos) > MAX_CVE_POR_PUERTO:
        lineas.append((MEJOR, f"- {sitio} …y {len(cambio.cves_resueltos) - MAX_CVE_POR_PUERTO} CVE más resueltos"))
    return lineas


def _lineas_cambio(equipo: Host, cambio: CambioPuerto) -> List[Tuple[str, str]]:
    sitio = _sitio(equipo, cambio.despues)
    lineas = [(CAMBIO, f"~ {sitio} {c.campo}: {c.antes or '—'} → {c.despues or '—'}") for c in cambio.servicio]
    lineas += _lineas_cves(sitio, cambio)
    if cambio.cambia_riesgo:
        flecha, etiqueta = ("▲", PEOR) if cambio.empeora else ("▼", MEJOR)
        lineas.append((etiqueta, f"{flecha} {sitio} riesgo {cambio.riesgo_antes} → {cambio.riesgo_despues}"))
    return lineas


def _lineas_equipo(cambios: CambiosEquipo) -> List[Tuple[str, str]]:
    equipo = cambios.equipo
    lineas = [(NUEVO, f"+ {_sitio(equipo, n.puerto)} {_descripcion(n.puerto)}{_extra_nuevo(n)}")
              for n in cambios.abiertos]
    lineas += [(CERRADO, f"- {_sitio(equipo, p)} {_descripcion(p)}: ya no está abierto") for p in cambios.cerrados]
    for cambio in cambios.cambiados:
        lineas += _lineas_cambio(equipo, cambio)
    return lineas


def lineas_resumen(cambios: Cambios) -> List[Tuple[str, str]]:
    """(etiqueta, texto) para pintar en un Text de Tk. Etiquetas: nuevo, cerrado, cambio, mejor y peor."""
    if cambios.vacio:
        return [(CAMBIO, "No hay cambios entre los dos escaneos.")]
    lineas = [(NUEVO, f"+ equipo {titulo_equipo(h)}: {len(_abiertos(h))} puertos abiertos")
              for h in cambios.equipos_nuevos]
    lineas += [(CERRADO, f"- equipo {titulo_equipo(h)}: ya no responde") for h in cambios.equipos_caidos]
    for equipo in cambios.equipos:
        lineas += _lineas_equipo(equipo)
    return [(etiqueta, _plano(texto)) for etiqueta, texto in lineas]


def _fila(*campos: str) -> str:
    return "| " + " | ".join(_literal(c) for c in campos) + " |"


def _filas_equipo(cambios: CambiosEquipo) -> List[str]:
    equipo, filas = cambios.equipo, []
    for n in cambios.abiertos:
        filas.append(_fila("Abierto", _sitio(equipo, n.puerto), "—", _descripcion(n.puerto) + _extra_nuevo(n)))
    filas += [_fila("Cerrado", _sitio(equipo, p), _descripcion(p), "—") for p in cambios.cerrados]
    for c in cambios.cambiados:
        sitio = _sitio(equipo, c.despues)
        filas += [_fila(s.campo.capitalize(), sitio, s.antes, s.despues) for s in c.servicio]
        if c.cves_nuevos:
            filas.append(_fila("CVE nuevos", sitio, "—", _ids(c.cves_nuevos)))
        if c.cves_resueltos:
            filas.append(_fila("CVE que ya no aparecen", sitio, _ids(c.cves_resueltos), "—"))
        if c.cambia_riesgo:
            filas.append(_fila("Riesgo", sitio, c.riesgo_antes, c.riesgo_despues))
    return filas


def _lista_equipos(titulo: str, equipos: Tuple[Host, ...], detalle: bool) -> List[str]:
    if not equipos:
        return []
    filas = [f"## {titulo}", ""]
    for h in equipos:
        puertos = ", ".join(f"{nombre_puerto(p)} {_descripcion(p)}" for p in _abiertos(h).values())
        filas.append(f"- {_literal(titulo_equipo(h))}" + (f": {_literal(puertos)}" if detalle and puertos else ""))
    return filas + [""]


def cambios_markdown(cambios: Cambios, titulo_antes: str, titulo_despues: str) -> List[str]:
    """Las líneas de un informe Markdown con el mismo estilo y el mismo escape que el de inventario."""
    partes = ["# Cambios entre dos escaneos", "", f"**Antes** · {_literal(titulo_antes)}", "",
              f"**Después** · {_literal(titulo_despues)}", ""]
    if cambios.vacio:
        return partes + ["No hay cambios entre los dos escaneos.", ""]
    partes += _lista_equipos("Equipos nuevos", cambios.equipos_nuevos, True)
    partes += _lista_equipos("Equipos que ya no responden", cambios.equipos_caidos, False)
    for equipo in cambios.equipos:
        partes += [f"## {_literal(titulo_equipo(equipo.equipo))}", "", "| Cambio | Puerto | Antes | Después |",
                   "|---|---|---|---|"] + _filas_equipo(equipo) + [""]
    return partes
