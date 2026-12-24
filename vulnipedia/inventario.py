"""Resumen y exportación de los equipos y puertos de un XML de nmap."""
import os
import re
import tempfile
import unicodedata
from dataclasses import dataclass
from html import escape
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from .analisis import AnalisisServicio, resumen as resumen_cves
from .nmap_xml import Host, Informe, Puerto

Analisis = Dict[Tuple[str, int, str], AnalisisServicio]      # (dirección, puerto, protocolo) → análisis
MAX_CVE_POR_SERVICIO = 10
NOMBRE_GRAVEDAD = {"CRITICAL": "Críticas", "HIGH": "Altas", "MEDIUM": "Medias", "LOW": "Bajas", "": "Sin puntuar"}

AVISO = ("Las distribuciones Linux corrigen fallos sin cambiar el número de versión (backports): "
         "confirma cada CVE antes de reportarlo.")
ESTADOS = {"open": "Abierto", "filtered": "Filtrado", "closed": "Cerrado", "unfiltered": "Sin filtrar",
           "open|filtered": "Abierto o filtrado", "closed|filtered": "Cerrado o filtrado",
           "web": "Web (sin nmap)"}


@dataclass(frozen=True)
class Resumen:
    equipos: int
    activos: int
    abiertos: int
    filtrados: int
    otros: int

    @property
    def contador(self) -> str:
        if not self.equipos:
            return "El informe no contiene equipos"
        verbo = "responde" if self.activos == 1 else "responden"
        nombre = "equipo" if self.equipos == 1 else "equipos"
        return f"{self.activos} de {self.equipos} {nombre} {verbo}"


def resumen(informe: Informe) -> Resumen:
    """Cuenta los puertos individuales de los equipos que respondieron."""
    activos = abiertos = filtrados = otros = 0
    for equipo in informe.hosts:
        if equipo.estado != "up":
            continue
        activos += 1
        for puerto in equipo.puertos:
            if es_tecnologia(puerto):
                continue                       # lo que ha visto WhatWeb dentro de una web no es otro puerto
            if puerto.estado == "open":
                abiertos += 1
            elif puerto.estado == "filtered":
                filtrados += 1
            else:
                otros += 1
    return Resumen(len(informe.hosts), activos, abiertos, filtrados, otros)


def es_tecnologia(puerto: Puerto) -> bool:
    """Una tecnología que WhatWeb ha visto en una web (protocolo «web:wordpress»), no un puerto de nmap."""
    return puerto.protocolo.startswith("web:")


def nombre_puerto(puerto: Puerto) -> str:
    """«80/tcp» o, para lo que ha visto WhatWeb, «80/web»."""
    return f"{puerto.numero}/{'web' if es_tecnologia(puerto) else puerto.protocolo}"


def clave_servicio(equipo: Host, puerto: Puerto) -> Tuple[str, int, str]:
    return equipo.direccion, puerto.numero, puerto.protocolo


def titulo_equipo(equipo: Host) -> str:
    nombres = f" ({', '.join(equipo.nombres)})" if equipo.nombres else ""
    return (equipo.direccion or "Sin dirección IP") + nombres


def puertos_ordenados(equipo: Host) -> List[Puerto]:
    return sorted(equipo.puertos, key=lambda p: p.estado != "open")


def estado_puerto(puerto: Puerto) -> str:
    if es_tecnologia(puerto):
        return "visto por WhatWeb"
    return ESTADOS.get(puerto.estado, puerto.estado or "Sin datos")


def destino(equipo: Host, puerto: Puerto) -> str:
    direccion = equipo.direccion or next(iter(equipo.nombres), "")
    if not direccion:
        return ""
    if ":" in direccion:
        direccion = f"[{direccion}]"
    return f"{direccion}:{puerto.numero}"


def _literal(texto: str) -> str:
    """Los campos del XML pueden contener saltos, barras de tabla, enlaces o etiquetas HTML."""
    linea = " ".join(texto.splitlines()).strip() or "—"
    # Fuera los caracteres de control y de formato (incluidos los que invierten el texto, U+202E...)
    linea = "".join(c for c in linea if unicodedata.category(c) not in ("Cc", "Cf"))
    return re.sub(r"([\\|`*_\[\]~])", r"\\\1", escape(linea, quote=False))


def _tabla(equipo: Host, analisis: Analisis) -> List[str]:
    if not equipo.puertos:
        return ["El XML no detalla puertos para este equipo.", ""]
    filas = ["| Puerto | Servicio | Producto | Versión | Estado | CVE | KEV | MSF |",
             "|---|---|---|---|---|---|---|---|"]
    for p in puertos_ordenados(equipo):
        a = analisis.get(clave_servicio(equipo, p))
        cves = (str(len(a.resultados)) if a.resultados else a.estado) if a else "—"
        kev = str(a.explotados) if a and a.resultados else "—"
        msf = str(a.con_exploit) if a and a.resultados else "—"
        campos = (nombre_puerto(p), p.servicio, p.producto, p.version, estado_puerto(p), cves, kev, msf)
        filas.append("| " + " | ".join(_literal(c) for c in campos) + " |")
    return filas + [""]


def _cves_de_servicio(equipo: Host, a: AnalisisServicio, nombre_cwe: Callable[[str], str]) -> List[str]:
    titulo = f"{nombre_puerto(a.puerto)} · {a.producto.titulo if a.producto else ''} {a.version}"
    partes = [f"### {_literal(titulo)}", "", "| KEV | CVSS | CVE | Tipo | Versiones afectadas | Metasploit |",
              "|---|---|---|---|---|---|"]
    for r in a.resultados[:MAX_CVE_POR_SERVICIO]:
        cvss = f"{r.cve.cvss:.1f}" if r.cve.cvss is not None else "—"
        tipo = ", ".join(f"{c} {nombre_cwe(c)}".strip() for c in r.cve.cwes) or "—"
        campos = ("Sí" if r.cve.kev else "", cvss, r.cve.id, tipo, r.motivo or "—", ", ".join(r.cve.metasploit[:3]))
        partes.append("| " + " | ".join(_literal(c) if c else "" for c in campos) + " |")
    if len(a.resultados) > MAX_CVE_POR_SERVICIO:
        partes.append(f"\n…y {len(a.resultados) - MAX_CVE_POR_SERVICIO} CVE más en la aplicación.")
    return partes + [""]


def _resumen_cves(analisis: Analisis) -> List[str]:
    cuentas = resumen_cves(list(analisis.values()))
    cabecera = " | ".join(NOMBRE_GRAVEDAD[g] for g in NOMBRE_GRAVEDAD)
    valores = " | ".join(str(cuentas[g]) for g in NOMBRE_GRAVEDAD)
    return ["### CVE encontrados", "", f"| {cabecera} | Explotados (KEV) | Exploit en Metasploit |",
            "|---|---|---|---|---|---|---|", f"| {valores} | {cuentas['KEV']} | {cuentas['MSF']} |", ""]


def exportar_markdown(informe: Informe, analisis: Optional[Analisis] = None,
                      nombre_cwe: Callable[[str], str] = lambda _c: "") -> str:
    analisis = analisis or {}
    datos = resumen(informe)
    partes = ["# Escaneo de nmap con sus CVE" if analisis else "# Inventario de nmap", "",
              f"**Fecha** · {_literal(informe.inicio)}", "",
              f"**Orden de nmap** · {_literal(informe.orden)}", "", "## Resumen", "",
              datos.contador + ".", "", "| Abiertos | Filtrados | Otros estados |", "|---|---|---|",
              f"| {datos.abiertos} | {datos.filtrados} | {datos.otros} |", ""]
    if analisis:
        partes += _resumen_cves(analisis)
    for equipo in informe.hosts:
        if equipo.estado == "up":
            partes += [f"## {_literal(titulo_equipo(equipo))}", ""]
            partes += _tabla(equipo, analisis)
            for p in puertos_ordenados(equipo):
                a = analisis.get(clave_servicio(equipo, p))
                if a and a.resultados:
                    partes += _cves_de_servicio(equipo, a, nombre_cwe)
    return "\n".join(partes + ["> " + AVISO, ""])


def guardar_informe(informe: Informe, origen: Path, destino: Path, analisis: Optional[Analisis] = None,
                    nombre_cwe: Callable[[str], str] = lambda _c: "") -> None:
    """Conserva el XML y evita dejar un informe a medias si falla la escritura."""
    if destino.resolve() == origen.resolve() or (destino.exists() and origen.exists() and destino.samefile(origen)):
        raise ValueError("Elige otro archivo para conservar el XML original.")
    contenido = exportar_markdown(informe, analisis, nombre_cwe)
    descriptor, temporal = tempfile.mkstemp(dir=destino.parent, suffix=".tmp")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as archivo:
            archivo.write(contenido)
        os.replace(temporal, destino)
    except BaseException:
        Path(temporal).unlink(missing_ok=True)
        raise
