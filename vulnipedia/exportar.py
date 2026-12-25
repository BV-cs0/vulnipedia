"""El informe de un escaneo en HTML, CSV, JSON y PDF, además del Markdown de inventario.

Todo lo que viene del escaneo, de NVD o de los catálogos es texto ajeno: en HTML se escapa siempre y los
enlaces solo se construyen con identificadores comprobados; en CSV se neutralizan las fórmulas.
"""
import csv
import io
import json
import math
import os
import re
import tempfile
import unicodedata
from html import escape
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Dict, List, Optional

from . import __version__
from .analisis import AnalisisServicio, resumen as resumen_cves
from .filtro import Resultado
from .inventario import (AVISO, NOMBRE_GRAVEDAD, Analisis, clave_servicio, estado_puerto, exportar_markdown,
                         nombre_puerto, puertos_ordenados, resumen, titulo_equipo)
from .modelos import Cve
from .nmap_xml import Host, Informe, Puerto
from .riesgo import evaluar, evaluar_equipo

if TYPE_CHECKING:
    from .informe_pdf import DatosAuditoria

NombreCwe = Callable[[str], str]
GENERADO_POR = f"Vulnipedia {__version__}"
URL_NVD = "https://nvd.nist.gov/vuln/detail/"
URL_EDB = "https://www.exploit-db.com/exploits/"
_ID_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.ASCII)
_ID_EDB = re.compile(r"(?:EDB-)?(\d{1,8})", re.IGNORECASE | re.ASCII)
_FORMULA = ("=", "+", "-", "@", "\t", "\r")
MAX_DESCRIPCION = 300
_CATEGORIAS_FUERA = frozenset(("Cc", "Cf", "Cs"))
CLASE_GRAVEDAD = {"CRITICAL": "critica", "HIGH": "alta", "MEDIUM": "media", "LOW": "baja"}

CSS = """
:root{--fondo:#0d1117;--panel:#161b22;--borde:#30363d;--texto:#c9d1d9;--suave:#8b949e;--enlace:#58a6ff;
--critica:#b07cff;--alta:#ff5f5f;--media:#ffa94d;--baja:#ffe066;--bien:#7ee787}
*{box-sizing:border-box}
body{margin:0;padding:2rem;background:var(--fondo);color:var(--texto);
font:14px/1.5 "DejaVu Sans Mono","Liberation Mono",Consolas,monospace}
h1{color:var(--bien);font-size:1.6rem;margin:0 0 1rem}
h1::before{content:"$ ";color:var(--suave)}
h2{border-bottom:1px solid var(--borde);padding-bottom:.3rem;margin-top:2.5rem}
h3{color:var(--enlace);font-size:1rem;margin-top:1.5rem}
a{color:var(--enlace)}
table{border-collapse:collapse;width:100%;margin:.5rem 0 1rem;background:var(--panel)}
th,td{border:1px solid var(--borde);padding:.3rem .5rem;text-align:left;vertical-align:top}
th{background:#21262d;color:var(--suave);font-weight:normal}
.meta{color:var(--suave)}
.desc{color:var(--suave);font-size:.85em;margin-top:.2rem}
.nota{color:var(--media);font-size:.85em;margin-top:.2rem}
.g-critica{color:var(--critica);font-weight:bold}.g-alta{color:var(--alta);font-weight:bold}
.g-media{color:var(--media)}.g-baja{color:var(--baja)}
.r-alta{border-left:4px solid var(--alta)}.r-media{border-left:4px solid var(--media)}
.r-baja{border-left:4px solid var(--bien)}
.n-alta{color:var(--alta);font-weight:bold}.n-media{color:var(--media)}.n-baja{color:var(--bien)}
.si{color:var(--alta);font-weight:bold}
.aviso{border:1px solid var(--media);padding:.6rem 1rem;color:var(--media);margin-top:2rem}
footer{color:var(--suave);margin-top:1rem;font-size:.85em}
@media print{
:root{--fondo:#fff;--panel:#fff;--borde:#999;--texto:#000;--suave:#444;--enlace:#003d99;
--critica:#5b2a99;--alta:#b00000;--media:#a65300;--baja:#7a6500;--bien:#1a6b1a}
body{padding:0;font-size:10pt}th{background:#eee;color:#000}
h2,h3{page-break-after:avoid}tr{page-break-inside:avoid}
*{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
"""


# --- Utilidades --------------------------------------------------------------------------------------------

def _limpio(texto: object) -> str:
    """Una línea sin caracteres de control, de formato (U+202E...) ni sustitutos sueltos (Cs)."""
    linea = " ".join(str(texto).split())
    return "".join(c for c in linea if unicodedata.category(c) not in _CATEGORIAS_FUERA)


def _t(texto: object) -> str:
    """Texto ajeno listo para HTML: limpio y escapado, también para atributos."""
    return escape(_limpio(texto), quote=True)


def _epss(cve: Cve) -> Optional[float]:
    return _fraccion(cve, "epss")


def _fraccion(cve: Cve, campo: str) -> Optional[float]:
    """Un campo opcional entre 0 y 1 (los de EPSS); None si falta o no es un número válido."""
    valor = getattr(cve, campo, None)
    if isinstance(valor, bool) or not isinstance(valor, (int, float)) or not math.isfinite(valor):
        return None
    return float(valor) if 0 <= valor <= 1 else None


def _exploitdb(cve: Cve) -> List[str]:
    return [str(e) for e in getattr(cve, "exploitdb", ()) or ()]


def _backport(cve: Cve) -> str:
    return _limpio(getattr(cve, "backport", "") or "")


def _cvss(cve: Cve) -> str:
    return f"{cve.cvss:.1f}" if cve.cvss is not None else ""


def _enlace_cve(id_cve: str) -> str:
    if _ID_CVE.fullmatch(id_cve):
        return f'<a href="{URL_NVD}{id_cve}">{id_cve}</a>'
    return _t(id_cve)


def _enlace_edb(id_edb: str) -> str:
    encaje = _ID_EDB.fullmatch(id_edb.strip())
    return f'<a href="{URL_EDB}{encaje.group(1)}">{encaje.group(1)}</a>' if encaje else _t(id_edb)


def _analisis_de(analisis: Analisis, equipo: Host, puerto: Puerto) -> Optional[AnalisisServicio]:
    return analisis.get(clave_servicio(equipo, puerto))


# --- HTML --------------------------------------------------------------------------------------------------

def _celdas(*campos: str, cabecera: bool = False) -> str:
    etiqueta = "th" if cabecera else "td"
    return "<tr>" + "".join(f"<{etiqueta}>{c}</{etiqueta}>" for c in campos) + "</tr>"


def _html_resumen(informe: Informe, analisis: Analisis) -> List[str]:
    datos = resumen(informe)
    partes = ["<h2>Resumen</h2>", f"<p>{_t(datos.contador)}.</p>", "<table>",
              _celdas("Abiertos", "Filtrados", "Otros estados", cabecera=True),
              _celdas(str(datos.abiertos), str(datos.filtrados), str(datos.otros)), "</table>"]
    if not analisis:
        return partes
    cuentas = resumen_cves(list(analisis.values()))
    clases = [CLASE_GRAVEDAD.get(g, "") for g in NOMBRE_GRAVEDAD]
    valores = [f'<span class="g-{c}">{cuentas[g]}</span>' if c else str(cuentas[g])
               for g, c in zip(NOMBRE_GRAVEDAD, clases)]
    return partes + ["<h3>CVE encontrados</h3>", "<table>",
                     _celdas(*NOMBRE_GRAVEDAD.values(), "Explotados (KEV)", "Exploit en Metasploit", cabecera=True),
                     _celdas(*valores, str(cuentas["KEV"]), str(cuentas["MSF"])), "</table>"]


def _html_fila_puerto(equipo: Host, p: Puerto, analisis: Analisis) -> str:
    a = _analisis_de(analisis, equipo, p)
    nivel = evaluar(a).nivel if a else ""
    cves = (str(len(a.resultados)) if a.resultados else a.estado) if a else "—"
    kev = str(a.explotados) if a and a.resultados else "—"
    msf = str(a.con_exploit) if a and a.resultados else "—"
    riesgo = f'<span class="n-{nivel}">{nivel}</span>' if nivel else "—"
    campos = [_t(c or "—") for c in (nombre_puerto(p), p.servicio, p.producto, p.version, estado_puerto(p))]
    clase = f' class="r-{nivel}"' if nivel else ""
    return f"<tr{clase}>" + "".join(f"<td>{c}</td>" for c in campos + [riesgo, _t(cves), kev, msf]) + "</tr>"


def _html_cve(r: Resultado, nombre_cwe: NombreCwe) -> str:
    cve = r.cve
    clase = CLASE_GRAVEDAD.get(cve.gravedad, "")
    cvss = f'<span class="g-{clase}">{_cvss(cve)}</span>' if clase and cve.cvss is not None else (_cvss(cve) or "—")
    epss = _epss(cve)
    msf = f'<span class="si" title="{_t(", ".join(cve.metasploit))}">Sí</span>' if cve.exploit_publico else ""
    descripcion = _limpio(cve.descripcion)
    if len(descripcion) > MAX_DESCRIPCION:
        descripcion = descripcion[:MAX_DESCRIPCION].rstrip() + "…"
    tipo = ", ".join(f"{c} {nombre_cwe(c)}".strip() for c in cve.cwes) or "—"
    nota = f'<div class="nota">Corregido en el paquete {_t(_backport(cve))} (backport)</div>' if _backport(cve) else ""
    celdas = ['<span class="si">Sí</span>' if cve.kev else "", msf,
              ", ".join(_enlace_edb(e) for e in _exploitdb(cve)),
              f"{epss * 100:.1f} %" if epss is not None else "—", cvss,
              _enlace_cve(cve.id) + (f'<div class="desc">{_t(descripcion)}</div>' if descripcion else ""),
              _t(tipo), _t(r.motivo or "—") + nota]
    return "<tr>" + "".join(f"<td>{c}</td>" for c in celdas) + "</tr>"


def _html_servicio(a: AnalisisServicio, nombre_cwe: NombreCwe) -> List[str]:
    titulo = f"{nombre_puerto(a.puerto)} · {a.producto.titulo if a.producto else a.puerto.producto} {a.version}"
    cabecera = _celdas("KEV", "MSF", "EDB", "EPSS", "CVSS", "CVE", "Tipo", "Versiones afectadas", cabecera=True)
    return ([f"<h3>{_t(titulo)}</h3>", "<table>", cabecera]
            + [_html_cve(r, nombre_cwe) for r in a.resultados] + ["</table>"])


def _html_equipo(equipo: Host, analisis: Analisis, nombre_cwe: NombreCwe) -> List[str]:
    partes = [f"<section><h2>{_t(titulo_equipo(equipo))}</h2>"]
    riesgo_equipo = evaluar_equipo(equipo)
    if riesgo_equipo:
        partes.append(f'<p class="n-{riesgo_equipo.nivel}">{_t("; ".join(riesgo_equipo.motivos))}</p>')
    if not equipo.puertos:
        return partes + ["<p>El XML no detalla puertos para este equipo.</p></section>"]
    partes += ["<table>", _celdas("Puerto", "Servicio", "Producto", "Versión", "Estado", "Riesgo", "CVE", "KEV",
                                  "MSF", cabecera=True)]
    partes += [_html_fila_puerto(equipo, p, analisis) for p in puertos_ordenados(equipo)] + ["</table>"]
    for p in puertos_ordenados(equipo):
        a = _analisis_de(analisis, equipo, p)
        if a and a.resultados:
            partes += _html_servicio(a, nombre_cwe)
    return partes + ["</section>"]


def a_html(informe: Informe, analisis: Optional[Analisis] = None,
           nombre_cwe: NombreCwe = lambda _c: "") -> str:
    """Un documento HTML completo y autocontenido: CSS en línea, sin JavaScript ni recursos externos."""
    analisis = analisis or {}
    titulo = "Escaneo de nmap con sus CVE" if analisis else "Inventario de nmap"
    partes = ["<!DOCTYPE html>", '<html lang="es">', "<head>", '<meta charset="utf-8">',
              '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
              '<meta name="viewport" content="width=device-width, initial-scale=1">',
              f"<title>{titulo} · Vulnipedia</title>", f"<style>{CSS}</style>", "</head>", "<body>",
              f"<h1>{titulo}</h1>", f'<p class="meta">Fecha · {_t(informe.inicio or "—")}</p>',
              f'<p class="meta">Orden de nmap · <code>{_t(informe.orden or "—")}</code></p>']
    partes += _html_resumen(informe, analisis)
    for equipo in informe.hosts:
        if equipo.estado == "up":
            partes += _html_equipo(equipo, analisis, nombre_cwe)
    partes += [f'<p class="aviso">{_t(AVISO)}</p>', f"<footer>Generado por {_t(GENERADO_POR)}</footer>",
               "</body>", "</html>", ""]
    return "\n".join(partes)


# --- CSV ---------------------------------------------------------------------------------------------------

CABECERA_CSV = ("Equipo", "Nombres", "Puerto", "Protocolo", "Estado", "Servicio", "Producto", "Versión",
                "Riesgo", "CVE", "Gravedad", "CVSS", "KEV", "Metasploit", "Exploit-DB", "EPSS",
                "Versiones afectadas", "Publicado")


def _celda_csv(valor: object) -> str:
    """Una celda que empiece por = + - @, tabulador o retorno sería una fórmula en la hoja de cálculo."""
    texto = str(valor)
    texto = "'" + texto if texto.startswith(_FORMULA) else texto
    return texto.replace("\r", " ").replace("\n", " ")       # una celda, una línea


def _columnas_cve(r: Resultado) -> List[str]:
    cve, epss = r.cve, _epss(r.cve)
    return [cve.id, cve.gravedad, _cvss(cve), "Sí" if cve.kev else "", " ".join(cve.metasploit),
            " ".join(_exploitdb(cve)), f"{epss:.5f}" if epss is not None else "", r.motivo, cve.publicado]


def _filas_csv(equipo: Host, analisis: Analisis) -> List[List[str]]:
    filas = []
    for p in puertos_ordenados(equipo):
        a = _analisis_de(analisis, equipo, p)
        base = [equipo.direccion, " ".join(equipo.nombres), str(p.numero), nombre_puerto(p).split("/")[1],
                estado_puerto(p), p.servicio, p.producto, p.version, evaluar(a).nivel if a else ""]
        resultados = a.resultados if a else ()
        filas += [base + _columnas_cve(r) for r in resultados] or [base + [""] * 9]
    return filas


def a_csv(informe: Informe, analisis: Optional[Analisis] = None) -> str:
    """Una fila por (equipo, puerto, CVE) y una por puerto sin CVE, de los equipos que responden."""
    salida = io.StringIO()
    # Todo entre comillas: un «;» dentro de un banner no parte la celda en un Excel en español.
    escritor = csv.writer(salida, quoting=csv.QUOTE_ALL)
    escritor.writerow(CABECERA_CSV)
    for equipo in informe.hosts:
        if equipo.estado == "up":
            for fila in _filas_csv(equipo, analisis or {}):
                escritor.writerow([_celda_csv(c) for c in fila])
    return salida.getvalue()


# --- JSON --------------------------------------------------------------------------------------------------

def _json_cve(r: Resultado) -> Dict[str, object]:
    cve = r.cve
    return {"id": cve.id, "nvd": URL_NVD + cve.id if _ID_CVE.fullmatch(cve.id) else None,
            "publicado": cve.publicado, "descripcion": cve.descripcion, "cvss": cve.cvss,
            "gravedad": cve.gravedad, "vector": cve.vector, "version_cvss": cve.version_cvss,
            "cwes": list(cve.cwes), "kev": cve.kev, "metasploit": list(cve.metasploit),
            "exploitdb": _exploitdb(cve), "epss": _epss(cve), "epss_percentil": _fraccion(cve, "epss_percentil"),
            "backport": _backport(cve),
            "estado": r.estado, "versiones_afectadas": r.motivo}


def _json_puerto(equipo: Host, p: Puerto, analisis: Analisis) -> Dict[str, object]:
    a = _analisis_de(analisis, equipo, p)
    datos: Dict[str, object] = {
        "numero": p.numero, "protocolo": p.protocolo, "nombre": nombre_puerto(p), "estado": p.estado,
        "servicio": p.servicio, "producto": p.producto, "version": p.version, "extra": p.extra,
        "cpes": list(p.cpes), "tecnologia_web": p.protocolo.startswith("web:"), "analisis": None, "cves": []}
    if a is not None:
        riesgo = evaluar(a)
        datos["analisis"] = {"estado": a.estado, "version": a.version, "mensaje": a.mensaje,
                             "producto": a.producto.titulo if a.producto else None,
                             "cpe": a.cpe.nombre() if a.cpe else None,
                             "riesgo": {"nivel": riesgo.nivel, "motivos": list(riesgo.motivos),
                                        "consejos": list(riesgo.consejos)}}
        datos["cves"] = [_json_cve(r) for r in a.resultados]
    return datos


def _json_equipo(equipo: Host, analisis: Analisis) -> Dict[str, object]:
    riesgo = evaluar_equipo(equipo)
    return {"direccion": equipo.direccion, "nombres": list(equipo.nombres), "estado": equipo.estado,
            "riesgo_equipo": {"nivel": riesgo.nivel, "motivos": list(riesgo.motivos),
                              "consejos": list(riesgo.consejos)} if riesgo else None,
            "puertos": [_json_puerto(equipo, p, analisis) for p in equipo.puertos]}


def a_json(informe: Informe, analisis: Optional[Analisis] = None) -> str:
    """Equipos → puertos → CVE, legible por personas (sangrado) y sin escapar los acentos."""
    analisis = analisis or {}
    datos = resumen(informe)
    documento = {"generado_por": GENERADO_POR, "fecha": informe.inicio, "orden": informe.orden,
                 "resumen": {"equipos": datos.equipos, "activos": datos.activos, "abiertos": datos.abiertos,
                             "filtrados": datos.filtrados, "otros": datos.otros},
                 "cves": resumen_cves(list(analisis.values())) if analisis else None,
                 "aviso": AVISO, "equipos": [_json_equipo(h, analisis) for h in informe.hosts]}
    return json.dumps(documento, ensure_ascii=False, indent=2) + "\n"


# --- Archivo -----------------------------------------------------------------------------------------------

def _contenido(extension: str, informe: Informe, analisis: Optional[Analisis], nombre_cwe: NombreCwe) -> str:
    if extension == ".md":
        return exportar_markdown(informe, analisis, nombre_cwe)
    if extension in (".html", ".htm"):
        return a_html(informe, analisis, nombre_cwe)
    if extension == ".csv":
        return a_csv(informe, analisis)
    if extension == ".json":
        return a_json(informe, analisis)
    raise ValueError(f"No sé exportar a «{extension or 'sin extensión'}»: usa .md, .html, .csv, .json o .pdf.")


def exportar(ruta: Path, informe: Informe, analisis: Optional[Analisis] = None,
             nombre_cwe: NombreCwe = lambda _c: "", datos: Optional["DatosAuditoria"] = None) -> None:
    """Elige el formato por la extensión y escribe de golpe: un fallo nunca deja un archivo a medias."""
    ruta = Path(ruta)
    extension = ruta.suffix.lower()
    if extension == ".pdf":
        from .informe_pdf import DatosAuditoria, a_pdf
        contenido = a_pdf(informe, analisis, nombre_cwe, datos or DatosAuditoria())
    else:
        codificacion = "utf-8-sig" if extension == ".csv" else "utf-8"  # Excel reconoce el CSV con BOM.
        contenido = _contenido(extension, informe, analisis, nombre_cwe).encode(codificacion)
    descriptor, temporal = tempfile.mkstemp(dir=ruta.parent, suffix=".tmp")
    try:
        with os.fdopen(descriptor, "wb") as archivo:
            archivo.write(contenido)
        os.replace(temporal, ruta)
    except BaseException:
        Path(temporal).unlink(missing_ok=True)
        raise
