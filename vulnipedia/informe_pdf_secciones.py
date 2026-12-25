"""Contenido de cada sección del informe PDF de auditoría (la maquetación está en `informe_pdf`)."""
import re
from heapq import nlargest
from typing import Tuple

from .analisis import resumen as resumen_cves
from .exportar import MAX_DESCRIPCION, URL_NVD, NombreCwe, _cvss, _epss, _limpio
from .informe_pdf import (ANCHO, ARRIBA, COLORES, FIN, GRAVEDAD, GRIS, MAX_BANNER, MAX_ORDEN, MAX_PERSONA,
                          NEGRITA, NIVELES, NORMAL, VERDE, DatosAuditoria, _Celda, _Fila, _Maqueta, _Servicio,
                          porcentaje, recortar)
from .inventario import (AVISO, NOMBRE_GRAVEDAD, destino, estado_puerto, nombre_puerto, resumen,
                         titulo_equipo)
from .modelos import Cve
from .nmap import _PIDEN_VALOR
from .nmap_xml import Informe

MAX_CVE = 15
MAX_PRIORITARIOS = 10
MAX_OBJETIVOS = 1500
_ID_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}", re.ASCII)
_SALIDAS_NMAP = ("-oX", "-oA", "-oN", "-oG")
ANCHOS_CVE = (92, 56, 34, 42, 28, 30, 82, 151)
TITULOS_CVE = ("CVE", "Gravedad", "CVSS", "EPSS", "KEV", "MSF", "EDB", "CWE")


def objetivos_de(informe: Informe) -> str:
    """Lee la orden del informe sin volver a abrir el XML ni ejecutar nmap."""
    trozos = re.findall(r'"[^"]*"|\S+', _limpio(informe.orden))
    saltar = False
    objetivos = []
    for trozo in trozos[1:]:
        if saltar:
            saltar = False
        elif trozo.startswith("-"):
            saltar = trozo.lstrip("-") in _PIDEN_VALOR or trozo in _SALIDAS_NMAP
        else:
            objetivos.append(trozo.strip('"'))
    return " ".join(objetivos) or ", ".join(h.direccion for h in informe.hosts) or "Sin datos"


def _equipo(s: _Servicio) -> str:
    return recortar(titulo_equipo(s.equipo), MAX_PERSONA)


def _prioridad(cve: Cve) -> Tuple[bool, bool, bool, float, float]:
    epss = _epss(cve)
    return (cve.kev, cve.exploit_publico, bool(cve.exploitdb), cve.cvss if cve.cvss is not None else -1,
            epss if epss is not None else -1)


def _por_que(cve: Cve) -> str:
    epss = _epss(cve)
    motivos = ("KEV" if cve.kev else "", "Metasploit" if cve.exploit_publico else "",
               "Exploit-DB" if cve.exploitdb else "", f"CVSS {_cvss(cve)}" if cve.cvss is not None else "",
               f"EPSS {porcentaje(epss)}" if epss is not None else "")
    return " · ".join(filter(None, motivos)) or "Sin puntuación disponible"


def _gravedad(cve: Cve) -> _Celda:
    return _Celda(GRAVEDAD.get(cve.gravedad, "Sin puntuar"), COLORES.get(cve.gravedad, GRIS))


def _frase_resumen(equipos: int, cantidad: int, analizados: int, cuentas: dict, total: int) -> str:
    frase = (f"El inventario incluye {equipos} {'equipo' if equipos == 1 else 'equipos'} y "
             f"{cantidad} {'servicio' if cantidad == 1 else 'servicios'}.")
    if analizados < cantidad:
        frase += f" Hay datos de análisis para {analizados} de los {cantidad} servicios."
    frase += " Se identificó 1 CVE." if total == 1 else f" Se identificaron {total} CVE distintos."
    if total:
        criticas = cuentas["CRITICAL"]
        frase += (" Hay 1 vulnerabilidad crítica." if criticas == 1
                  else f" Hay {criticas} vulnerabilidades críticas.")
        frase += f" La CISA documenta la explotación activa de {cuentas['KEV']} de estos CVE en su catálogo KEV."
    return frase


def ejecutivo(m: _Maqueta, informe: Informe, servicios: Tuple[_Servicio, ...], aviso: str) -> None:
    m.titulo("Resumen ejecutivo")
    if aviso:
        m.aviso(aviso)
    equipos = resumen(informe).activos
    analizados = [s.analisis for s in servicios if s.analisis]
    if not analizados:
        cantidad = len(servicios)
        m.parrafo(f"El inventario incluye {equipos} {'equipo' if equipos == 1 else 'equipos'} y "
                  f"{cantidad} {'servicio' if cantidad == 1 else 'servicios'}. "
                  "No hay análisis de vulnerabilidades para estos servicios.")
        return
    cuentas = resumen_cves(analizados)
    total = sum(cuentas[g] for g in NOMBRE_GRAVEDAD)
    m.parrafo(_frase_resumen(equipos, len(servicios), len(analizados), cuentas, total))
    peor = min((s.riesgo for s in servicios if s.riesgo), key=lambda r: r.orden)
    m.parrafo(f"Riesgo global: {peor.nivel}", 12, NEGRITA, NIVELES[peor.nivel])
    m.tabla((115, 55, 345), ("Gravedad", "CVE", "Proporción del total"),
            (_Fila((_Celda(nombre), _Celda(str(cuentas[g])),
                    _Celda("", COLORES.get(g, GRIS), barra=cuentas[g] / max(total, 1))))
             for g, nombre in NOMBRE_GRAVEDAD.items()))
    hallazgos = ((destino(s.equipo, s.puerto), r.cve) for s in servicios if s.analisis
                 for r in s.analisis.resultados)
    primeros = nlargest(MAX_PRIORITARIOS, hallazgos, key=lambda par: _prioridad(par[1]))
    if primeros:
        m.titulo("Hallazgos prioritarios", True)
        m.tabla((115, 100, 65, 235), ("Equipo y puerto", "CVE", "Gravedad", "Motivo de prioridad"),
                (_Fila((_Celda(recortar(d, MAX_PERSONA)), _Celda(c.id), _gravedad(c), _Celda(_por_que(c))))
                 for d, c in primeros))


def alcance(m: _Maqueta, informe: Informe, objetivos: str, fecha: str, datos: DatosAuditoria,
            con_cve: bool) -> None:
    m.titulo("Alcance y metodología")
    if datos.aviso_datos:
        m.aviso(datos.aviso_datos)
    m.parrafo(f"Objetivos: {recortar(objetivos, MAX_OBJETIVOS)}")
    m.parrafo(f"Orden de nmap: {recortar(informe.orden, MAX_ORDEN) or '—'}", 9, "courier")
    m.parrafo(f"Fecha: {fecha}")
    if con_cve:
        m.parrafo("Se contrastan productos y versiones con NVD. CISA KEV y FIRST EPSS ayudan a priorizar. "
                  "Metasploit y Exploit-DB indican si hay código público. OSV permite identificar "
                  "correcciones de la distribución. No se ejecutan exploits.")
        if datos.fuente_datos:
            m.parrafo(f"Fuente de datos: {datos.fuente_datos}")
    m.parrafo("Limitaciones: sin una versión detectada no se puede determinar qué fallos afectan al servicio. "
              + AVISO, 10, NORMAL, GRIS)


def inventario(m: _Maqueta, informe: Informe, servicios: Tuple[_Servicio, ...], con_cve: bool) -> None:
    m.titulo("Equipos y servicios")
    filas = []
    for s in servicios:
        p, a = s.puerto, s.analisis
        banner = recortar(f"{p.servicio} {p.producto} {p.version}", MAX_BANNER)
        celdas = (_Celda(_equipo(s)), _Celda(nombre_puerto(p)), _Celda(f"{banner} · {estado_puerto(p)}"))
        if con_cve:
            nivel = s.riesgo.nivel if s.riesgo else ""
            riesgo = _Celda(nivel.capitalize(), "#ffffff", NIVELES[nivel]) if nivel else _Celda("—")
            cuenta = (str(len(a.resultados)) if a.resultados else a.estado) if a else "—"
            celdas += (riesgo, _Celda(cuenta), _Celda(str(a.explotados) if a and a.resultados else "—"))
        filas.append(_Fila(celdas))
    titulos = ("Equipo", "Puerto", "Servicio y versión")
    if con_cve:
        m.tabla((115, 57, 178, 55, 75, 35), titulos + ("Riesgo", "CVE", "KEV"), filas)
    else:
        m.tabla((160, 75, 280), titulos, filas)
    for equipo in informe.hosts:
        if equipo.estado == "up" and not equipo.puertos:
            m.parrafo(f"{recortar(titulo_equipo(equipo), MAX_PERSONA)} · Sin puertos detallados.")


def _identificador(cve: Cve) -> _Celda:
    if _ID_CVE.fullmatch(cve.id):
        return _Celda(cve.id, "#003d99", url=URL_NVD + cve.id)
    return _Celda(cve.id)


def _fila_cve(cve: Cve, nombre_cwe: NombreCwe) -> _Fila:
    epss = _epss(cve)
    tipos = ", ".join(f"{c} {nombre_cwe(c)}".strip() for c in cve.cwes)
    return _Fila((_identificador(cve), _gravedad(cve), _Celda(_cvss(cve) or "—"),
                  _Celda(porcentaje(epss) if epss is not None else "—"),
                  _Celda("Sí" if cve.kev else "—"), _Celda("Sí" if cve.exploit_publico else "—"),
                  _Celda(", ".join(cve.exploitdb) or "—"), _Celda(tipos or "—")),
                 recortar(cve.descripcion, MAX_DESCRIPCION))


def _cabecera_servicio(m: _Maqueta, s: _Servicio, nombre_cwe: NombreCwe) -> None:
    """Título, riesgo y consejos del servicio, sin dejarlos solos al pie de una página."""
    a, riesgo = s.analisis, s.riesgo
    producto = a.producto.titulo if a.producto else s.puerto.producto
    titulo = (f"{_equipo(s)} · {nombre_puerto(s.puerto)} · "
              f"{recortar(f'{producto} {a.version}', MAX_BANNER)}")
    motivos = f"Riesgo: {riesgo.nivel} · " + " · ".join(riesgo.motivos)
    necesario = (m.alto_titulo(titulo, True) + m.alto_parrafo(motivos, 10, NEGRITA)
                 + sum(m.alto_parrafo(c) for c in riesgo.consejos))
    if a.resultados:
        necesario += 20 + m.alto_fila(ANCHOS_CVE, _fila_cve(a.resultados[0].cve, nombre_cwe))
    if necesario <= FIN - ARRIBA:
        m.reservar(necesario)
    m.titulo(titulo, True)
    m.parrafo(motivos, 10, NEGRITA, NIVELES[riesgo.nivel])
    # evaluar ya incluye en los consejos la versión que corrige según los rangos de NVD.
    for consejo in riesgo.consejos:
        m.parrafo(consejo)


def detalles(m: _Maqueta, servicios: Tuple[_Servicio, ...], nombre_cwe: NombreCwe) -> None:
    m.titulo("Hallazgos detallados")
    if not any(s.analisis and (s.analisis.resultados or s.analisis.corregidos) for s in servicios):
        m.parrafo("Los análisis disponibles no contienen hallazgos que detallar.")
        return
    for s in servicios:
        a = s.analisis
        if not a or not s.riesgo or not (a.resultados or a.corregidos):
            continue
        _cabecera_servicio(m, s, nombre_cwe)
        if a.resultados:
            m.tabla(ANCHOS_CVE, TITULOS_CVE, (_fila_cve(r.cve, nombre_cwe) for r in a.resultados[:MAX_CVE]))
        if len(a.resultados) > MAX_CVE:
            m.parrafo(f"… y {len(a.resultados) - MAX_CVE} más (ver el CSV o el JSON)", 9, NORMAL, GRIS)
        if a.corregidos:
            m.reservar(75)
            m.parrafo("CVE ya parcheados por la distribución (backports)", 10, NEGRITA, GRIS)
            m.tabla((150, ANCHO - 150), ("CVE", "Versión del paquete que lo corrige"),
                    (_Fila((_Celda(r.cve.id, GRIS), _Celda(recortar(r.cve.backport, MAX_BANNER), GRIS)))
                     for r in a.corregidos))


def anexo(m: _Maqueta, con_cve: bool) -> None:
    m.titulo("Anexo")
    if con_cve:
        m.parrafo("CVSS mide la gravedad técnica de una vulnerabilidad en una escala de 0 a 10. "
                  "EPSS estima la probabilidad de explotación durante los próximos 30 días. "
                  "KEV es el catálogo de vulnerabilidades con explotación conocida de la CISA. "
                  "CWE clasifica tipos de debilidad. CPE identifica productos y versiones.")
    m.parrafo("Usa esta información solo sobre sistemas que tengas permiso para auditar.", 10, NEGRITA, VERDE)
