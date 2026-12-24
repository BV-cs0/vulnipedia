"""Ficha de un CVE en el panel de detalle de la pestaña «Buscar»."""
import tkinter as tk
from typing import Callable, Optional

from ..filtro import DUDOSO, Resultado
from ..exploitdb import URL_EXPLOIT
from ..servicios import Servicios
from .estilos import EscritorTexto, abrir_enlace, gravedad_es

URL_NVD = "https://nvd.nist.gov/vuln/detail/{}"
MAX_REFERENCIAS = 15


def pintar_detalle(texto: tk.Text, resultado: Resultado, servicios: Servicios,
                   ir_a_wiki: Callable[[str], None], guardar: Callable[[Resultado], None],
                   extra: Optional[Callable[[EscritorTexto], None]] = None) -> None:
    """`extra` añade lo propio de quien la pinta (en Escanear, la revisión y la nota de ese puerto)."""
    cve = resultado.cve
    with EscritorTexto(texto) as t:
        t.escribir(f"{cve.id}\n", "titulo")
        cvss = f"CVSS {cve.version_cvss}: {cve.cvss:.1f} ({gravedad_es(cve.gravedad)})" if cve.cvss is not None \
            else "Sin puntuación CVSS todavía"
        t.escribir(f"{cvss} · publicado el {cve.publicado or '—'}\n", "subtitulo")
        if cve.vector:
            t.escribir(f"{cve.vector}\n", "codigo")
        if cve.epss is not None:
            percentil = f" (más que el {cve.epss_percentil * 100:.0f} % de los CVE)" if cve.epss_percentil else ""
            t.escribir("EPSS: ", "seccion")
            t.escribir(f"{texto_porcentaje(cve.epss)} de probabilidad de que se explote en 30 días{percentil}\n")
        if cve.backport:
            t.escribir("✓ Parcheado por la distribución\n", "seccion")
            t.escribir(f"El paquete {cve.backport} ya lo corrige (backport): con tu versión no debería afectar. "
                       "Compruébalo si el equipo no está al día.\n")
        if resultado.motivo:
            t.escribir("Versiones afectadas: ", "seccion")
            dudoso = " (dudoso: compruébalo en las referencias)" if resultado.estado == DUDOSO else ""
            t.escribir(f"{resultado.motivo}{dudoso}\n")
        _pintar_kev(t, servicios, cve.id)
        _pintar_metasploit(t, cve.metasploit)
        _pintar_exploitdb(t, servicios, cve.id, cve.exploitdb)
        t.escribir("Descripción (NVD, en inglés)\n", "seccion")
        t.escribir(f"{cve.descripcion or 'Sin descripción.'}\n")
        _pintar_tipos(t, servicios, cve.cwes, ir_a_wiki)
        _pintar_referencias(t, cve.referencias)
        t.escribir("\n")
        t.enlace("Abrir en NVD", lambda: abrir_enlace(URL_NVD.format(cve.id)))
        t.escribir("     ")
        t.enlace("Guardar como hallazgo", lambda: guardar(resultado))
        t.escribir("\n")
        if extra is not None:
            extra(t)


def _pintar_kev(t: EscritorTexto, servicios: Servicios, cve_id: str) -> None:
    ficha = servicios.kev.ficha(cve_id)
    if ficha is None:
        return
    t.escribir("▲ Se está explotando (catálogo KEV de la CISA)\n", "seccion", "exploit")
    t.escribir(f"{ficha.nombre}\nAñadido el {ficha.fecha}"
               + (" · usado en campañas de ransomware" if ficha.ransomware else "") + "\n")
    if ficha.accion:
        t.escribir(f"Acción que pide la CISA: {ficha.accion}\n")


def _pintar_metasploit(t: EscritorTexto, modulos: tuple) -> None:
    if not modulos:
        return
    if any(m.startswith("exploit/") for m in modulos):
        t.escribir("◆ Hay un exploit público en Metasploit para este CVE\n", "seccion", "exploit")
        t.escribir("Un ataque ya hecho y al alcance de cualquiera: corrígelo antes que el resto.")
        if all("/local/" in m or "/fileformat/" in m for m in modulos if m.startswith("exploit/")):
            t.escribir(" (Es local o de archivo: necesita acceso previo o que alguien abra un archivo.)")
        t.escribir("\n")
    else:
        t.escribir("◆ Metasploit tiene módulos que lo citan (sin exploit)\n", "seccion")
    for modulo in modulos:
        t.escribir(f"{modulo}\n", "codigo")


def texto_porcentaje(valor: float) -> str:
    """0.973 → «97,3 %» (coma decimal, como se escribe en español)."""
    return f"{valor * 100:.1f} %".replace(".", ",")


def _pintar_exploitdb(t: EscritorTexto, servicios: Servicios, cve_id: str, ids: tuple) -> None:
    if not ids:
        return
    t.escribir("◆ Hay exploits públicos en Exploit-DB\n", "seccion", "exploit")
    fichas = {e.id: e for e in servicios.exploitdb.exploits(cve_id)}
    for id_edb in ids:
        ficha = fichas.get(id_edb)
        t.enlace(f"EDB-{id_edb}", lambda i=id_edb: abrir_enlace(URL_EXPLOIT.format(i)))
        if ficha is not None:
            verificado = " · verificado" if ficha.verificado else ""
            t.escribir(f"  {ficha.titulo} ({ficha.tipo}, {ficha.plataforma}{verificado})")
        t.escribir("\n")


def _pintar_tipos(t: EscritorTexto, servicios: Servicios, cwes: tuple,
                  ir_a_wiki: Callable[[str], None]) -> None:
    t.escribir("Tipo de vulnerabilidad\n", "seccion")
    if not cwes:
        t.escribir("NVD no indica el tipo (CWE).\n")
        return
    for cwe in cwes:
        entrada = servicios.wiki.entrada(cwe)
        t.enlace(f"{cwe} {entrada.nombre if entrada else ''}".strip(), lambda c=cwe: ir_a_wiki(c))
        t.escribir(f" — {entrada.resumen}\n" if entrada else " — sin ficha todavía en la wiki\n")


def _pintar_referencias(t: EscritorTexto, referencias: tuple) -> None:
    if not referencias:
        return
    t.escribir("Referencias\n", "seccion")
    for r in referencias[:MAX_REFERENCIAS]:
        if r.es_exploit:
            t.escribir("[exploit] ", "exploit")
        t.enlace(r.url, lambda u=r.url: abrir_enlace(u))
        etiquetas = ", ".join(e for e in r.etiquetas if e != "Exploit")
        t.escribir(f"  {etiquetas}\n" if etiquetas else "\n")
    if len(referencias) > MAX_REFERENCIAS:
        t.escribir(f"… y {len(referencias) - MAX_REFERENCIAS} más en NVD.\n")
