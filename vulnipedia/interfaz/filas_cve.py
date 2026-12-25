"""Filas de CVE en el árbol de «Escanear»: marcas (KEV, Metasploit, Exploit-DB, EPSS), revisión y parcheados."""
import tkinter as tk
from tkinter import ttk
from typing import Callable, Dict, List, Optional, Tuple

from ..analisis import AnalisisServicio
from ..filtro import Resultado
from ..modelos import Cve
from ..revisiones import Clave, Revision, marca
from . import tema
from .estilos import gravedad_es
from .modal import esperar_dialogo

# Las columnas sirven a dos tipos de fila: el puerto (servicio, producto, estado) y cada CVE (gravedad, tipo,
# versiones afectadas). Los títulos dicen las dos cosas.
# Los anchos dejan sitio a la flecha ▼/▲ que sale en la cabecera al ordenar.
COLUMNAS = (("#0", "Equipo · puerto · CVE", 220), ("riesgo", "Riesgo", 78), ("servicio", "Servicio / gravedad", 160),
            ("version", "Producto / tipo de fallo", 230), ("estado", "Estado / versiones", 150),
            ("cve", "CVE", 100), ("kev", "KEV", 56), ("msf", "MSF", 56), ("edb", "EDB", 56), ("epss", "EPSS", 70),
            ("cvss", "CVSS", 66))
CORREGIDO = "corregido"
DESCARTADO = "descartado"


def preparar_etiquetas(arbol: ttk.Treeview) -> None:
    p = tema.actual()
    arbol.tag_configure(CORREGIDO, foreground=p.tenue)
    arbol.tag_configure(DESCARTADO, foreground=p.tenue)


def texto_msf(cve: Cve) -> str:
    return "Sí" if cve.exploit_publico else ("aux" if cve.metasploit else "")   # aux: módulo sin exploit


def texto_epss(cve: Cve) -> str:
    return f"{cve.epss * 100:.0f} %" if cve.epss is not None else ""


def valores_servicio(a: AnalisisServicio) -> Dict[str, str]:
    """Las columnas de la fila del puerto cuando ya se han buscado sus CVE."""
    texto = f"{len(a.resultados)} CVE" if a.resultados else a.estado
    if a.corregidos:
        texto += f" (+{len(a.corregidos)} parcheados)"
    epss = [r.cve.epss for r in a.resultados if r.cve.epss is not None]
    return {"cve": texto, "kev": str(a.explotados) if a.explotados else "",
            "msf": str(a.con_exploit) if a.con_exploit else "",
            "edb": str(a.con_exploitdb) if a.con_exploitdb else "",
            "epss": f"{max(epss) * 100:.0f} %" if epss else "",
            "cvss": f"{a.peor_cvss:.1f}" if a.peor_cvss is not None else ""}


def _valores_cve(r: Resultado, tipo: str, estado: str) -> tuple:
    cve = r.cve
    return ("", gravedad_es(cve.gravedad), tipo, estado, "", "Sí" if cve.kev else "", texto_msf(cve),
            str(len(cve.exploitdb)) if cve.exploitdb else "", texto_epss(cve),
            f"{cve.cvss:.1f}" if cve.cvss else "—")


def texto_fila(cve: Cve, revision: Optional[Revision]) -> str:
    simbolo = marca(revision.estado) if revision else ""
    return f"{simbolo} {cve.id}" if simbolo else cve.id


def etiquetas_fila(r: Resultado, revision: Optional[Revision], parcheado: bool) -> Tuple[str, ...]:
    if parcheado:
        return (CORREGIDO,)
    if revision is not None and revision.estado == "Falso positivo":
        return (DESCARTADO,)
    return (r.cve.gravedad,) if r.cve.gravedad else ()


def insertar_cves(arbol: ttk.Treeview, iid: str, a: AnalisisServicio, nombre_cwe: Callable[[str], str],
                  revisiones: Dict[Clave, Revision]) -> List[Tuple[str, Resultado]]:
    """Inserta bajo el puerto sus CVE abiertos y, después y en gris, los que la distribución ya parcheó."""
    hijas = []
    for r, parcheado in [(r, False) for r in a.resultados] + [(r, True) for r in a.corregidos]:
        cve = r.cve
        revision = revisiones.get((a.host, a.puerto.numero, a.puerto.protocolo, cve.id))
        tipo = ", ".join(f"{c} {nombre_cwe(c)}".strip() for c in cve.cwes[:1]) or "—"
        estado = f"parcheado ({cve.backport})" if parcheado else (r.motivo or "")
        hija = arbol.insert(iid, "end", text=texto_fila(cve, revision), tags=etiquetas_fila(r, revision, parcheado),
                            values=_valores_cve(r, tipo, estado))
        hijas.append((hija, r))
    return hijas


def pintar_revision(t, revision: Optional[Revision], cambiar: Callable[[str], None],
                    escribir_nota: Callable[[], None]) -> None:
    """Botones de estado (el actual, resaltado) y la nota de este CVE en este puerto."""
    from ..revisiones import ESTADOS
    t.escribir("\nTu revisión (solo en este equipo y puerto)\n", "seccion")
    actual = revision.estado if revision else ""
    for estado in ESTADOS:
        nombre = estado or "Sin revisar"
        if estado == actual:
            t.escribir(f"[{nombre}]", "seccion")
        else:
            t.enlace(nombre, lambda e=estado: cambiar(e))
        t.escribir("   ")
    t.escribir("\n")
    if revision and revision.nota:
        t.escribir(f"{revision.nota}\n", "codigo")
    t.enlace("Editar la nota…" if revision and revision.nota else "Escribir una nota…", escribir_nota)
    t.escribir("\n")


def pedir_nota(padre: tk.Misc, actual: str) -> Optional[str]:
    """Ventana para escribir la nota (varias líneas). None si se cancela."""
    ventana = tk.Toplevel(padre)
    ventana.title("Nota del CVE")
    ventana.transient(padre.winfo_toplevel())
    texto = tk.Text(ventana, width=70, height=10, wrap="word")
    texto.insert("1.0", actual)
    texto.pack(fill="both", expand=True, padx=8, pady=8)
    resultado: List[Optional[str]] = [None]

    def aceptar() -> None:
        resultado[0] = texto.get("1.0", "end-1c").strip()
        ventana.destroy()

    botones = ttk.Frame(ventana)
    botones.pack(fill="x", padx=8, pady=(0, 8))
    ttk.Button(botones, text="Guardar", command=aceptar).pack(side="right")
    ttk.Button(botones, text="Cancelar", command=ventana.destroy).pack(side="right", padx=6)
    texto.focus_set()
    esperar_dialogo(padre, ventana)
    return resultado[0]
