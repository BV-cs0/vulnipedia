"""Salida de la terminal. Solo los colores de la aplicación pueden contener escapes."""
import json
import os
import re
import sys
from dataclasses import dataclass
from typing import Iterable, Tuple

from .descarga_local import Paso
from .exportar import _limpio
from .filtro import Resultado
from .inventario import Analisis, clave_servicio, estado_puerto, nombre_puerto, resumen, titulo_equipo
from .modelos import Cve
from .nmap_xml import Informe
from .wiki import EntradaWiki

_COLORES = {"titulo": "92", "CRITICAL": "95", "HIGH": "91", "MEDIUM": "38;5;208", "LOW": "93"}
_GRAVEDAD = {"CRITICAL": "Crítica", "HIGH": "Alta", "MEDIUM": "Media", "LOW": "Baja"}


def preparar_flujos() -> None:
    for flujo in (sys.stdout, sys.stderr):
        configurar = getattr(flujo, "reconfigure", None)
        if configurar:
            configurar(encoding="utf-8", errors="replace")


def _datos_limpios(valor: object) -> object:
    """Conserva los tipos JSON y limpia también el texto que recibirá quien lo decodifique."""
    if isinstance(valor, str):
        return _limpio(valor)
    if isinstance(valor, dict):
        return {_limpio(k): _datos_limpios(v) for k, v in valor.items()}
    if isinstance(valor, (tuple, list)):
        return tuple(_datos_limpios(v) for v in valor)
    return valor


@dataclass(frozen=True)
class Salida:
    json: bool = False
    sin_color: bool = False

    def escribir(self, *campos: object, anchos: Tuple[int, ...] = (), tono: str = "",
                 error: bool = False, documento: bool = False) -> None:
        """Limpia cada celda antes de alinear y colorear. El JSON escapa los controles al serializar."""
        if documento:
            if not self.json:
                return
            try:
                texto = json.dumps(_datos_limpios(campos[0]), ensure_ascii=True, allow_nan=False)
            except ValueError as exc:
                raise ValueError("No se puede generar JSON con valores no finitos.") from exc
        else:
            if self.json and not error:
                return
            celdas = tuple(_limpio(c) for c in campos)
            texto = "  ".join(c.ljust(anchos[i]) if i < len(anchos) else c
                              for i, c in enumerate(celdas)).rstrip()
            if (not error and tono in _COLORES and not self.sin_color and "NO_COLOR" not in os.environ
                    and sys.stdout.isatty()):
                texto = f"\033[{_COLORES[tono]}m{texto}\033[0m"
        print(texto, file=sys.stderr if error else sys.stdout, flush=True)

    def ayuda(self, texto: str) -> None:
        lineas = texto.splitlines()
        if self.json:
            self.escribir({"codigo": 0, "ayuda": lineas}, documento=True)
            return
        # Respeta las sangrías y las columnas de argparse después de limpiar las celdas.
        for linea in lineas:
            partes = re.split(r"( {2,})", linea)
            anchos = tuple(len(c) + len(s) - 2 for c, s in zip(partes[::2], partes[1::2]))
            self.escribir(*partes[::2], anchos=anchos)

    def progreso(self, texto: str) -> None:
        self.escribir(texto, error=True)

    def paso(self, paso: Paso) -> None:
        if paso.total and paso.total > 0:
            fraccion = min(1.0, max(0.0, paso.hecho / paso.total))
            barra = ("#" * int(fraccion * 20)).ljust(20, "-")
            self.progreso(f"{paso.texto} [{barra}] {fraccion:.0%}")
        elif paso.hecho:
            self.progreso(f"{paso.texto} {paso.hecho / (1 << 20):.1f} MB")
        else:
            self.progreso(paso.texto)

    def tabla(self, resultados: Iterable[Resultado]) -> None:
        anchos = (18, 11, 5, 4, 8)
        self.escribir("CVE", "Gravedad", "CVSS", "KEV", "Estado", "Versiones afectadas",
                      anchos=anchos, tono="titulo")
        for r in resultados:
            c = r.cve
            nota = f"{c.cvss:.1f}" if c.cvss is not None else "—"
            self.escribir(c.id, _GRAVEDAD.get(c.gravedad, "Sin puntuar"), nota, "Sí" if c.kev else "—",
                          r.estado, r.motivo, anchos=anchos, tono=c.gravedad)

    def ficha(self, cve: Cve) -> None:
        self.escribir(cve.id, _GRAVEDAD.get(cve.gravedad, "Sin puntuar"), tono=cve.gravedad)
        nota = f"{cve.cvss:.1f}" if cve.cvss is not None else "Sin puntuar"
        self.escribir("Publicado", cve.publicado, anchos=(12,))
        self.escribir("CVSS", nota, cve.vector, anchos=(12,))
        self.escribir("KEV", "Sí" if cve.kev else "Sin marca", anchos=(12,))
        if cve.epss is not None:
            self.escribir("EPSS", f"{cve.epss:.2%}", anchos=(12,))
        self.escribir("CWE", ", ".join(cve.cwes) or "—", anchos=(12,))
        self.escribir(cve.descripcion)
        for referencia in cve.referencias:
            self.escribir(referencia.url)

    def inventario(self, informe: Informe, hechos: Analisis) -> None:
        self.escribir(resumen(informe).contador, tono="titulo")
        for equipo in informe.hosts:
            if equipo.estado != "up":
                continue
            self.escribir(titulo_equipo(equipo), tono="titulo")
            for puerto in equipo.puertos:
                hecho = hechos.get(clave_servicio(equipo, puerto))
                self.escribir(nombre_puerto(puerto), puerto.servicio, puerto.producto, puerto.version,
                              hecho.estado if hecho else estado_puerto(puerto), anchos=(11, 12, 18, 10))
                if hecho and hecho.mensaje:
                    self.escribir(hecho.mensaje)
                if hecho and hecho.resultados:
                    self.tabla(hecho.resultados)
                if hecho and hecho.corregidos:
                    self.escribir(f"Corregidos por la distribución: {len(hecho.corregidos)}")

    def wiki(self, entrada: EntradaWiki) -> None:
        self.escribir(entrada.id, entrada.nombre, tono="titulo")
        for titulo, textos in (("", (entrada.resumen, entrada.que_es)),
                               ("Cómo reconocerlo", entrada.como_reconocerlo),
                               ("Ejemplo", (entrada.ejemplo,)),
                               ("Cómo corregirlo", entrada.como_arreglarlo),
                               ("OWASP", (entrada.owasp,)), ("Relacionados", (", ".join(entrada.relacionados),))):
            if titulo and any(textos):
                self.escribir(titulo, tono="titulo")
            for texto in textos:
                for linea in texto.split("\n"):
                    if linea:
                        self.escribir(linea)
