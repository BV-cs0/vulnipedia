"""«Comparar con…» de la pestaña Escanear (pestaña «Cambios») y la exportación del informe en varios formatos."""
from dataclasses import replace
from pathlib import Path
from tkinter import filedialog
from typing import Callable, Dict, Optional, Tuple

from .. import analisis, comparar, exportar, inventario, nmap, whatweb
from ..revisiones import Clave, Revision
from ..comparar import Cambios
from ..informe_pdf import DatosAuditoria
from ..nmap_xml import Informe
from . import tema
from .estilos import EscritorTexto

Comparacion = Tuple[Path, Cambios, str]


def con_revisiones(hechos: inventario.Analisis, revisiones: Dict[Clave, Revision]) -> inventario.Analisis:
    """Copia del análisis en la que cada CVE revisado lleva tu estado y tu nota junto a sus versiones
    afectadas, para que salgan en cualquier formato del informe."""
    def anotar(a: analisis.AnalisisServicio, r):
        rev = revisiones.get((a.host, a.puerto.numero, a.puerto.protocolo, r.cve.id))
        if rev is None:
            return r
        nota = " ".join(rev.nota.split())
        extra = " · ".join(x for x in (rev.estado, nota[:300]) if x)
        return replace(r, motivo=f"{r.motivo} · [{extra}]" if r.motivo else f"[{extra}]")

    def parcheado(r):
        # Se basan en lo que dice el banner, que el objetivo controla: en el informe salen, para verificarlos.
        aviso = f"[parcheado en {r.cve.backport} según el banner: verificar]"
        return replace(r, motivo=f"{r.motivo} · {aviso}" if r.motivo else aviso)

    return {k: replace(a, resultados=tuple(anotar(a, r) for r in a.resultados)
                       + tuple(anotar(a, parcheado(r)) for r in a.corregidos)) for k, a in hechos.items()}


def guardar(informe: Informe, origen: Path, destino: Path, hechos: inventario.Analisis,
            nombre_cwe: Callable[[str], str], datos: Optional["DatosAuditoria"] = None) -> None:
    """PDF de auditoría, Markdown, HTML, CSV o JSON según la extensión; nunca encima del escaneo original."""
    if destino.suffix.lower() == ".md":
        inventario.guardar_informe(informe, origen, destino, hechos, nombre_cwe)
        return
    if destino.resolve() == origen.resolve() or destino.name.endswith(whatweb.EXTENSION):
        raise ValueError("Elige otro archivo para conservar el escaneo original.")
    exportar.exportar(destino, informe, hechos, nombre_cwe, datos)


def preparar_colores_cambios(texto) -> None:
    p = tema.actual()
    colores = {comparar.NUEVO: p.riesgo["alta"], comparar.CERRADO: p.tenue, comparar.CAMBIO: p.acento,
               comparar.MEJOR: p.acento, comparar.PEOR: p.riesgo["alta"]}
    for etiqueta, color in colores.items():
        texto.tag_configure(etiqueta, foreground=color)


def pintar_vacio(texto) -> None:
    with EscritorTexto(texto) as t:
        t.escribir("Comparar escaneos\n", "titulo")
        t.escribir("Abre o lanza un escaneo, espera a que se busquen sus CVE y pulsa «Comparar con…» para elegir "
                   "uno anterior del mismo objetivo. Aquí verás qué puertos se han abierto o cerrado, qué "
                   "versiones han cambiado y qué CVE son nuevos o ya no están.")


class ComparacionEscaneos:
    """Mixin de PestanaEscanear: usa sus _informe, _ruta, _analisis, _lanzar, _liberar y _fichas."""

    def comparar_con(self) -> None:
        actual, ruta_actual, hechos = self._informe, self._ruta, dict(self._analisis)
        if actual is None or ruta_actual is None:
            return
        if any(self._arbol.set(i, "cve") == analisis.BUSCANDO for i in self._iid_servicio.values()):
            self.ventana.estado("Espera a que se terminen de buscar los CVE de este escaneo para comparar.")
            return
        carpeta = ruta_actual.parent
        elegido = filedialog.askopenfilename(
            parent=self, title="Comparar con un escaneo anterior", initialdir=str(carpeta),
            filetypes=(("Escaneos de Vulnipedia", "*.xml *.web.json"), ("Todos", "*")))
        if not elegido or Path(elegido) == ruta_actual:
            return
        antes = Path(elegido)
        avisar, barra = self.servicios.avisar, self._barra
        progreso = lambda m: avisar(lambda: barra.ocupado(m))                    # noqa: E731
        self._lanzar(lambda: self._calcular_cambios(antes, actual, hechos, progreso),
                     lambda resultado: self._mostrar_cambios(resultado, ruta_actual), "Comparando escaneos…")

    def _calcular_cambios(self, ruta: Path, actual: Informe, hechos: inventario.Analisis,
                          progreso: Callable[[str], None]) -> Comparacion:
        """En otro hilo: lee el escaneo anterior, busca sus CVE (casi todo sale de la caché) y compara."""
        anterior = whatweb.leer_escaneo(ruta)
        previos, aviso = analisis.analizar(anterior, self.servicios.nvd, self.servicios.marcar_kev,
                                           progreso=lambda m: progreso("Escaneo anterior · " + m),
                                           backports=self.servicios.marcar_backports)
        fallidos = sum(a.estado == analisis.ERROR for a in [*previos, *hechos.values()])
        if fallidos:
            aviso = (f"{fallidos} servicios no se han podido consultar en NVD: sus CVE no se comparan. "
                     + aviso).strip()
        analisis_antes = {(a.host, a.puerto.numero, a.puerto.protocolo): a for a in previos}
        return ruta, comparar.comparar(anterior, actual, analisis_antes, hechos), aviso

    def _mostrar_cambios(self, resultado: Comparacion, ruta_actual: Path) -> None:
        self._liberar()
        ruta_antes, cambios, aviso = resultado
        titulo_antes, titulo_despues = nmap.nombre_de_escaneo(ruta_antes), nmap.nombre_de_escaneo(ruta_actual)
        with EscritorTexto(self._cambios) as t:
            t.escribir("Cambios entre escaneos\n", "titulo")
            t.escribir(f"Antes: {titulo_antes}\nAhora: {titulo_despues}\n\n", "subtitulo")
            if aviso:
                t.escribir(f"Aviso: {aviso}\n\n", comparar.PEOR)
            for etiqueta, linea in comparar.lineas_resumen(cambios):
                t.escribir(linea + "\n", etiqueta)
        self._fichas.select(self._cambios.master)
        resumen = "sin cambios" if cambios.vacio else "hay cambios: mira la pestaña «Cambios»"
        self._barra.ocupado(f"Comparado con {titulo_antes}: {resumen}.", 100)
