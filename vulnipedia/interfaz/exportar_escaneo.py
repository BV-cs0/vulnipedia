"""«Exportar informe…» de la pestaña Escanear: PDF de auditoría (primero), Markdown, HTML, CSV o JSON."""
from pathlib import Path
from tkinter import filedialog
from typing import Optional, Tuple

from ..auditoria import datos_auditoria
from .comparar_vista import con_revisiones, guardar
from .dialogo_auditoria import pedir_auditoria

TIPOS_INFORME = (("PDF de auditoría", "*.pdf"), ("Markdown", "*.md"), ("HTML (se puede imprimir a PDF)", "*.html"),
                 ("CSV", "*.csv"), ("JSON", "*.json"))


class ExportarEscaneo:
    """Mezcla para PestanaEscanear: usa su informe, su análisis, `_lanzar`, `_liberar`, la barra y la ventana."""

    def exportar(self) -> None:
        informe, origen = self._informe, self._ruta
        hechos = con_revisiones(self._analisis, self._revisiones)
        if informe is None or origen is None:
            return
        ruta = filedialog.asksaveasfilename(parent=self, title="Exportar informe", defaultextension=".pdf",
                                            initialfile=origen.stem + ".pdf", filetypes=TIPOS_INFORME)
        if not ruta:
            return
        destino = Path(ruta)
        auditoria: Optional[Tuple[str, str]] = None
        if destino.suffix.lower() == ".pdf":
            auditoria = pedir_auditoria(self, self.ventana.estado)
            if auditoria is None:
                return
        nombre_cwe, nvd = self.servicios.wiki.nombre, self.servicios.nvd

        def tarea() -> None:
            datos = datos_auditoria(nvd, *auditoria) if auditoria is not None else None
            guardar(informe, origen, destino, hechos, nombre_cwe, datos)

        def guardado(_resultado: None) -> None:
            self._liberar()
            self._barra.ocupado("Informe guardado.", 100)
            self.ventana.estado(f"Informe guardado en {destino}")

        self._lanzar(tarea, guardado, "Generando el PDF de auditoría…" if auditoria else "Guardando el informe…")
