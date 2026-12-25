"""Comprobación de la base al arrancar y cada dos horas, sin bloquear la ventana."""
import threading
import warnings
from datetime import datetime, timedelta
from typing import Callable, Optional, Union

from .base_local import BaseLocal
from .descarga_local import Informe, Paso, actualizar, ahora_utc, fecha_utc

INTERVALO = timedelta(hours=2)
ESPERA_AL_PARAR = 5.0          # segundos que `parar()` espera a que el hilo termine


def _avisar(error: Exception) -> None:
    warnings.warn(str(error), RuntimeWarning)


class Actualizador:
    def __init__(self, base: BaseLocal, actualizar_solo: Union[bool, Callable[[], bool]] = True,
                 al_paso: Optional[Callable[[Paso], None]] = None,
                 al_acabar: Optional[Callable[[Informe], None]] = None,
                 al_fallar: Callable[[Exception], None] = _avisar,
                 ahora: Callable[[], datetime] = ahora_utc) -> None:
        self.base = base
        self.actualizar_solo = actualizar_solo
        self.al_paso = al_paso
        self.al_acabar = al_acabar
        self.al_fallar = al_fallar
        self.ahora = ahora
        self._parada = threading.Event()        # la del hilo actual; cada hilo tiene la suya
        self._hilo: Optional[threading.Thread] = None
        self._cerrojo = threading.Lock()

    def iniciar(self) -> None:
        """Arranca una sola vez aunque se llame de nuevo mientras trabaja. Tras `parar()` arranca otro hilo
        con su propia señal (el anterior termina por su cuenta sin llevarse al nuevo)."""
        with self._cerrojo:
            anterior = self._hilo
            if anterior is not None and anterior.is_alive() and not self._parada.is_set():
                return
            if anterior is not None and anterior.is_alive() and anterior is not threading.current_thread():
                anterior.join(ESPERA_AL_PARAR)
            parada = threading.Event()
            self._parada = parada
            self._hilo = threading.Thread(target=self._bucle, args=(parada,), name="Actualización NVD",
                                          daemon=True)
            self._hilo.start()

    def solicitar_parada(self) -> Optional[threading.Thread]:
        """Señala la parada y devuelve el hilo que debe liberar el bloqueo de la base."""
        with self._cerrojo:
            self._parada.set()
            return self._hilo

    def parar(self, espera: float = ESPERA_AL_PARAR) -> None:
        """Interrumpe la espera o la descarga en curso y espera (como mucho `espera` s) a que acabe."""
        hilo = self.solicitar_parada()
        if hilo is not None and hilo.is_alive() and hilo is not threading.current_thread():
            hilo.join(espera)

    def _comprobar(self, parada: Optional[threading.Event] = None) -> None:
        parada = parada or self._parada
        activo = self.actualizar_solo() if callable(self.actualizar_solo) else self.actualizar_solo
        if not activo or not self.base.ruta.is_file() or parada.is_set():
            return
        meta = self.base.metadatos()
        if meta.get("estado") != "completa":
            return
        ultima = fecha_utc(meta.get("comprobada", ""))
        if fecha_utc(self.ahora().isoformat()) - ultima < INTERVALO:
            return
        informe = actualizar(self.base, progreso=self.al_paso, cancelado=parada.is_set, ahora=self.ahora)
        if parada.is_set():
            return
        if self.al_acabar:
            self.al_acabar(informe)
        else:
            for aviso in informe.avisos:
                warnings.warn(aviso, RuntimeWarning)

    def _bucle(self, parada: threading.Event) -> None:
        while not parada.is_set():
            try:
                self._comprobar(parada)
            except Exception as error:
                if not parada.is_set():
                    self.al_fallar(error)
            parada.wait(INTERVALO.total_seconds())
