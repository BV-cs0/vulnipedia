import threading
import time
from datetime import timedelta
from unittest.mock import Mock, patch

from test_descarga_local import EntornoLocal
from vulnipedia.actualizador import Actualizador
from vulnipedia.descarga_local import ErrorActualizacion, Informe


class PruebasActualizador(EntornoLocal):
    def test_no_reanuda_una_primera_descarga_cancelada(self) -> None:
        with self.assertRaisesRegex(ErrorActualizacion, "cancelada"):
            self.actualizar(cancelado=lambda: bool(self.consultas))
        self.assertEqual(self.base.metadatos()["estado"], "a_medias")
        with patch("vulnipedia.actualizador.actualizar") as ejecutar:
            Actualizador(self.base, ahora=lambda: self.fecha)._comprobar()
            ejecutar.assert_not_called()

    def test_solo_si_existe_esta_activo_y_toca(self) -> None:
        activo = False
        fin = Mock()
        tarea = Actualizador(self.base, lambda: activo, al_acabar=fin, ahora=lambda: self.fecha)
        with patch("vulnipedia.actualizador.actualizar", return_value=Informe()) as ejecutar:
            activo = True
            tarea._comprobar()
            self.assertFalse(self.base.estado().existe)
            self.actualizar()
            tarea._comprobar()
            activo = False
            self.fecha += timedelta(hours=3)
            tarea._comprobar()
            ejecutar.assert_not_called()
            activo = True
            tarea._comprobar()
            ejecutar.assert_called_once()
            fin.assert_called_once_with(Informe())
            tarea.parar()
            tarea._comprobar()
            ejecutar.assert_called_once()

    def test_hilo_avisa_y_se_detiene(self) -> None:
        self.actualizar()
        self.fecha += timedelta(hours=3)
        aviso = threading.Event()
        errores = []

        def al_fallar(error: Exception) -> None:
            errores.append(error)
            aviso.set()

        tarea = Actualizador(self.base, al_fallar=al_fallar, ahora=lambda: self.fecha)
        with patch("vulnipedia.actualizador.actualizar", side_effect=ErrorActualizacion("Sin conexión")):
            tarea.iniciar()
            try:
                self.assertTrue(aviso.wait(5))
            finally:
                tarea.parar()
            self.assertFalse(tarea._hilo.is_alive())
            self.assertEqual(str(errores[0]), "Sin conexión")

    def test_parar_y_volver_a_iniciar_deja_un_hilo_vivo(self) -> None:
        self.actualizar()
        self.fecha += timedelta(hours=3)
        llamadas = []
        empezado = threading.Event()

        def lento(base: object, cancelado: object = None, **opciones: object) -> Informe:
            llamadas.append(cancelado)
            empezado.set()
            while not cancelado():
                time.sleep(0.01)
            return Informe()

        tarea = Actualizador(self.base, ahora=lambda: self.fecha)
        with patch("vulnipedia.actualizador.actualizar", side_effect=lento):
            tarea.iniciar()
            self.assertTrue(empezado.wait(5))
            primero = tarea._hilo
            tarea.iniciar()                              # ya trabaja: no arranca otro
            self.assertIs(tarea._hilo, primero)
            self.assertIs(tarea.solicitar_parada(), primero)
            primero.join(5)
            self.assertFalse(primero.is_alive())
            empezado.clear()
            tarea.iniciar()
            try:
                self.assertTrue(empezado.wait(5))
                self.assertIsNot(tarea._hilo, primero)
                self.assertTrue(tarea._hilo.is_alive())
                self.assertTrue(llamadas[0]())          # la señal del primero sigue parada…
                self.assertFalse(llamadas[1]())         # …y la del segundo no
            finally:
                tarea.parar()
            self.assertFalse(tarea._hilo.is_alive())
