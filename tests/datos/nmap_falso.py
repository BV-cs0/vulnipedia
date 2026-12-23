"""Hace de nmap en las pruebas: imprime progreso, copia el XML de ejemplo a la ruta de -oX y sale con 0.
Con «--tarda» se queda esperando (para probar cancelar)."""
import shutil
import sys
import time
from pathlib import Path

argumentos = sys.argv[1:]
print("Starting Nmap 7.95 ( https://nmap.org )", flush=True)
if "--tarda" in argumentos:
    time.sleep(60)
print("Service scan Timing: About 52.17% done; ETC: 18:03 (0:00:12 remaining)", flush=True)
salida = Path(argumentos[argumentos.index("-oX") + 1])
shutil.copyfile(Path(__file__).with_name("nmap_dos_hosts.xml"), salida)
print("Nmap done: 3 IP addresses (2 hosts up) scanned in 40.12 seconds", flush=True)
sys.exit(int(argumentos[argumentos.index("--codigo") + 1]) if "--codigo" in argumentos else 0)
