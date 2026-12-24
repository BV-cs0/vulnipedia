"""WhatWeb de mentira para las pruebas: copia tests/datos/whatweb.json donde diga --log-json= y saca unas líneas."""
import shutil
import sys
import time
from pathlib import Path

DATOS = Path(__file__).with_name("whatweb.json")


def main(argumentos):
    salida = next((a.split("=", 1)[1] for a in argumentos if a.startswith("--log-json=")), None)
    urls = [a for a in argumentos if a.startswith("http")]
    if "--tarda" in argumentos:
        time.sleep(30)
    for url in urls:
        print(f"{url} [200 OK] Apache[2.4.49], WordPress[5.8.1]", flush=True)
    if salida:
        shutil.copyfile(DATOS, salida)
    return int(argumentos[argumentos.index("--codigo") + 1]) if "--codigo" in argumentos else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
