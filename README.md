# Vulnipedia

![versión](https://img.shields.io/badge/versión-0.2.1-blue) ![python](https://img.shields.io/badge/python-3.9%2B-blue) ![licencia](https://img.shields.io/badge/licencia-MIT-green)

Aplicación de escritorio para Linux (también funciona en Windows). **Escanea con nmap** (y WhatWeb para las
webs) o escribe un **producto y su versión**, y te dice:

- **qué CVE le afectan**, con su gravedad CVSS y por qué afectan («8.5.0 ≤ v < 8.5.1»);
- **cuáles se están explotando de verdad** (catálogo KEV de la CISA), **cuáles tienen exploit público** en
  Metasploit o Exploit-DB y **qué probabilidad hay de que se exploten** (EPSS);
- **el riesgo de cada puerto** (alta, media, baja) y qué hacer para corregirlo;
- **qué ha cambiado** desde el escaneo anterior;
- **qué es cada tipo de fallo (CWE)**, con una wiki en español: qué es, cómo reconocerlo, un ejemplo y cómo se arregla.

Pincha en cualquier columna para ordenar (por ejemplo, los CVE con exploit en Metasploit arriba), marca cada
CVE como revisado, confirmado o falso positivo, y exporta el informe en Markdown, HTML, CSV o JSON. Además,
guarda tus **hallazgos** de CTF, auditorías o bug bounty para tus writeups. Vulnipedia solo avisa y explica:
no lanza exploits.

![Vulnipedia: escaneo con nmap, riesgo por puerto y CVE ordenados por exploit de Metasploit](docs/captura.png)

| Buscar un producto y su versión | Cambios entre dos escaneos | Wiki de CWE en español |
|---|---|---|
| ![Buscar: Drupal 8.5.0 con KEV, MSF, EDB y EPSS](docs/buscar.png) | ![Cambios: versión nueva y CVE nuevos](docs/cambios.png) | ![Wiki: ficha de CWE-22](docs/wiki.png) |

## Ejemplo

Producto **Drupal** y versión **8.5.0**: salen 47 CVE, 7 de ellos explotados (KEV). Entre ellos:

| | CVSS | CVE | Tipo |
|---|---|---|---|
| KEV | 9.8 | **CVE-2018-7600 (Drupalgeddon 2)** | CWE-20 |
| KEV | 9.8 | CVE-2018-7602 (Drupalgeddon 3) | CWE-94 |
| KEV | 8.1 | CVE-2019-6340 | CWE-502 |
| | 9.8 | CVE-2019-6339 | CWE-20 |

Con la versión 8.5.1, CVE-2018-7600 ya no sale, porque se arregló en esa versión.

## Instalar en Linux

Necesitas Python 3.9 o superior con tkinter:

```bash
# Debian, Ubuntu, Kali, Mint
sudo apt install python3-tk pipx
# Fedora
sudo dnf install python3-tkinter pipx
# Arch, Manjaro
sudo pacman -S tk python-pipx
```

Después instala Vulnipedia:

```bash
pipx install ./vulnipedia-0.2.1.zip   # el zip descargado, o la carpeta descomprimida
vulnipedia                           # abre la ventana
vulnipedia --crear-acceso            # la añade al menú de aplicaciones
```

Para actualizar a un zip más nuevo: `pipx install --force ./vulnipedia-X.Y.Z.zip`. Para quitarla: `pipx uninstall vulnipedia`.

También puedes ejecutarla sin instalar: descomprime el zip y lanza `python3 -m vulnipedia` desde la carpeta.

Para sacarle todo el partido en Parrot o Kali (cada una es opcional):

```bash
sudo apt install nmap whatweb exploitdb metasploit-framework
```

## Cómo se usa

Las pestañas, de izquierda a derecha, son **Escanear**, **Buscar**, **Wiki** y **Hallazgos**.
**Escanear** lanza nmap y busca los CVE de lo que encuentra. **Buscar** sirve para un producto y una versión concretos:

1. **Producto:** escribe su nombre («drupal», «openssl», «apache tomcat») y pulsa *Buscar producto*. Si ya sabes cómo lo llama NVD, escribe `fabricante:producto` (por ejemplo `drupal:drupal`).
2. **Versión:** escribe la tuya (`8.5.0`, `8.5.0-rc1`) o elígela en la lista. Si no sabes la versión exacta, escribe la rama (`8`, `8.x`, `8.5` o incluso `Drupal 8`) y saldrán los CVE que afectan a alguna versión de esa rama, cada uno con los tramos de versiones afectados.
3. **Buscar CVE.** Primero salen los explotados, luego por gravedad. Puedes filtrar por tipo de fallo o dejar solo los KEV.
4. Al pinchar un CVE ves su ficha: el rango de versiones afectadas, la ficha KEV, la descripción, las referencias (los exploits públicos van primero) y el enlace a la wiki de su CWE. Con *Guardar como hallazgo* lo pasas a la pestaña **Hallazgos**.

> **Ojo:** un fallo que encuentres en la web propia de una empresa normalmente **no tiene CVE**. Los CVE son para software que se publica, no para una web concreta. En ese caso lo que te sirve para el informe es el **CWE** (el tipo de fallo), que tienes en la pestaña *Wiki*.

## Escanear con nmap

La pestaña **Escanear** junta nmap y Vulnipedia: lanza nmap con detección de versiones (`-sV`) y, para cada
servicio que encuentra con su versión, busca los CVE en NVD y marca los que se están explotando (KEV).

Escanea solo equipos para los que tengas permiso: los tuyos, los de un CTF o los de un programa de bug bounty
que lo permita.

1. Instala nmap: `sudo apt install nmap` (Debian, Ubuntu, Kali), `sudo dnf install nmap` (Fedora) o
   `sudo pacman -S nmap` (Arch). Sin nmap, la pestaña sigue sirviendo para abrir XML.
2. Escribe el **objetivo**: una IP (`10.10.11.42`), una red (`192.168.1.0/24`, como mucho /16), un rango
   (`10.0.0.1-20`) o un nombre de equipo. Puedes poner varios separados por espacios o comas.
3. Elige un **perfil** o escribe tus propias **opciones de nmap**:

   | Perfil | Opciones |
   |---|---|
   | Rápido | `-sV -T4 --top-ports 1000 --open` |
   | Estándar | `-sC -sV -T4 --open` |
   | Completo | `-sV -sC -T4 -p- --open` |
   | Discreto | `-sV -T2 --top-ports 1000 --open` |

   Si cambias las opciones (por ejemplo `-p- -sV --open` o `--script vuln -p 80,443`), el perfil pasa a
   *Personalizado*. Solo no se admiten las que chocan con la app: `-oN/-oX/-oG/-oA` (el resultado lo guarda
   ella), `-iL`/`-iR` (los objetivos van en su campo) y `--resume`. Sin `-sV` nmap no saca versiones y no
   habrá CVE.
   Con **Analizar también las webs con WhatWeb** marcado, al acabar nmap se lanza
   [WhatWeb](https://github.com/urbanadventurer/WhatWeb) sobre cada puerto web (http, https…). Detecta qué hay
   dentro (WordPress, Drupal, Joomla, PHP, jQuery, nginx…) y Vulnipedia busca también sus CVE: salen como
   filas `80/web` debajo del puerto. Por defecto usa `-a 1` (una sola petición por web); en *Opciones de
   WhatWeb* puedes poner, por ejemplo, `-a 3` o `--user-agent "…"`. Para analizar **solo una web**, sin nmap,
   escribe su URL en *Objetivo* (`http://10.10.11.42/` o `https://web.htb:8443/`). WhatWeb viene en Parrot y
   Kali; si no lo tienes: `sudo apt install whatweb`.
4. Pulsa **> Escanear**. En *Salida de nmap* ves lo que va haciendo y en la barra, el progreso. **Cancelar**
   lo para.
5. Al acabar, Vulnipedia busca los CVE de cada servicio. Arriba ves cuántos hay de cada gravedad (crítica en
   morado, alta en rojo, media en naranja, baja en amarillo) y cuántos están explotados.
6. Cada puerto tiene un **riesgo**: *alta* (actuar ya: CVE explotados o críticos, Telnet, FTP anónimo, un
   script de nmap que lo marca como VULNERABLE), *media* (revisar: CVE altos o medios, SMB, RDP, bases de
   datos expuestas…) o *baja* (informativo). Los botones *todos / alta / media / baja* filtran el árbol.
   Si tienes **Metasploit** instalado (viene en Parrot y Kali), Vulnipedia lee su catálogo de módulos en tu
   equipo, sin internet, y marca en la columna **MSF** los CVE que tienen módulo: *Sí* si hay un exploit
   público, *aux* si solo hay módulos auxiliares. En la ficha del CVE sale el nombre del módulo. Un exploit
   público sube el riesgo del puerto a *alta*: es un ataque listo para usar, así que conviene corregirlo antes.
   Vulnipedia solo avisa: no lanza msfconsole. Si tu Metasploit está en otro sitio, indica la ruta de
   `modules_metadata_base.json` con la variable `VULNIPEDIA_MSF`.

   Con **Exploit-DB** instalado (`sudo apt install exploitdb`, el de `searchsploit`), la columna **EDB**
   cuenta los exploits públicos de cada CVE, y la ficha los enlaza. Se lee en local, sin internet; si está en
   otro sitio, indica la ruta de `files_exploits.csv` con `VULNIPEDIA_EXPLOITDB`.

   La columna **EPSS** es la probabilidad de que el CVE se explote en los próximos 30 días, según
   [FIRST](https://www.first.org/epss/). Sirve para decidir por dónde empezar: un CVE con CVSS 9,8 y EPSS del
   0,1 % preocupa menos que uno con CVSS 7,5 y EPSS del 90 %. Un EPSS del 50 % o más sube el riesgo a *alta*.
7. **Recomendaciones** lista los puertos de más a menos riesgo con por qué y qué hacer para corregirlo
   (actualizar a la versión que ya no tiene esos CVE, cerrar el puerto, desactivar el acceso anónimo…).
   La ficha de cada puerto lo repite, junto a lo que han comprobado los scripts de nmap (`-sC`).
8. En el árbol tienes equipo → puerto → CVE. Al pinchar un CVE ves su ficha; con doble clic se abre en NVD.
   **Pincha en la cabecera de una columna** para ordenar: con *MSF*, *KEV*, *EPSS*, *CVSS* o *Riesgo*
   suben primero los CVE y puertos que más preocupan, y el equipo con el peor puerto; con un segundo clic,
   al revés. Los puertos cerrados y los CVE ya parcheados quedan siempre al final.
   Desde un puerto, **Ver en Buscar** lleva esa versión a la pestaña Buscar.
9. **Tu revisión:** en la ficha de cada CVE puedes marcarlo como *Revisado* (✓), *Confirmado* (!) o *Falso
   positivo* (✗, sale en gris) y escribir una nota. Se recuerda por equipo y puerto, también al volver a
   abrir el escaneo o al escanear de nuevo, y sale en los informes.
10. **Historial** guarda todos tus escaneos: elige uno para volver a verlo. Con **Comparar con…** eliges otro
    escaneo anterior y la pestaña **Cambios** te dice qué ha cambiado: equipos y puertos nuevos o cerrados,
    versiones distintas, CVE nuevos o resueltos y si el riesgo de cada puerto ha subido o bajado.
11. **Exportar informe…** genera el informe en **Markdown**, **HTML** (con colores; desde el navegador se
    puede guardar como PDF con *Imprimir*), **CSV** (para una hoja de cálculo) o **JSON**, según la
    extensión que elijas. Revisa la orden y las direcciones antes de compartirlo.

Si ya tienes un escaneo hecho con `nmap -sV -oX salida.xml …`, ábrelo con **Abrir XML…**: se analiza igual.
Para probar sin escanear nada, abre `tests/datos/nmap_dos_hosts.xml`.

Detalles:

- Sin root, nmap usa *connect scan*, que es más lento y ruidoso que el SYN de `sudo`. Vulnipedia nunca usa sudo.
- El aspecto es tipo terminal (fondo negro, letra verde). En **Ajustes → Aspecto** puedes cambiar al tema claro.
- Los escaneos se guardan en la carpeta de datos (`~/.local/share/vulnipedia/escaneos/`), solo legibles por ti.
- Si nmap no saca la versión de un servicio, no se le buscan CVE: prueba el perfil con scripts o búscalo a mano.
- **Backports:** las distribuciones Linux corrigen fallos sin cambiar el número de versión. Cuando nmap da la
  versión del paquete («OpenSSH 7.2p2 Ubuntu 4ubuntu2.10», «OpenSSH 7.9p1 Debian 10+deb10u2»), Vulnipedia
  consulta en [OSV](https://osv.dev/) los avisos de seguridad de Ubuntu y Debian y aparta los CVE que ese
  paquete ya corrige: salen en gris al final, como *parcheado*, y no cuentan para el riesgo. Si nmap no da la
  versión del paquete (lo normal en Apache o nginx), no se puede saber: confirma cada CVE antes de reportarlo.

## De dónde salen los datos

- **CVE y versiones:** la API 2.0 de [NVD](https://nvd.nist.gov/) (NIST).
- **Vulnerabilidades explotadas:** el [catálogo KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) de la CISA.
- **Tipos de vulnerabilidad:** [MITRE CWE](https://cwe.mitre.org/). Las fichas en español de la wiki son propias.
- **Probabilidad de explotación:** [EPSS](https://www.first.org/epss/) de FIRST (24 horas en caché).
- **Parches de Debian y Ubuntu:** [OSV](https://osv.dev/) (7 días en caché).
- **Exploits públicos:** los catálogos de Metasploit y Exploit-DB que haya en tu equipo, sin internet.

Las respuestas se guardan en caché (`~/.cache/vulnipedia`): los CVE y la lista KEV durante 24 horas, y los productos y sus versiones durante 7 días. Con *Actualizar datos* se vuelven a descargar.

Este producto usa la API de NVD, pero NVD no lo avala ni lo certifica.

### Límites de la API de NVD

Sin clave, NVD admite 5 consultas cada 30 segundos y Vulnipedia espera 6 segundos entre una y otra. Con una [clave gratuita](https://nvd.nist.gov/developers/request-an-api-key) va unas 10 veces más rápido. Se pone en *Ajustes → Clave de la API de NVD…* y se guarda en `~/.config/vulnipedia/ajustes.json` con permisos `600`.

## Dónde guarda tus cosas

| Qué | Dónde |
|---|---|
| Hallazgos | `~/.local/share/vulnipedia/hallazgos.db` |
| Revisiones y notas de cada CVE | `~/.local/share/vulnipedia/revisiones.db` |
| Ajustes (clave de la API) | `~/.config/vulnipedia/ajustes.json` |
| Caché | `~/.cache/vulnipedia/` |

Si hay una versión nueva, la barra de abajo lo avisa con un enlace para descargarla. Vulnipedia nunca se actualiza sola.

## Desarrollo

```bash
python3 -m unittest discover -s tests
```

Sin dependencias: solo la biblioteca estándar de Python.

## Licencia

MIT © Bryan Valenzuela
