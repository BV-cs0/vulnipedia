# Vulnipedia

![versión](https://img.shields.io/badge/versión-0.3.0-blue) ![python](https://img.shields.io/badge/python-3.9%2B-blue) ![licencia](https://img.shields.io/badge/licencia-MIT-green)

Aplicación de escritorio para Linux (también funciona en Windows), con modo sin conexión, informes PDF de
auditoría y línea de comandos. **Escanea con nmap** (y WhatWeb para las webs) o escribe un **producto y su
versión**, y te dice:

- **qué CVE le afectan**, con su gravedad CVSS y por qué afectan («8.5.0 ≤ v < 8.5.1»);
- **cuáles se están explotando de verdad** (catálogo KEV de la CISA), **cuáles tienen exploit público** en
  Metasploit o Exploit-DB y **qué probabilidad hay de que se exploten** (EPSS);
- **el riesgo de cada puerto** (alta, media, baja) y qué hacer para corregirlo;
- **qué ha cambiado** desde el escaneo anterior;
- **qué es cada tipo de fallo (CWE)**, con una wiki en español: qué es, cómo reconocerlo, un ejemplo y cómo se arregla.

Pincha en cualquier columna para ordenar (por ejemplo, los CVE con exploit en Metasploit arriba), marca cada
CVE como revisado, confirmado o falso positivo, y exporta el informe en Markdown, HTML, CSV, JSON o PDF de
auditoría. Además, guarda tus **hallazgos** de CTF, auditorías o bug bounty para tus writeups. Vulnipedia solo
avisa y explica: no lanza exploits.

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

### Ejecutable (sin instalar Python)

En la [página de la última versión](https://github.com/BV-cs0/vulnipedia/releases/latest) descarga
`vulnipedia-0.3.0-linux-x86_64.tar.gz` y su `.sha256`:

```bash
sha256sum -c vulnipedia-0.3.0-linux-x86_64.tar.gz.sha256
tar -xzf vulnipedia-0.3.0-linux-x86_64.tar.gz
./vulnipedia                  # abre la ventana
./vulnipedia --crear-acceso   # la añade al menú de aplicaciones
./vulnipedia --help           # órdenes de terminal
```

Es un solo archivo para x86_64, compilado en Ubuntu 22.04 por GitHub Actions a partir de este repositorio. Funciona
en Parrot 6, Kali, Debian 12 y Ubuntu 22.04 o posteriores. Para una versión nueva, descarga el archivo nuevo: la app
avisa cuando hay una, pero no se sustituye sola.

### Con pipx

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
pipx install ./vulnipedia-0.3.0.zip   # el zip descargado, o la carpeta descomprimida
vulnipedia                           # abre la ventana
vulnipedia --crear-acceso            # la añade al menú de aplicaciones (solo Linux)
```

Para actualizar desde 0.2.1 u otro zip: `pipx install --force ./vulnipedia-0.3.0.zip`. Para quitarla:
`pipx uninstall vulnipedia`. Esto no borra la base sin conexión, que vive en la carpeta de datos (unos 900 MB).
Si quieres liberar ese espacio, bórrala antes con `vulnipedia base --borrar`.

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
11. **Exportar informe…** genera el informe en **PDF de auditoría** (ver más abajo), **Markdown**, **HTML**
    (con colores; desde el navegador se puede guardar como PDF con *Imprimir*), **CSV** (para una hoja de
    cálculo) o **JSON**, según la extensión que elijas. Revisa la orden y las direcciones antes de compartirlo.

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

## Sin conexión

Vulnipedia puede guardar una copia local de NVD en tu equipo. Con ella, **Buscar** y **Escanear** funcionan sin
internet y sin el límite de consultas de la API.

![Ajustes → Base sin conexión](docs/base.png)

Con la base completa, medida con NVD en diciembre de 2026: 434 409 CVE, 152 087 productos y 434 330
puntuaciones EPSS. Ocupa unos 900 MB en disco. La primera descarga son unos 340 MB y tarda unos 10 minutos.
Una consulta local tarda unos 0,03 segundos, y una comprobación sin cambios, unos 1 segundo.

La base está en `~/.local/share/vulnipedia/nvd-local.db` (en Windows, en `%APPDATA%\vulnipedia\`). Antes de
la primera descarga, Vulnipedia avisa del tamaño y comprueba que hay al menos 2 GB libres en ese disco.

### Cómo descargarla

1. En la ventana, abre **Ajustes → Base sin conexión…** y pulsa **Descargar**. Si la cancelas, la base queda
   a medias: pulsa **Actualizar ahora** para terminarla. Una descarga a medias no se reanuda sola.
2. O desde la terminal: `vulnipedia actualizar`. Con `--completa` revisa todos los años de NVD y el
   diccionario de productos, no solo los cambios recientes. Los ficheros que no han cambiado se saltan.

Para ver lo que tienes: `vulnipedia base`. Muestra el estado, los CVE, los productos, las puntuaciones EPSS,
la fecha de la última actualización y el tamaño. `vulnipedia base --borrar` la elimina.

### Modos

En **Ajustes → Base sin conexión… → Modo de consulta**:

| Modo | Qué hace |
|---|---|
| Automático | Usa la base si está descargada. Si no, consulta NVD en línea. Es el modo por defecto. |
| Siempre sin conexión | Usa solo la base y nada sale a internet. Si no está descargada, sale un error que te dice cómo descargarla. |
| Siempre en línea | Consulta NVD por internet, como en las versiones anteriores. |

En la terminal, `--sin-conexion` o `--en-linea` cambian el modo solo para esa orden. `actualizar` necesita
conexión, así que no admite `--sin-conexion`.

Lo que no depende de NVD sigue igual. Metasploit y Exploit-DB se leen en tu equipo. La lista KEV usa la última
copia guardada, aunque sea antigua, y Vulnipedia indica la fecha de esa copia. Las puntuaciones EPSS salen de
la base cuando se usa. Los parches de Debian y Ubuntu (OSV) necesitan internet: sin conexión no se consultan,
y Vulnipedia lo avisa.

### Se actualiza sola

Con la ventana abierta, la base se comprueba al abrirla y después cada 2 horas. Si la última comprobación
tiene más de 2 horas, lo hace enseguida. Normalmente solo baja los cambios de NVD, que se publican cada pocas
horas. Cada semana repasa también los años y el diccionario de productos. La actualización automática solo
actúa cuando la base está completa: la primera descarga y la reanudación se hacen a mano, con **Actualizar
ahora** o `vulnipedia actualizar`.

Para desactivarlo, quita la casilla **Actualizar sola cada 2 horas (mientras la app está abierta)** en el mismo
diálogo. El indicador de la barra de estado muestra si Vulnipedia consulta en línea o con la base.

Si no tienes la ventana abierta, la base no se actualiza. Para que lo haga igualmente, `vulnipedia programar`
**solo imprime** las instrucciones para Linux; no instala nada (ver «Desde la terminal»).

## Desde la terminal

Con una orden, `vulnipedia` funciona en la terminal. Sin orden, abre la ventana como siempre.
Escanea solo equipos para los que tengas permiso, igual que en la ventana.

| Orden | Para qué | Ejemplo |
|---|---|---|
| `buscar PRODUCTO VERSIÓN` | CVE de una versión concreta | `vulnipedia buscar drupal 8.5.0` |
| `buscar "RAMA"` | CVE de toda una rama | `vulnipedia buscar "drupal 8"` |
| `buscar FABRICANTE:PRODUCTO VERSIÓN` | Producto exacto, si ya sabes cómo lo llama NVD | `vulnipedia buscar drupal:drupal 8.5.0` |
| `cve ID` | Ficha de un CVE | `vulnipedia cve CVE-2018-7600` |
| `wiki CWE-N` | Ficha de un tipo de fallo en español | `vulnipedia wiki CWE-22` |
| `escanear OBJETIVO…` | nmap y CVE de lo que encuentra | `vulnipedia escanear 10.10.11.42 --perfil rapido` |
| `analizar ARCHIVO` | Analiza un escaneo ya hecho (XML de nmap o `.web.json` de WhatWeb) | `vulnipedia analizar escaneo.xml -o informe.html` |
| `actualizar` | Descarga o pone al día la base sin conexión, con barra de progreso | `vulnipedia actualizar --completa` |
| `base` | Estado de la base sin conexión (con `--borrar`, la borra) | `vulnipedia base` |
| `programar` | Imprime cómo dejar la base actualizándose sola (cron o systemd, en Linux) | `vulnipedia programar` |

`escanear` necesita nmap instalado, salvo que el objetivo sea solo una URL (entonces usa WhatWeb). Sin nmap,
usa `analizar` con un XML que ya tengas.

### Opciones

| Opción | Qué hace |
|---|---|
| `--json` | Escribe un documento JSON por la salida estándar y nada más. El progreso sale por la de error, así que sirve para scripts. |
| `--sin-conexion` / `--en-linea` | Fuerza el modo solo para esta orden. |
| `--todas` | Incluye las coincidencias dudosas (estado «Dudoso»). |
| `--solo-kev` | Muestra solo los CVE del catálogo KEV. Afecta a la pantalla y al JSON de la terminal, no al informe de `-o`. |
| `--min-cvss N` | Muestra solo los CVE con CVSS N o más (de 0 a 10). Mismo alcance que `--solo-kev`. |
| `--fallar-si GRAVEDAD` | Sale con código 3 si hay un CVE de esa gravedad o más grave, o un KEV con `kev`. Se evalúa antes de aplicar los filtros. Valores: `critica`, `alta`, `media`, `baja`, `kev`. |
| `-o ARCHIVO` | Escribe el informe. Solo en `escanear` y `analizar`. El formato sale de la extensión: `.pdf`, `.html`, `.md`, `.csv` o `.json`. El informe siempre incluye todos los CVE, sin filtrar. |
| `--organizacion NOMBRE` | Organización del PDF. Si no la pones, usa la de Ajustes. Solo afecta al PDF. |
| `--auditor NOMBRE` | Auditor del PDF. Si no lo pones, usa el de Ajustes. Solo afecta al PDF. |
| `--sin-color` | Quita los colores. También se quitan cuando la salida va a un fichero o hay una variable `NO_COLOR`. |
| `--version` | Muestra la versión y sale. |
| `--crear-acceso` | Añade Vulnipedia al menú de aplicaciones. Solo en Linux, y sin otra orden. |

`escanear` además acepta `--perfil rapido|estandar|completo|discreto`, `--opciones "…"` (opciones de nmap, con
las mismas prohibiciones que en la ventana; si el texto empieza por guion, escríbelo como `--opciones=-sV`),
`--whatweb` y `--opciones-whatweb "…"`.

El progreso (la consulta a NVD, el porcentaje de nmap) sale por **stderr**. El resultado sale por **stdout**, así
que `vulnipedia buscar drupal 8.5.0 > resultado.txt` guarda solo el resultado.

Ctrl+C cancela nmap o la descarga y sale con código 130, sin traza.

### Códigos de salida

| Código | Significado |
|---|---|
| 0 | Todo bien. |
| 1 | Error, o análisis incompleto: un servicio no se pudo consultar, o nmap o WhatWeb fallaron a medias. El mensaje sale en español por stderr, sin traza de Python. |
| 2 | Uso incorrecto: opción desconocida, falta un valor, o extensión de `-o` no válida. |
| 3 | `--fallar-si` ha encontrado lo que pediste. Tiene prioridad sobre el 1. |
| 130 | Cancelado con Ctrl+C. |

El informe de `-o` se escribe antes de devolver el código, así que también existe cuando sale 3 o 1 por un
análisis incompleto. Si nmap no llega a producir ningún resultado, no hay informe.

### Ejemplo en un script

Un escaneo nocturno que guarda el PDF y avisa si hay algo crítico:

```bash
#!/bin/sh
# Escaneo nocturno: guarda el PDF y avisa si hay algo crítico
OBJETIVO="192.168.1.0/24"
FECHA=$(date +%F)

vulnipedia escanear "$OBJETIVO" --perfil estandar --sin-conexion \
    --fallar-si critica -o "informe-$FECHA.pdf"
CODIGO=$?

case "$CODIGO" in
    0) echo "Sin vulnerabilidades críticas." ;;
    3) echo "Hay vulnerabilidades críticas. Revisa informe-$FECHA.pdf" ;;
    *) echo "Error $CODIGO. Mira el mensaje de arriba." >&2; exit "$CODIGO" ;;
esac
```

## Informe PDF de auditoría

El PDF de auditoría está pensado para imprimir o entregar. Lleva estas secciones, en este orden:

1. **Portada:** título, organización, auditor, fecha, objetivos escaneados y la versión de Vulnipedia.
   Va marcado como «CONFIDENCIAL».
2. **Resumen ejecutivo:** un párrafo con las cifras, una tabla de CVE por gravedad, el riesgo global y los
   10 hallazgos prioritarios. Se ordenan por KEV, exploit en Metasploit, exploit en Exploit-DB, CVSS y EPSS.
3. **Alcance y metodología:** objetivos, orden de nmap, fecha, fuentes de datos (si la información viene de la
   base sin conexión o de NVD en línea) y las limitaciones del escaneo.
4. **Equipos y servicios:** una tabla con equipo, puerto, servicio y versión, riesgo, CVE y KEV.
5. **Hallazgos detallados:** por equipo y puerto, con los motivos del riesgo, qué hacer y, si NVD lo indica, a
   partir de qué versión deja de afectar el fallo. Va también la tabla de CVE. Como mucho salen 15 CVE por
   servicio; el resto está en el CSV o el JSON. Los CVE que la distribución ya tiene parcheados van aparte, en gris.
6. **Anexo:** glosario (CVSS, EPSS, KEV, CWE, CPE) y un aviso de uso.

Si el escaneo no buscó CVE, el informe sale igual, con la portada, el inventario de equipos y servicios y el
anexo, pero sin las secciones de CVE.

![Informe PDF de auditoría](docs/pdf.png)

### Desde la ventana

1. Haz un escaneo o abre un XML.
2. Pulsa **Exportar informe…** y elige **PDF de auditoría (\*.pdf)**, la primera opción.
3. Rellena la organización y el auditor. Se guardan en Ajustes para la próxima vez.

### Desde la terminal

```bash
vulnipedia escanear 10.10.11.42 --perfil estandar -o informe.pdf \
    --organizacion "Nombre de la organización" --auditor "Nombre del auditor"

vulnipedia analizar escaneo.xml -o informe.pdf --organizacion "Nombre de la organización"
```

Desde la terminal, los datos de `--organizacion` y `--auditor` solo se usan para ese PDF; no se guardan en Ajustes.

Revisa el PDF antes de enviarlo. Lleva los equipos y las direcciones del escaneo.

## De dónde salen los datos

- **CVE y versiones:** la API 2.0 de [NVD](https://nvd.nist.gov/) (NIST), en línea, o la copia local de la base sin conexión.
- **Vulnerabilidades explotadas:** el [catálogo KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) de la CISA.
- **Tipos de vulnerabilidad:** [MITRE CWE](https://cwe.mitre.org/). Las fichas en español de la wiki son propias.
- **Probabilidad de explotación:** [EPSS](https://www.first.org/epss/) de FIRST (24 horas en caché; con la base sin conexión, sale de la base).
- **Parches de Debian y Ubuntu:** [OSV](https://osv.dev/) (7 días en caché).
- **Exploits públicos:** los catálogos de Metasploit y Exploit-DB que haya en tu equipo, sin internet. Vulnipedia solo los marca: nunca lanza un exploit.

Las respuestas se guardan en caché (`~/.cache/vulnipedia`): los CVE y la lista KEV durante 24 horas, y los productos y sus versiones durante 7 días. Con *Actualizar datos* se vuelven a descargar.

Este producto usa la API de NVD, pero NVD no lo avala ni lo certifica.

### Límites de la API de NVD

Sin clave, NVD admite 5 consultas cada 30 segundos y Vulnipedia espera 6 segundos entre una y otra. Con una [clave gratuita](https://nvd.nist.gov/developers/request-an-api-key) va unas 10 veces más rápido. Se pone en *Ajustes → Clave de la API de NVD…* y se guarda en `~/.config/vulnipedia/ajustes.json` con permisos `600`. Este límite solo afecta al modo en línea: con la base sin conexión no se consulta NVD.

## Dónde guarda tus cosas

| Qué | Dónde |
|---|---|
| Hallazgos | `~/.local/share/vulnipedia/hallazgos.db` |
| Revisiones y notas de cada CVE | `~/.local/share/vulnipedia/revisiones.db` |
| Base sin conexión (NVD) | `~/.local/share/vulnipedia/nvd-local.db` |
| Ajustes (clave de la API, auditor, modo) | `~/.config/vulnipedia/ajustes.json` |
| Caché | `~/.cache/vulnipedia/` |

En Windows, los datos, la base y los ajustes van dentro de `%APPDATA%\vulnipedia\` y la caché en `%LOCALAPPDATA%\vulnipedia\`.

La aplicación no se actualiza sola: si hay una versión nueva, la barra de abajo lo avisa con un enlace para
descargarla. Lo que sí se actualiza sola, con la ventana abierta, es la base sin conexión.

## Desarrollo

```bash
python3 -m unittest discover -s tests
```

Sin dependencias: solo la biblioteca estándar de Python.

## Licencia

MIT © Bryan Valenzuela
