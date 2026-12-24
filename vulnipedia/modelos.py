"""Los datos con los que trabaja la app (inmutables) y cómo se sacan del JSON de NVD."""
from dataclasses import dataclass, replace
from typing import List, Optional, Tuple

from .cpe import Cpe


def siguiente_rama(prefijo: str) -> str:
    """El primer número que ya no es de la rama: «8» → «9», «8.5» → «8.6»."""
    numeros = prefijo.split(".")
    return ".".join(numeros[:-1] + [str(int(numeros[-1]) + 1)])


@dataclass(frozen=True)
class Rama:
    """Todas las versiones que empiezan por un número: «8» es 8.x (de 8.0.0 a antes de 9)."""
    producto: Cpe            # sin versión
    prefijo: str             # «8» o «8.5»: solo números y puntos

    @property
    def desde(self) -> str:
        return self.prefijo

    @property
    def hasta(self) -> str:
        return siguiente_rama(self.prefijo)

    @property
    def texto(self) -> str:
        return f"{self.prefijo}.x"


@dataclass(frozen=True)
class Producto:
    cpe: Cpe                 # sin versión
    titulo: str              # «Drupal»
    entradas: int            # cuántas entradas tiene en el diccionario de NVD


@dataclass(frozen=True)
class Referencia:
    url: str
    etiquetas: Tuple[str, ...]

    @property
    def es_exploit(self) -> bool:
        return "Exploit" in self.etiquetas


@dataclass(frozen=True)
class Coincidencia:
    """Un `cpeMatch` de NVD: qué producto y qué versiones afecta."""
    criterio: str
    vulnerable: bool
    desde_incluida: Optional[str] = None
    desde_excluida: Optional[str] = None
    hasta_incluida: Optional[str] = None
    hasta_excluida: Optional[str] = None


@dataclass(frozen=True)
class Cve:
    id: str
    publicado: str                  # «2018-03-29»
    descripcion: str
    cvss: Optional[float]
    gravedad: str                   # CRITICAL, HIGH, MEDIUM, LOW o ""
    vector: str
    version_cvss: str               # «3.1», «2.0»...
    cwes: Tuple[str, ...]
    referencias: Tuple[Referencia, ...]
    coincidencias: Tuple[Coincidencia, ...]
    kev: bool = False
    metasploit: Tuple[str, ...] = ()     # módulos de Metasploit que lo citan, los «exploit/…» primero
    exploitdb: Tuple[str, ...] = ()      # ids de Exploit-DB (searchsploit), los verificados primero
    epss: Optional[float] = None         # probabilidad de explotación en 30 días (FIRST), de 0 a 1
    epss_percentil: Optional[float] = None
    backport: str = ""                   # versión del paquete Debian/Ubuntu que ya lo corrige

    def con_kev(self, kev: bool) -> "Cve":
        return replace(self, kev=kev)

    def con_metasploit(self, modulos: Tuple[str, ...]) -> "Cve":
        return replace(self, metasploit=modulos)

    def con_exploitdb(self, ids: Tuple[str, ...]) -> "Cve":
        return replace(self, exploitdb=ids)

    def con_epss(self, probabilidad: Optional[float], percentil: Optional[float]) -> "Cve":
        return replace(self, epss=probabilidad, epss_percentil=percentil)

    def con_backport(self, version: str) -> "Cve":
        return replace(self, backport=version)

    @property
    def exploit_publico(self) -> bool:
        """Hay un módulo «exploit» de Metasploit: un ataque público y listo para usar."""
        return any(m.startswith("exploit/") for m in self.metasploit)


_METRICAS = (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0"))


def _elegir_metrica(metricas: dict) -> Tuple[Optional[float], str, str, str]:
    for clave, version in _METRICAS:
        lista = metricas.get(clave) or []
        if not lista:
            continue
        principal = next((m for m in lista if m.get("type") == "Primary"), lista[0])
        datos = principal.get("cvssData") or {}
        gravedad = datos.get("baseSeverity") or principal.get("baseSeverity") or ""
        puntuacion = datos.get("baseScore")
        return (float(puntuacion) if puntuacion is not None else None,
                str(gravedad).upper(), str(datos.get("vectorString", "")), version)
    return None, "", "", ""


def _cwes(debilidades: list) -> Tuple[str, ...]:
    vistos: List[str] = []
    for debilidad in debilidades or []:
        for descripcion in debilidad.get("description") or []:
            valor = str(descripcion.get("value", ""))
            if valor.startswith("CWE-") and valor not in vistos:
                vistos.append(valor)
    return tuple(vistos)


def _coincidencias(configuraciones: list) -> Tuple[Coincidencia, ...]:
    resultado = []
    for configuracion in configuraciones or []:
        for nodo in configuracion.get("nodes") or []:
            for m in nodo.get("cpeMatch") or []:
                resultado.append(Coincidencia(
                    criterio=str(m.get("criteria", "")), vulnerable=bool(m.get("vulnerable")),
                    desde_incluida=m.get("versionStartIncluding"), desde_excluida=m.get("versionStartExcluding"),
                    hasta_incluida=m.get("versionEndIncluding"), hasta_excluida=m.get("versionEndExcluding")))
    return tuple(resultado)


def _referencias(referencias: list) -> Tuple[Referencia, ...]:
    vistas, resultado = set(), []
    for r in referencias or []:
        url = str(r.get("url", ""))
        if url and url not in vistas:
            vistas.add(url)
            resultado.append(Referencia(url, tuple(str(e) for e in r.get("tags") or [])))
    return tuple(sorted(resultado, key=lambda r: not r.es_exploit))


def cve_de_json(datos: dict) -> Cve:
    """Un CVE a partir del objeto `cve` de la API 2.0 de NVD."""
    descripcion = next((d.get("value", "") for d in datos.get("descriptions") or [] if d.get("lang") == "en"), "")
    cvss, gravedad, vector, version = _elegir_metrica(datos.get("metrics") or {})
    return Cve(
        id=str(datos.get("id", "")), publicado=str(datos.get("published", ""))[:10],
        descripcion=str(descripcion).strip(), cvss=cvss, gravedad=gravedad, vector=vector, version_cvss=version,
        cwes=_cwes(datos.get("weaknesses")), referencias=_referencias(datos.get("references")),
        coincidencias=_coincidencias(datos.get("configurations")))
