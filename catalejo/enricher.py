"""Correlación de servicios con CVEs conocidos vía la API del NVD (NIST).

Para cada servicio con producto + versión, consulta la API pública NVD 2.0 por
palabra clave y devuelve las CVEs con su puntaje CVSS. Usa solo la librería
estándar (urllib), respeta el límite de tasa del NVD, reintenta ante fallos
transitorios (503, 429, timeouts) con espera creciente, y degrada con elegancia
si no hay versión o si la red falla del todo.

NVD API 2.0:  https://services.nvd.nist.gov/rest/json/cves/2.0
Límite de tasa: 5 req/30 s sin clave; 50 req/30 s con clave (--api-key).
"""
from __future__ import annotations

import json
import socket
import time
import urllib.error
import urllib.parse
import urllib.request

from .models import CVE, Finding, Service

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Códigos HTTP transitorios: vale la pena reintentar.
_HTTP_TRANSITORIOS = {429, 500, 502, 503, 504}

# El NVD indexa los productos con nombres propios que no siempre coinciden con
# el banner. Normalizamos los más comunes para mejorar la correlación.
_KEYWORDS_NVD = {
    "Apache httpd": "Apache HTTP Server",
    "Microsoft IIS": "Internet Information Services",
}


class NvdClient:
    """Cliente del NVD con control de tasa, reintentos y parsing de CVSS."""

    def __init__(self, api_key: str | None = None, max_por_servicio: int = 10,
                 timeout: float = 30.0, reintentos: int = 3, backoff: float = 2.0):
        self.api_key = api_key
        self.max_por_servicio = max_por_servicio
        self.timeout = timeout
        self.reintentos = reintentos
        self.backoff = backoff
        # Sin clave: 6 s entre llamadas (margen sobre 5 req/30 s). Con clave: 0.7 s.
        self._intervalo = 0.7 if api_key else 6.0
        self._ultima_llamada = 0.0

    def _esperar_tasa(self) -> None:
        transcurrido = time.monotonic() - self._ultima_llamada
        if transcurrido < self._intervalo:
            time.sleep(self._intervalo - transcurrido)
        self._ultima_llamada = time.monotonic()

    def _una_consulta(self, keyword: str) -> dict:
        params = {
            "keywordSearch": keyword,
            "resultsPerPage": str(self.max_por_servicio),
        }
        url = f"{NVD_URL}?{urllib.parse.urlencode(params)}"
        req = urllib.request.Request(url, headers={"User-Agent": "Catalejo/0.1.0"})
        if self.api_key:
            req.add_header("apiKey", self.api_key)
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _consultar(self, keyword: str) -> dict:
        """Consulta con reintentos y backoff exponencial ante fallos transitorios."""
        ultimo_error: Exception | None = None
        for intento in range(self.reintentos + 1):
            self._esperar_tasa()
            try:
                return self._una_consulta(keyword)
            except urllib.error.HTTPError as e:
                ultimo_error = e
                transitorio = e.code in _HTTP_TRANSITORIOS
                if not transitorio or intento == self.reintentos:
                    raise
                espera = self.backoff * (2 ** intento)
                print(f"  [reintento] NVD respondió {e.code}; "
                      f"esperando {espera:.0f}s ({intento + 1}/{self.reintentos})...")
                time.sleep(espera)
            except (urllib.error.URLError, TimeoutError, socket.timeout) as e:
                ultimo_error = e
                if intento == self.reintentos:
                    raise
                espera = self.backoff * (2 ** intento)
                print(f"  [reintento] NVD sin respuesta ({_motivo(e)}); "
                      f"esperando {espera:.0f}s ({intento + 1}/{self.reintentos})...")
                time.sleep(espera)
        raise ultimo_error if ultimo_error else RuntimeError("Consulta NVD fallida")

    def buscar_cves(self, producto: str, version: str | None) -> list[CVE]:
        """Busca CVEs para 'producto version' y las devuelve parseadas."""
        if not producto:
            return []
        termino = _KEYWORDS_NVD.get(producto, producto)
        keyword = f"{termino} {version}".strip() if version else termino
        try:
            data = self._consultar(keyword)
        except Exception as e:  # red, timeout, rate-limit agotado, etc.
            print(f"  [aviso] No se pudo consultar NVD para '{keyword}': {e}")
            return []
        return parsear_respuesta_nvd(data)


def _motivo(e: Exception) -> str:
    """Mensaje corto y legible para el aviso de reintento."""
    razon = getattr(e, "reason", None)
    return str(razon) if razon else e.__class__.__name__


def parsear_respuesta_nvd(data: dict) -> list[CVE]:
    """Extrae las CVEs de una respuesta del NVD 2.0 (función pura, testeable)."""
    cves: list[CVE] = []
    for item in data.get("vulnerabilities", []):
        cve_data = item.get("cve", {})
        cve_id = cve_data.get("id", "")
        if not cve_id:
            continue

        # Descripción en inglés (el NVD la entrega en ese idioma).
        descripcion = ""
        for desc in cve_data.get("descriptions", []):
            if desc.get("lang") == "en":
                descripcion = desc.get("value", "")
                break

        score, severidad = _extraer_cvss(cve_data.get("metrics", {}))

        cves.append(CVE(
            cve_id=cve_id,
            description=descripcion,
            cvss_score=score,
            cvss_severity=severidad,
            url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        ))
    # Más grave primero.
    cves.sort(key=lambda c: (c.cvss_score is None, -(c.cvss_score or 0.0)))
    return cves


def _extraer_cvss(metrics: dict) -> tuple[float | None, str | None]:
    """Toma el mejor CVSS disponible: v3.1 > v3.0 > v2."""
    for clave in ("cvssMetricV31", "cvssMetricV30"):
        if metrics.get(clave):
            cvss = metrics[clave][0].get("cvssData", {})
            return cvss.get("baseScore"), cvss.get("baseSeverity")
    if metrics.get("cvssMetricV2"):
        m = metrics["cvssMetricV2"][0]
        return m.get("cvssData", {}).get("baseScore"), m.get("baseSeverity")
    return None, None


def enriquecer(servicios: list[Service], cliente: NvdClient) -> list[Finding]:
    """Para cada servicio identificado, busca sus CVEs y arma los Findings."""
    findings: list[Finding] = []
    for svc in servicios:
        cves = cliente.buscar_cves(svc.product, svc.version) if svc.product else []
        findings.append(Finding(service=svc, cves=cves))
    return findings
