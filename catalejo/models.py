"""Modelos de dominio de Catalejo.

Estructuras de datos simples (dataclasses) que viajan entre los módulos:
scanner → fingerprint → enricher → risk. Mantenerlas aquí evita acoplar la
lógica de cada etapa y facilita los tests.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class OpenPort:
    """Un puerto TCP abierto detectado por el scanner."""
    host: str
    port: int
    banner: str = ""


@dataclass
class Service:
    """Servicio identificado en un puerto, con producto y versión si se infieren."""
    host: str
    port: int
    name: str                      # p. ej. "http", "ssh"
    product: Optional[str] = None  # p. ej. "Apache httpd", "OpenSSH"
    version: Optional[str] = None  # p. ej. "2.4.49"
    banner: str = ""


@dataclass
class CVE:
    """Una vulnerabilidad conocida correlacionada con un servicio."""
    cve_id: str
    description: str
    cvss_score: Optional[float] = None
    cvss_severity: Optional[str] = None   # severidad reportada por NVD
    criticidad: Optional[str] = None      # criticidad de negocio (módulo risk)
    url: str = ""


@dataclass
class Finding:
    """Servicio + las CVEs encontradas para él. Unidad de reporte."""
    service: Service
    cves: list[CVE] = field(default_factory=list)

    @property
    def max_score(self) -> float:
        scores = [c.cvss_score for c in self.cves if c.cvss_score is not None]
        return max(scores) if scores else 0.0


@dataclass
class ScanResult:
    """Resultado completo de un escaneo, listo para reportar o serializar."""
    target: str
    findings: list[Finding] = field(default_factory=list)
    open_ports: list[OpenPort] = field(default_factory=list)
    started_at: str = ""
    finished_at: str = ""
