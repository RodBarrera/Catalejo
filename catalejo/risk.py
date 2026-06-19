"""Traducción de puntajes CVSS a criticidad de negocio.

Esta es la pieza que conecta el hallazgo técnico con el lenguaje de gestión de
riesgo (GRC). Usa los cortes estándar de CVSS v3.x y añade una recomendación de
acción priorizada, que es lo que un responsable quiere leer en un reporte.
"""
from __future__ import annotations

from .models import CVE, Finding

# Cortes oficiales de severidad CVSS v3.x.
_CORTES = [
    (9.0, "Crítica"),
    (7.0, "Alta"),
    (4.0, "Media"),
    (0.1, "Baja"),
    (0.0, "Informativa"),
]

# Acción recomendada por nivel de criticidad.
RECOMENDACION = {
    "Crítica": "Remediar de inmediato (ventana de horas a pocos días).",
    "Alta": "Remediar con prioridad alta (días).",
    "Media": "Planificar remediación en el ciclo de parches habitual.",
    "Baja": "Remediar oportunamente; bajo riesgo inmediato.",
    "Informativa": "Sin acción urgente; registrar para seguimiento.",
}


def criticidad_desde_cvss(score: float | None) -> str:
    """Devuelve la etiqueta de criticidad para un puntaje CVSS."""
    if score is None:
        return "Informativa"
    for umbral, etiqueta in _CORTES:
        if score >= umbral:
            return etiqueta
    return "Informativa"


def clasificar_cve(cve: CVE) -> CVE:
    """Rellena el campo de criticidad de una CVE según su CVSS."""
    cve.criticidad = criticidad_desde_cvss(cve.cvss_score)
    return cve


def resumen_riesgo(findings: list[Finding]) -> dict[str, int]:
    """Cuenta CVEs por criticidad: insumo del resumen ejecutivo."""
    conteo = {"Crítica": 0, "Alta": 0, "Media": 0, "Baja": 0, "Informativa": 0}
    for f in findings:
        for cve in f.cves:
            etiqueta = cve.criticidad or criticidad_desde_cvss(cve.cvss_score)
            conteo[etiqueta] = conteo.get(etiqueta, 0) + 1
    return conteo


# Orden para presentar lo más grave primero.
ORDEN_CRITICIDAD = {"Crítica": 0, "Alta": 1, "Media": 2, "Baja": 3, "Informativa": 4}


def ordenar_por_riesgo(findings: list[Finding]) -> list[Finding]:
    """Ordena los hallazgos por su CVE más grave (descendente)."""
    return sorted(findings, key=lambda f: -f.max_score)
