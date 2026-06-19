"""Generación del reporte ejecutivo a partir del resultado de un escaneo.

Toma el resultado (el mismo dict que produce --json) y genera un documento
presentable para una audiencia no técnica:

  * HTML  — autocontenido, con CSS embebido. No requiere dependencias.
  * PDF   — requiere fpdf2 (pip install fpdf2); pura librería de Python, sin
            dependencias de sistema.

Ambos formatos parten de la misma preparación de datos, así que el contenido es
idéntico; solo cambia el renderizado.
"""
from __future__ import annotations

import html
from datetime import datetime, timezone

from .risk import RECOMENDACION, criticidad_desde_cvss

# Colores por criticidad (se usan en HTML y PDF).
_COLORES = {
    "Crítica": "#A32D2D",
    "Alta": "#BA7517",
    "Media": "#854F0B",
    "Baja": "#185FA5",
    "Informativa": "#5F5E5A",
}


def _preparar(data: dict) -> dict:
    """Normaliza el resultado: asegura criticidad y ordena por gravedad."""
    findings = data.get("findings", [])
    for f in findings:
        for c in f.get("cves", []):
            if not c.get("criticidad"):
                c["criticidad"] = criticidad_desde_cvss(c.get("cvss_score"))

    con_cves = [f for f in findings if f.get("cves")]
    con_cves.sort(
        key=lambda f: -max((c.get("cvss_score") or 0.0) for c in f["cves"])
    )

    conteo = {"Crítica": 0, "Alta": 0, "Media": 0, "Baja": 0, "Informativa": 0}
    for f in findings:
        for c in f.get("cves", []):
            etiqueta = c.get("criticidad") or "Informativa"
            conteo[etiqueta] = conteo.get(etiqueta, 0) + 1

    return {
        "target": data.get("target", "—"),
        "started_at": data.get("started_at", ""),
        "finished_at": data.get("finished_at", ""),
        "n_puertos": len(data.get("open_ports", [])),
        "n_cves": sum(conteo.values()),
        "conteo": conteo,
        "findings_con_cves": con_cves,
        "findings_todos": findings,
    }


def _etiqueta_servicio(svc: dict) -> str:
    nombre = svc.get("product") or svc.get("name") or "servicio"
    version = svc.get("version")
    return f"{nombre} {version}".strip() if version else nombre


def _inventario(data: dict) -> list[dict]:
    """Lista de todos los puertos abiertos con servicio/producto/versión.

    Se arma desde 'findings' (que trae el detalle completo de cada servicio). Si
    un JSON antiguo no tiene findings, cae a 'open_ports' usando el mapa de
    puertos conocidos para al menos nombrar el servicio.
    """
    filas: list[dict] = []
    findings = data.get("findings", [])
    if findings:
        for f in findings:
            s = f.get("service", {})
            filas.append({
                "host": s.get("host", ""), "port": s.get("port", ""),
                "name": s.get("name", ""), "product": s.get("product"),
                "version": s.get("version"),
            })
    else:
        from .fingerprint import SERVICIOS_PUERTO
        for op in data.get("open_ports", []):
            filas.append({
                "host": op.get("host", ""), "port": op.get("port", ""),
                "name": SERVICIOS_PUERTO.get(op.get("port"), ""),
                "product": None, "version": None,
            })
    filas.sort(key=lambda r: (str(r["host"]), r["port"] if isinstance(r["port"], int) else 0))
    return filas


# ──────────────────────────────────────────────────────────────────────────
# HTML  (sin dependencias)
# ──────────────────────────────────────────────────────────────────────────
def generar_html(data: dict, ruta: str) -> str:
    r = _preparar(data)
    e = html.escape

    badges = "".join(
        f'<span class="badge" style="background:{_COLORES[k]}">{k}: {v}</span>'
        for k, v in r["conteo"].items() if v
    ) or '<span class="badge" style="background:#5F5E5A">Sin CVEs</span>'

    filas = []
    if r["findings_con_cves"]:
        for f in r["findings_con_cves"]:
            svc = f["service"]
            peor = f["cves"][0]["criticidad"]
            accion = RECOMENDACION.get(peor, "")
            cve_items = "".join(
                f'<li><a href="{e(c.get("url",""))}">{e(c["cve_id"])}</a> '
                f'— CVSS {c.get("cvss_score","?")} '
                f'<span class="pill" style="background:{_COLORES.get(c.get("criticidad","Informativa"))}">'
                f'{e(c.get("criticidad","—"))}</span>'
                f'<div class="desc">{e((c.get("description") or "")[:220])}</div></li>'
                for c in f["cves"]
            )
            filas.append(f"""
      <tr>
        <td><strong>{e(svc.get("host",""))}:{e(str(svc.get("port","")))}</strong></td>
        <td>{e(_etiqueta_servicio(svc))}</td>
        <td><ul class="cves">{cve_items}</ul></td>
        <td class="accion">{e(accion)}</td>
      </tr>""")
        tabla = f"""
    <table>
      <thead><tr><th>Activo</th><th>Servicio</th><th>Vulnerabilidades (CVE)</th><th>Acción recomendada</th></tr></thead>
      <tbody>{''.join(filas)}</tbody>
    </table>"""
    else:
        tabla = '<p class="ok">No se correlacionaron CVEs para los servicios identificados.</p>'

    generado = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    # Tabla de inventario: todos los puertos abiertos y lo que corre en ellos.
    inv = _inventario(data)
    if inv:
        filas_inv = "".join(
            f"<tr><td><strong>{e(str(r['host']))}:{e(str(r['port']))}</strong></td>"
            f"<td>{e(r['name'] or '—')}</td>"
            f"<td>{e(r['product'] or '—')}</td>"
            f"<td>{e(str(r['version']) if r['version'] else '—')}</td></tr>"
            for r in inv
        )
        inventario = (
            '<table><thead><tr><th>Activo</th><th>Servicio</th>'
            '<th>Producto</th><th>Versión</th></tr></thead>'
            f'<tbody>{filas_inv}</tbody></table>'
        )
    else:
        inventario = '<p class="ok">No se detectaron puertos abiertos.</p>'

    contenido = f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8">
<title>Reporte ejecutivo — Catalejo</title>
<style>
  :root {{ --tx:#1a1a18; --mut:#5f5e5a; --bd:#e2e0d8; --bg:#faf9f5; }}
  * {{ box-sizing:border-box; }}
  body {{ font-family:-apple-system,Segoe UI,Roboto,sans-serif; color:var(--tx);
         background:var(--bg); margin:0; padding:40px; line-height:1.55; }}
  .wrap {{ max-width:900px; margin:0 auto; background:#fff; border:1px solid var(--bd);
          border-radius:12px; padding:40px; }}
  h1 {{ font-size:24px; margin:0 0 4px; }}
  .sub {{ color:var(--mut); font-size:14px; margin-bottom:24px; }}
  .meta {{ display:flex; flex-wrap:wrap; gap:24px; font-size:14px; color:var(--mut);
          border-top:1px solid var(--bd); border-bottom:1px solid var(--bd);
          padding:14px 0; margin-bottom:24px; }}
  .meta b {{ color:var(--tx); font-weight:600; }}
  h2 {{ font-size:18px; margin:28px 0 12px; }}
  .badges {{ display:flex; flex-wrap:wrap; gap:8px; margin-bottom:8px; }}
  .badge {{ color:#fff; padding:6px 12px; border-radius:6px; font-size:13px; font-weight:600; }}
  table {{ width:100%; border-collapse:collapse; font-size:14px; }}
  th {{ text-align:left; background:#f1efe8; padding:10px; border-bottom:2px solid var(--bd); }}
  td {{ padding:12px 10px; border-bottom:1px solid var(--bd); vertical-align:top; }}
  ul.cves {{ list-style:none; margin:0; padding:0; }}
  ul.cves li {{ margin-bottom:10px; }}
  .pill {{ color:#fff; padding:2px 8px; border-radius:10px; font-size:11px; font-weight:600; }}
  .desc {{ color:var(--mut); font-size:12px; margin-top:3px; }}
  .accion {{ font-size:13px; }}
  .ok {{ color:#0f6e56; font-weight:500; }}
  a {{ color:#185FA5; }}
  footer {{ margin-top:28px; padding-top:14px; border-top:1px solid var(--bd);
           color:var(--mut); font-size:12px; }}
</style></head>
<body><div class="wrap">
  <h1>Reporte ejecutivo de evaluación</h1>
  <div class="sub">Generado por Catalejo · {generado}</div>

  <div class="meta">
    <span>Objetivo: <b>{e(r['target'])}</b></span>
    <span>Inicio: <b>{e(r['started_at'])}</b></span>
    <span>Fin: <b>{e(r['finished_at'])}</b></span>
    <span>Puertos abiertos: <b>{r['n_puertos']}</b></span>
    <span>CVEs encontrados: <b>{r['n_cves']}</b></span>
  </div>

  <h2>Resumen de riesgo</h2>
  <div class="badges">{badges}</div>

  <h2>Puertos y servicios detectados</h2>
  {inventario}

  <h2>Hallazgos priorizados</h2>
  {tabla}

  <footer>
    Documento confidencial. Evaluación realizada sobre objetivo autorizado.
    Las CVEs y puntajes CVSS provienen del National Vulnerability Database (NVD/NIST).
  </footer>
</div></body></html>"""

    with open(ruta, "w", encoding="utf-8") as fh:
        fh.write(contenido)
    return ruta


# ──────────────────────────────────────────────────────────────────────────
# PDF  (requiere fpdf2)
# ──────────────────────────────────────────────────────────────────────────
def _ascii(texto: str) -> str:
    """Las fuentes core de fpdf2 son latin-1; sustituimos lo que no entra."""
    return (texto.replace("→", "->").replace("•", "-")
                 .replace("—", "-").replace("’", "'").replace("“", '"')
                 .replace("”", '"'))


def generar_pdf(data: dict, ruta: str) -> str:
    try:
        from fpdf import FPDF
    except ImportError as e:
        raise RuntimeError(
            "El reporte en PDF necesita fpdf2. Instálalo con:  pip install fpdf2"
        ) from e

    r = _preparar(data)

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()

    def color(hexv):
        return tuple(int(hexv[i:i + 2], 16) for i in (1, 3, 5))

    def parrafo(alto, texto, estilo="", tam=11, rgb=(26, 26, 24)):
        """multi_cell de ancho completo, reposicionando el cursor al margen."""
        pdf.set_font("Helvetica", estilo, tam)
        pdf.set_text_color(*rgb)
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(0, alto, _ascii(texto), new_x="LMARGIN", new_y="NEXT")

    # Título
    parrafo(10, "Reporte ejecutivo de evaluacion", estilo="B", tam=18)
    generado = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    parrafo(6, f"Generado por Catalejo - {generado}", tam=10, rgb=(120, 120, 116))
    pdf.ln(4)

    # Metadatos
    for etiqueta, valor in [
        ("Objetivo", r["target"]),
        ("Ventana", f"{r['started_at']}  a  {r['finished_at']}"),
        ("Puertos abiertos", str(r["n_puertos"])),
        ("CVEs encontrados", str(r["n_cves"])),
    ]:
        pdf.set_x(pdf.l_margin)
        pdf.set_text_color(26, 26, 24)
        pdf.set_font("Helvetica", "B", 11)
        pdf.cell(40, 7, _ascii(etiqueta + ":"))
        pdf.set_font("Helvetica", "", 11)
        pdf.cell(0, 7, _ascii(str(valor)), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)

    # Resumen de riesgo (badges)
    parrafo(8, "Resumen de riesgo", estilo="B", tam=13)
    pdf.set_x(pdf.l_margin)
    hay = False
    for k, v in r["conteo"].items():
        if not v:
            continue
        hay = True
        pdf.set_fill_color(*color(_COLORES[k]))
        pdf.set_text_color(255, 255, 255)
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(pdf.get_string_width(f" {k}: {v} ") + 4, 8,
                 _ascii(f"{k}: {v}"), fill=True, align="C")
        pdf.cell(3, 8, "")
    if not hay:
        parrafo(8, "Sin CVEs correlacionados.", rgb=(95, 94, 90))
    else:
        pdf.ln(12)

    # Inventario: puertos y servicios detectados
    parrafo(8, "Puertos y servicios detectados", estilo="B", tam=13)
    inv = _inventario(data)
    if inv:
        anchos = [42, 38, 62, 38]
        cabeceras = ["Activo", "Servicio", "Producto", "Version"]
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(26, 26, 24)
        pdf.set_fill_color(241, 239, 232)
        for w, h in zip(anchos, cabeceras):
            pdf.cell(w, 7, _ascii(h), border=1, fill=True)
        pdf.ln()
        pdf.set_font("Helvetica", "", 9)
        for fila in inv:
            activo = f"{fila['host']}:{fila['port']}"
            prod = fila["product"] or "-"
            ver = str(fila["version"]) if fila["version"] else "-"
            celdas = [activo, fila["name"] or "-", prod[:34], ver[:20]]
            pdf.set_x(pdf.l_margin)
            for w, txt in zip(anchos, celdas):
                pdf.cell(w, 6, _ascii(txt), border=1)
            pdf.ln()
    else:
        parrafo(7, "No se detectaron puertos abiertos.", rgb=(95, 94, 90))
    pdf.ln(5)

    # Hallazgos
    parrafo(8, "Hallazgos priorizados", estilo="B", tam=13)
    pdf.ln(1)

    if not r["findings_con_cves"]:
        parrafo(7, "No se correlacionaron CVEs para los servicios identificados.",
                rgb=(15, 110, 86))
    else:
        for f in r["findings_con_cves"]:
            svc = f["service"]
            peor = f["cves"][0]["criticidad"]
            parrafo(7, f"{svc.get('host','')}:{svc.get('port','')}  -  "
                       f"{_etiqueta_servicio(svc)}", estilo="B", tam=11)
            for c in f["cves"]:
                crit = c.get("criticidad", "Informativa")
                parrafo(6, f"  {c['cve_id']}  -  CVSS {c.get('cvss_score','?')} ({crit})",
                        estilo="B", tam=10, rgb=color(_COLORES.get(crit, "#5F5E5A")))
                desc = (c.get("description") or "")[:240]
                if desc:
                    parrafo(5, "     " + desc, tam=9, rgb=(95, 94, 90))
            parrafo(6, "  Accion: " + RECOMENDACION.get(peor, ""),
                    estilo="I", tam=10, rgb=(133, 79, 11))
            pdf.ln(3)

    pdf.ln(2)
    parrafo(5, "Documento confidencial. Evaluacion sobre objetivo autorizado. "
               "CVEs y puntajes CVSS provienen del NVD/NIST.",
            tam=8, rgb=(140, 140, 136))

    pdf.output(ruta)
    return ruta


# ──────────────────────────────────────────────────────────────────────────
# Orquestador
# ──────────────────────────────────────────────────────────────────────────
def generar(data: dict, formato: str, base: str) -> list[str]:
    """Genera el/los reporte(s) según formato ('html', 'pdf' o 'both')."""
    generados: list[str] = []
    if formato in ("html", "both"):
        generados.append(generar_html(data, base + ".html"))
    if formato in ("pdf", "both"):
        generados.append(generar_pdf(data, base + ".pdf"))
    return generados
