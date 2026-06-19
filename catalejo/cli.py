"""Interfaz de línea de comandos de Catalejo.

Orquesta el flujo completo:
  1. Valida alcance y autorización (módulo scope).
  2. Escanea puertos por sockets (scanner).
  3. Identifica servicios y versiones (fingerprint).
  4. Correlaciona con CVEs del NVD (enricher).
  5. Clasifica por criticidad de negocio (risk) y muestra/serializa el resultado.
  6. Opcionalmente genera un reporte ejecutivo (reporter) en HTML o PDF.

Uso:
  python -m catalejo scan 192.168.1.10 --ports 1-1024 --authorized
  python -m catalejo scan 192.168.1.10 --authorized --report          # pregunta formato
  python -m catalejo scan 192.168.1.10 --authorized --report pdf
  python -m catalejo report salida.json --format html
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import re
import socket
import sys
from datetime import datetime, timezone

from . import __version__
from . import scope as scope_mod
from .enricher import NvdClient, enriquecer
from .fingerprint import identificar
from .models import Finding, ScanResult
from .risk import clasificar_cve, ordenar_por_riesgo, resumen_riesgo, RECOMENDACION
from .scanner import escanear, parsear_puertos


def _ahora() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def construir_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="catalejo",
        description="Escáner de puertos por sockets + correlación de CVEs (NVD).",
    )
    p.add_argument("--version", action="version", version=f"Catalejo {__version__}")
    sub = p.add_subparsers(dest="comando", required=True)

    s = sub.add_parser("scan", help="Escanear un objetivo autorizado.")
    s.add_argument("objetivo", help="IP, hostname o CIDR (p. ej. 192.168.1.0/28).")
    s.add_argument("--ports", default="common",
                   help="Puertos: 'common', '22,80,443' o '1-1024'. Def: common.")
    s.add_argument("--timeout", type=float, default=1.0,
                   help="Timeout por conexión en segundos (def: 1.0).")
    s.add_argument("--threads", type=int, default=100,
                   help="Hilos concurrentes (def: 100).")
    s.add_argument("--authorized", action="store_true",
                   help="Declara que tienes autorización (omite la confirmación).")
    s.add_argument("--allow-public", action="store_true",
                   help="Permite objetivos con IP pública (requiere permiso real).")
    s.add_argument("--api-key", default=None,
                   help="Clave de API del NVD (sube el límite de tasa).")
    s.add_argument("--no-cve", action="store_true",
                   help="Solo descubrir servicios, sin consultar el NVD.")
    s.add_argument("--json", metavar="ARCHIVO", default=None,
                   help="Guarda el resultado completo en JSON.")
    s.add_argument("--report", nargs="?", const="ask",
                   choices=["ask", "html", "pdf", "both"], default=None,
                   help="Genera reporte ejecutivo. Sin valor, pregunta el formato.")

    rp = sub.add_parser("report",
                        help="Genera un reporte ejecutivo desde un JSON de Catalejo.")
    rp.add_argument("json", help="Archivo JSON producido por 'scan --json'.")
    rp.add_argument("--format", dest="formato",
                    choices=["html", "pdf", "both"], default=None,
                    help="Formato del reporte. Si se omite, se pregunta.")
    rp.add_argument("--output", "-o", default=None,
                    help="Nombre base de salida (sin extensión).")
    return p


def _resolver(objetivo: str) -> str:
    try:
        return socket.gethostbyname(objetivo)
    except OSError:
        return objetivo


def preguntar_formato() -> str | None:
    """Pregunta interactivamente el formato del reporte."""
    print("\n¿Cómo quieres el reporte ejecutivo?")
    print("  [1] HTML")
    print("  [2] PDF")
    print("  [3] Ambos")
    print("  [0] Ninguno")
    opciones = {"1": "html", "2": "pdf", "3": "both", "0": None}
    while True:
        eleccion = input("Selecciona [1/2/3/0]: ").strip()
        if eleccion in opciones:
            return opciones[eleccion]
        print("  Opción no válida, intenta de nuevo.")


def _base_reporte(target: str) -> str:
    seguro = re.sub(r"[^A-Za-z0-9._-]", "_", target)
    fecha = datetime.now().strftime("%Y%m%d_%H%M%S")
    return f"reporte_catalejo_{seguro}_{fecha}"


def _emitir_reporte(data: dict, formato: str, base: str) -> None:
    from . import reporter
    try:
        rutas = reporter.generar(data, formato, base)
    except RuntimeError as e:
        print(f"\n[reporte] {e}", file=sys.stderr)
        return
    for ruta in rutas:
        print(f"[+] Reporte generado: {ruta}")


def comando_scan(args: argparse.Namespace) -> int:
    # 1 · Alcance y autorización
    try:
        ips = scope_mod.expandir_objetivo(args.objetivo)
        scope_mod.verificar_alcance(ips, args.allow_public)
        scope_mod.confirmar_autorizacion(args.authorized, args.objetivo)
    except scope_mod.ScopeError as e:
        print(f"[scope] {e}", file=sys.stderr)
        return 2

    cliente = None if args.no_cve else NvdClient(api_key=args.api_key)
    puertos = parsear_puertos(args.ports)
    print(f"[*] Catalejo {__version__} — objetivo: {args.objetivo} "
          f"({len(ips)} host(s), {len(puertos)} puertos)\n")

    resultado = ScanResult(target=args.objetivo, started_at=_ahora())

    for ip in ips:
        host = _resolver(ip)
        print(f"[*] Escaneando {ip} ...")
        abiertos = escanear(host, puertos, timeout=args.timeout, hilos=args.threads)
        resultado.open_ports.extend(abiertos)
        if not abiertos:
            print("    sin puertos abiertos.\n")
            continue

        servicios = [identificar(op) for op in abiertos]
        for svc in servicios:
            etiqueta = svc.product or svc.name
            ver = f" {svc.version}" if svc.version else ""
            print(f"    {svc.port:>5}/tcp  abierto  {etiqueta}{ver}")

        if cliente is not None:
            print("    consultando NVD ...")
            findings = enriquecer(servicios, cliente)
            for f in findings:
                for cve in f.cves:
                    clasificar_cve(cve)
        else:
            # Sin NVD igual registramos los servicios (inventario), sin CVEs.
            findings = [Finding(service=svc) for svc in servicios]
        resultado.findings.extend(findings)
        print()

    resultado.finished_at = _ahora()
    _imprimir_resumen(resultado)

    if args.json:
        _guardar_json(resultado, args.json)
        print(f"\n[+] Resultado guardado en {args.json}")

    if args.report:
        formato = preguntar_formato() if args.report == "ask" else args.report
        if formato:
            _emitir_reporte(dataclasses.asdict(resultado), formato,
                            _base_reporte(args.objetivo))
    return 0


def comando_report(args: argparse.Namespace) -> int:
    try:
        with open(args.json, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError) as e:
        print(f"[error] No se pudo leer '{args.json}': {e}", file=sys.stderr)
        return 2

    formato = args.formato or preguntar_formato()
    if not formato:
        print("Sin formato seleccionado; no se generó reporte.")
        return 0
    base = args.output or _base_reporte(data.get("target", "objetivo"))
    _emitir_reporte(data, formato, base)
    return 0


def _imprimir_resumen(resultado: ScanResult) -> None:
    findings = ordenar_por_riesgo([f for f in resultado.findings if f.cves])
    conteo = resumen_riesgo(resultado.findings)
    total_cves = sum(conteo.values())

    print("=" * 60)
    print("RESUMEN EJECUTIVO")
    print("=" * 60)
    print(f"Puertos abiertos: {len(resultado.open_ports)}  |  CVEs encontrados: {total_cves}")
    print(f"  Críticas: {conteo['Crítica']}  Altas: {conteo['Alta']}  "
          f"Medias: {conteo['Media']}  Bajas: {conteo['Baja']}")
    if not findings:
        print("\nSin CVEs correlacionados para los servicios identificados.")
        return
    print("\nHallazgos prioritarios:")
    for f in findings[:10]:
        svc = f.service
        prod = f"{svc.product or svc.name} {svc.version or ''}".strip()
        peor = f.cves[0]
        print(f"\n  • {svc.host}:{svc.port}  [{prod}]  → riesgo máx: "
              f"{peor.criticidad} (CVSS {peor.cvss_score})")
        for cve in f.cves[:3]:
            print(f"      - {cve.cve_id}  CVSS {cve.cvss_score} ({cve.criticidad})")
        if f.cves and f.cves[0].criticidad in RECOMENDACION:
            print(f"      acción: {RECOMENDACION[f.cves[0].criticidad]}")


def _guardar_json(resultado: ScanResult, ruta: str) -> None:
    with open(ruta, "w", encoding="utf-8") as fh:
        json.dump(dataclasses.asdict(resultado), fh, indent=2, ensure_ascii=False)


def main(argv: list[str] | None = None) -> int:
    args = construir_parser().parse_args(argv)
    if args.comando == "scan":
        return comando_scan(args)
    if args.comando == "report":
        return comando_report(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
