"""Identificación de servicios a partir del puerto y el banner.

Combina dos señales:
  1. El número de puerto → un servicio "por defecto" (IANA / convención).
  2. El banner capturado → producto y versión, extraídos con expresiones
     regulares para los servicios más comunes.

El producto + versión es lo que luego alimenta la correlación con CVEs.
"""
from __future__ import annotations

import re

from .models import OpenPort, Service

# Puerto → nombre de servicio por convención.
SERVICIOS_PUERTO = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "smb",
    993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
    3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc",
    6379: "redis", 8080: "http-proxy", 8000: "http", 8443: "https",
    9200: "elasticsearch", 27017: "mongodb",
}

# Patrones (producto, versión) sobre el banner. El primero que casa, gana.
PATRONES = [
    # OpenSSH_8.2p1 Ubuntu-4ubuntu0.5
    ("OpenSSH", re.compile(r"OpenSSH[_/](\d+\.\d+(?:p\d+)?)", re.I)),
    # Apache/2.4.49 (Unix)
    ("Apache httpd", re.compile(r"Apache/(\d+\.\d+\.\d+)", re.I)),
    # nginx/1.18.0
    ("nginx", re.compile(r"nginx/(\d+\.\d+\.\d+)", re.I)),
    # Server: Microsoft-IIS/10.0
    ("Microsoft IIS", re.compile(r"Microsoft-IIS/(\d+\.\d+)", re.I)),
    # 220 (vsFTPd 3.0.3)
    ("vsftpd", re.compile(r"vsFTPd\s+(\d+\.\d+\.\d+)", re.I)),
    # 220 ProFTPD 1.3.5
    ("ProFTPD", re.compile(r"ProFTPD\s+(\d+\.\d+\.\d+)", re.I)),
    # Exim 4.92
    ("Exim", re.compile(r"Exim\s+(\d+\.\d+)", re.I)),
    # Postfix
    ("Postfix", re.compile(r"Postfix", re.I)),
    # MySQL 5.7.33  /  5.5.5-10.3.x-MariaDB
    ("MySQL", re.compile(r"(\d+\.\d+\.\d+)[\w-]*?MySQL|mysql_native", re.I)),
    ("MariaDB", re.compile(r"(\d+\.\d+\.\d+)[\w.-]*MariaDB", re.I)),
    # Redis: "redis_version:6.0.9"
    ("Redis", re.compile(r"redis_version:(\d+\.\d+\.\d+)", re.I)),
]


def _extraer_version_servidor_http(banner: str) -> tuple[str, str] | None:
    """Extrae producto/versión de una cabecera 'Server:' de HTTP."""
    m = re.search(r"Server:\s*([^\r\n]+)", banner, re.I)
    if not m:
        return None
    servidor = m.group(1).strip()
    for producto, patron in PATRONES:
        mm = patron.search(servidor)
        if mm:
            return producto, (mm.group(1) if mm.groups() else "")
    return None


def identificar(op: OpenPort) -> Service:
    """Devuelve un Service con nombre y, si se puede, producto + versión."""
    nombre = SERVICIOS_PUERTO.get(op.port, f"tcp/{op.port}")
    producto = None
    version = None

    if op.banner:
        # Caso HTTP: la pista útil viene en la cabecera Server.
        http = _extraer_version_servidor_http(op.banner)
        if http:
            producto, version = http
        else:
            for prod, patron in PATRONES:
                m = patron.search(op.banner)
                if m:
                    producto = prod
                    version = m.group(1) if m.groups() and m.group(1) else None
                    break

    return Service(
        host=op.host,
        port=op.port,
        name=nombre,
        product=producto,
        version=version,
        banner=op.banner,
    )
