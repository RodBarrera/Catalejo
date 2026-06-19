"""Motor de descubrimiento por sockets puros (sin dependencias externas).

Implementa un escaneo TCP *connect* (handshake completo, sin paquetes crudos,
por lo que no requiere privilegios de root) sobre un conjunto de puertos, con
banner grabbing y concurrencia mediante hilos. Es deliberadamente "ruidoso pero
legítimo": establece conexiones completas, como cualquier cliente.
"""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

from .models import OpenPort

# Puertos más comunes, usados cuando no se especifica un rango.
PUERTOS_COMUNES = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445,
    993, 995, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8000, 8080,
    8443, 9200, 27017,
]


def parsear_puertos(spec: str) -> list[int]:
    """Convierte '22,80,443' o '1-1024' o 'common' en una lista de puertos."""
    spec = spec.strip().lower()
    if spec in ("", "common", "comunes"):
        return PUERTOS_COMUNES
    puertos: set[int] = set()
    for parte in spec.split(","):
        parte = parte.strip()
        if "-" in parte:
            ini, fin = parte.split("-", 1)
            puertos.update(range(int(ini), int(fin) + 1))
        elif parte:
            puertos.add(int(parte))
    return sorted(p for p in puertos if 0 < p <= 65535)


def _sondear_puerto(host: str, port: int, timeout: float) -> OpenPort | None:
    """Intenta conectar a un puerto; si abre, intenta leer un banner.

    Estrategia en dos pasos:
      1. Lectura pasiva: muchos servicios "hablan primero" (SSH, FTP, SMTP) y
         envían su banner al conectar.
      2. Si no llegó nada, enviamos una sonda HTTP genérica y reintentamos; así
         cazamos servidores web en cualquier puerto, no solo en los típicos.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            banner = _leer(sock)
            if not banner:
                try:
                    sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                    banner = _leer(sock)
                except OSError:
                    banner = ""
            return OpenPort(host=host, port=port, banner=banner)
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None


def _leer(sock: socket.socket, n: int = 512) -> str:
    try:
        datos = sock.recv(n)
        return datos.decode("utf-8", errors="ignore").strip()
    except (socket.timeout, OSError):
        return ""


def escanear(
    host: str,
    puertos: list[int],
    timeout: float = 1.0,
    hilos: int = 100,
) -> list[OpenPort]:
    """Escanea `host` sobre `puertos` y devuelve los que están abiertos.

    Usa un pool de hilos para paralelizar las conexiones (E/S de red, ideal para
    hilos pese al GIL). El número de hilos se acota para no saturar al objetivo.
    """
    abiertos: list[OpenPort] = []
    hilos = max(1, min(hilos, len(puertos))) if puertos else 1
    with ThreadPoolExecutor(max_workers=hilos) as pool:
        futuros = {
            pool.submit(_sondear_puerto, host, p, timeout): p for p in puertos
        }
        for fut in as_completed(futuros):
            resultado = fut.result()
            if resultado is not None:
                abiertos.append(resultado)
    abiertos.sort(key=lambda op: op.port)
    return abiertos
