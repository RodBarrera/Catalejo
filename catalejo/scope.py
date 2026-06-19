"""Control de alcance y autorización — el "rules of engagement" del scanner.

Un escáner de vulnerabilidades solo debe ejecutarse contra objetivos para los
que se tiene autorización explícita. Este módulo materializa esa regla:

  * exige una confirmación explícita de autorización antes de escanear;
  * valida y expande el objetivo (host único o rango CIDR);
  * por defecto restringe el escaneo a rangos privados (RFC 1918, loopback),
    y exige una bandera explícita para permitir objetivos públicos.

No es decoración: refleja cómo se trabaja en un pentest real y evita el uso
accidental contra terceros.
"""
from __future__ import annotations

import ipaddress


class ScopeError(Exception):
    """El objetivo está fuera del alcance permitido o no fue autorizado."""


def expandir_objetivo(target: str) -> list[str]:
    """Convierte un host o CIDR en una lista de IPs.

    Acepta una IP ("192.168.1.10"), un CIDR ("192.168.1.0/28") o un hostname,
    que se resuelve a su IP. Lanza ScopeError si no se puede interpretar.
    """
    target = target.strip()
    # ¿Es una red CIDR?
    if "/" in target:
        try:
            red = ipaddress.ip_network(target, strict=False)
        except ValueError as e:
            raise ScopeError(f"Rango inválido '{target}': {e}") from e
        if red.num_addresses > 1024:
            raise ScopeError(
                f"Rango demasiado grande ({red.num_addresses} hosts). "
                "Acota el alcance a /22 o menor."
            )
        return [str(ip) for ip in red.hosts()]

    # ¿Es una IP literal?
    try:
        ipaddress.ip_address(target)
        return [target]
    except ValueError:
        pass

    # Es un hostname: se resuelve más adelante en el scanner (socket.gethostbyname).
    return [target]


def es_privado(ip: str) -> bool:
    """True si la IP pertenece a un rango privado o de loopback."""
    try:
        return ipaddress.ip_address(ip).is_private or ipaddress.ip_address(ip).is_loopback
    except ValueError:
        # Hostname sin resolver: se valida tras la resolución DNS.
        return False


def verificar_alcance(ips: list[str], permitir_publico: bool) -> None:
    """Bloquea objetivos públicos salvo que se permita explícitamente."""
    if permitir_publico:
        return
    publicos = [ip for ip in ips if _resuelve_a_publico(ip)]
    if publicos:
        raise ScopeError(
            "Estos objetivos son direcciones públicas: "
            f"{', '.join(publicos[:5])}"
            f"{'...' if len(publicos) > 5 else ''}. "
            "Escanear infraestructura ajena sin autorización es ilegal. "
            "Si tienes permiso por escrito, vuelve a ejecutar con --allow-public."
        )


def _resuelve_a_publico(host: str) -> bool:
    import socket
    try:
        ip = socket.gethostbyname(host)
    except OSError:
        return False
    return not es_privado(ip)


def confirmar_autorizacion(autorizado: bool, objetivo: str) -> None:
    """Exige confirmación de autorización antes de escanear.

    Si no se pasó --authorized, pide confirmación interactiva. Esto fuerza al
    operador a declarar conscientemente que tiene permiso sobre el objetivo.
    """
    if autorizado:
        return
    print(
        "\n  AVISO DE AUTORIZACIÓN\n"
        f"  Vas a escanear: {objetivo}\n"
        "  Escanear sistemas sin permiso del propietario puede ser ilegal.\n"
    )
    respuesta = input("  ¿Confirmas que tienes autorización para escanear este objetivo? [s/N] ")
    if respuesta.strip().lower() not in ("s", "si", "sí", "y", "yes"):
        raise ScopeError("Escaneo cancelado: no se confirmó la autorización.")
