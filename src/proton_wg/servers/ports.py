"""Which WireGuard UDP ports a config uses."""

from __future__ import annotations

import logging

from proton_wg.options import Options
from proton_wg.ui import ui

logger = logging.getLogger(__name__)


def parse_endpoint_ports(spec: str) -> list:
    """Ordered, de-duplicated port list such as '443,51820' (the first one becomes the active Endpoint)."""
    try:
        ports = list(dict.fromkeys(int(part) for part in spec.split(",") if part.strip()))
    except ValueError as e:
        raise ValueError(f"'{spec}' is not a valid port list. Use 'auto' or ie 443,51820") from e
    if (not ports or any(port < 1 or port > 65535 for port in ports)):
        raise ValueError(f"'{spec}' is not a valid port list. Use 'auto' or ie 443,51820")
    return ports


def get_allowed_udp_ports(client_config) -> list[int]:
    """The WireGuard UDP ports Proton allows for this account."""
    return sorted(int(port) for port in client_config.wireguard_ports.udp)


def resolve_default_port(client_config, options: Options) -> None:
    """Checks --port against the WireGuard UDP ports Proton lists for this account. Not given: 51820 if allowed, else the first allowed port."""
    try:
        allowed = sorted({int(port) for port in client_config.wireguard_ports.udp})
    except (AttributeError, TypeError, ValueError):
        allowed = []
    if (not allowed):
        raise ValueError("Proton's client config lists no WireGuard UDP ports for this account")

    if (options.port is None):
        options.port = 51820 if 51820 in allowed else (443 if 443 in allowed else allowed[0])
        if (options.port != 51820):
            ui.say(f"port: 51820 is not in Proton's list for this account, using {options.port} as the default port")
    elif (options.port not in allowed):
        raise ValueError(f"Port {options.port} is not allowed for WireGuard by Proton. Allowed: {allowed}")
    logger.info(f"WireGuard UDP ports allowed by Proton: {allowed}")


def assign_endpoint_ports(servers, client_config, options: Options):
    """
    Decide which WireGuard UDP port(s) each config uses. Only ports Proton allows for WireGuard qualify.
    auto: first guess = allowed ports that also answered the TCP test (fastest first), else the --port default
    (flagged untested). When generating, the UDP test replaces this guess with the ports that really answer.
    explicit list (--endpointports 443,51820): exactly those ports, in that order.
    """
    allowed = get_allowed_udp_ports(client_config)

    explicit = None
    if (options.endpoint_ports.strip().lower() != "auto"):
        explicit = parse_endpoint_ports(options.endpoint_ports)
        bad = [port for port in explicit if port not in allowed]
        if (bad):
            raise ValueError(f"--endpointports {bad} not allowed for WireGuard by Proton. Allowed: {allowed}")

    for server in servers:
        if (explicit is not None):
            server.endpoint_ports = list(explicit)
            server.port_source = "explicit"
        else:
            # first guess from the TCP test: allowed WireGuard ports that also answered TCP. The UDP test
            # during generation replaces this with the ports that really answer over UDP
            answered = sorted((server.open_ports or {}).items(), key = lambda item: item[1])
            confirmed = [port for port, _ in answered if port in allowed]
            server.endpoint_ports = confirmed or [options.port]
            server.port_source = "tcp" if confirmed else "default"
