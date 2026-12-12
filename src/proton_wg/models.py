"""Data shared between the modules."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class ServerItem:
    """One physical VPN server as the script sees it."""
    name: str = ""
    device_name: str = ""
    entry_ip: str = ""
    exit_ip: str = ""
    public_key: str = ""
    load: int | None = None
    tier: int = 0  # 0 = free server, 2 = plus server, and so on
    ping: float | None = None  # ms, only set when --ping is used
    open_ports: dict | None = None  # {reachable TCP port: ms}, only set when --ping is used with tcp
    ports_tested: int = 0  # how many TCP ports were tested
    icmp_ok: bool | None = None  # True/False if ICMP was tested, None if not
    icmp_rtt: float | None = None  # ICMP round trip in ms
    score: int | None = None  # connectivity score, only set when --ping is used
    udp_ports: dict | None = None  # {WireGuard UDP port that answered a handshake: ms}, only known during generation
    endpoint_ports: list | None = None  # WireGuard UDP ports for the config, lowest latency first = the active Endpoint
    rank: int | None = None  # place in the scored list (1 = best), written in the config file name
    revoke_serial: str | None = None  # a lost certificate to revoke before this server gets a new one
    exit_country: str = ""  # two letter code of the country the traffic leaves from
    entry_country: str = ""
    kind: str = "normal"  # normal, secure-core or tor
    extras: list | None = None  # other features: p2p, streaming, ipv6
    replace_paths: list | None = None  # existing config files this server's new certificate replaces (renewal)
    port_source: str | None = None  # why those ports: udp (handshake answered), tcp (TCP ping answered), default (no evidence), explicit (--endpointports)
