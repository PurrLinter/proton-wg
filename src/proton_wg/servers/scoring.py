"""Connectivity score of a server, from every kind of ping that answered."""

from __future__ import annotations

SCORE_UDP_PORT = 20        # points for a WireGuard UDP port that answered (what WireGuard really uses)


SCORE_TCP_PORT = 10        # points for a TCP port that answered


SCORE_ICMP = 5             # points if ICMP echo answered


SCORE_HALF_LATENCY = 250.0  # a port answering in this many ms counts for half its points


SCORE_LOAD_PENALTY = 0.6    # the score of a server at 100% load is cut by this much (0.6 = keeps 40%)


SCORE_EXPLAIN = (f"score = every answering port adds points, scaled down by its latency: UDP port {SCORE_UDP_PORT}, "
                 f"TCP port {SCORE_TCP_PORT}, ICMP {SCORE_ICMP} (100 ms keeps ~70%, {SCORE_HALF_LATENCY:.0f} ms keeps 50%, 500 ms keeps ~33%). "
                 f"The total is then multiplied by a server load factor: 0% load keeps 100%, 50% keeps {100 * (1 - SCORE_LOAD_PENALTY * 0.25):.0f}%, "
                 f"80% keeps {100 * (1 - SCORE_LOAD_PENALTY * 0.64):.0f}%, 100% keeps {100 * (1 - SCORE_LOAD_PENALTY):.0f}%")


def latency_factor(ms: float) -> float:
    return 1.0 / (1.0 + ms / SCORE_HALF_LATENCY)


def load_factor(load) -> float:
    """1.0 for an idle server, down to 1 - SCORE_LOAD_PENALTY at 100% load. Quadratic: light load barely matters, a nearly full server does."""
    if (load is None):
        return 1.0
    share = min(1.0, max(0.0, float(load) / 100.0))
    return 1.0 - SCORE_LOAD_PENALTY * share * share


def score_server(udp_ports=None, tcp_ports=None, icmp_rtt=None, load=None) -> int:
    """
    Connectivity score from ALL ping types: {port: ms} for UDP and TCP, ms for ICMP (None = no answer / not tested).
    More answering ports and lower latencies = higher score. UDP is only known after a key was registered.
    """
    total = sum(SCORE_UDP_PORT * latency_factor(ms) for ms in (udp_ports or {}).values())
    total += sum(SCORE_TCP_PORT * latency_factor(ms) for ms in (tcp_ports or {}).values())
    if (icmp_rtt is not None):
        total += SCORE_ICMP * latency_factor(icmp_rtt)
    return round(total * load_factor(load))  # after the ping based points: the server load (percent) scales the result
