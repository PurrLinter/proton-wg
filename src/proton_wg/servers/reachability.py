"""Drop servers that cannot be reached from this machine."""

from __future__ import annotations

from proton_wg.net.ping import get_tcp_ports, ping_ips
from proton_wg.options import Options
from proton_wg.servers.scoring import score_server
from proton_wg.ui import ui


async def ping_filter(servers, options: Options, client_config):
    ips = sorted({server.entry_ip for server in servers})
    ports = get_tcp_ports(options.ping_ports, client_config)
    port_text = ",".join(str(port) for port in ports)
    ui.say(f"ping: testing {len(ips)} unique entry IPs (method={options.ping_method}, timeout={options.ping_timeout}s, tcp ports={port_text})...")

    bar = ui.progress("ping", len(ips))
    counts = {"up": 0, "down": 0}

    def on_pinged(ip, result):
        counts["up" if result["rtt"] is not None else "down"] += 1
        last = f"{ip} {result['rtt']:.0f} ms" if result["rtt"] is not None else f"{ip} no reply"
        bar.update(1, f"{counts['up']} reachable {ui.DOT} {counts['down']} unreachable {ui.DOT} {last}")

    try:
        results = await ping_ips(ips, options.ping_method, options.ping_timeout, ports, on_pinged)
    finally:
        bar.close()

    reachable = []
    for server in servers:
        result = results.get(server.entry_ip) or {"rtt": None, "icmp": False, "icmp_rtt": None, "tcp": {}, "tested": 0}
        server.ping = result["rtt"]
        server.open_ports = result["tcp"] if options.ping_method in ("tcp", "either") else None
        server.ports_tested = result["tested"]
        server.icmp_ok = result["icmp"]
        server.icmp_rtt = result["icmp_rtt"]
        server.score = score_server(None, server.open_ports, server.icmp_rtt if server.icmp_ok else None, server.load)
        if (server.ping is None):
            checked = (["icmp"] if options.ping_method in ("icmp", "either") else []) + ([f"tcp {port_text}"] if options.ping_method in ("tcp", "either") else [])
            ui.detail(f"ping: FAIL {server.device_name} {server.entry_ip} (no reply on {' / '.join(checked)})")
        else:
            details = []
            if (result["icmp"]):
                details.append(f"icmp {result['icmp_rtt']:.0f}ms")
            if (result["tcp"]):
                details.append("tcp " + ",".join(f"{port}:{rtt:.0f}ms" for port, rtt in result["tcp"].items()))
            ui.detail(f"ping: OK   {server.device_name} {server.entry_ip} {server.ping:.0f} ms score={server.score} [{', '.join(details)}]")
            reachable.append(server)

    ui.say(f"ping: {len(reachable)} reachable, {len(servers) - len(reachable)} unreachable (unreachable servers are skipped)")

    if (options.best_score):
        reachable.sort(key = lambda x: (-x.score, x.ping))
    elif (options.low_ping):
        reachable.sort(key = lambda x: x.ping)

    return reachable
