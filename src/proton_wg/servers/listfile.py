"""The server list file (JSON, written on every run) and the text formats of a server."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from proton_wg.models import ServerItem
from proton_wg.servers.scoring import SCORE_EXPLAIN
from proton_wg.ui import ui

LIST_FILE_NAME = ".proton-servers.json"
SCHEMA = "proton-wg/servers/2"


def get_ping_text(server: ServerItem):
    if (server.ping is None):
        return ""
    text = f" ping={server.ping:.0f}ms"
    if (server.score is not None):
        text += f" score={server.score}"
    if (server.icmp_ok is not None):
        text += (f" icmp={server.icmp_rtt:.0f}ms" if server.icmp_ok else " icmp=no")
    if (server.open_ports is not None):
        text += " tcp=" + (",".join(f"{port}:{rtt:.0f}ms" for port, rtt in sorted(server.open_ports.items())) if server.open_ports else "none")
    return text


def get_port_text(server: ServerItem):
    """The WireGuard UDP port(s) the generated config will use, first one is the active Endpoint."""
    if (not server.endpoint_ports):
        return ""
    text = ",".join(str(port) for port in server.endpoint_ports)
    if (server.port_source == "default"):
        text += "(untested)"
    return f" wgports={text}"


def server_summary(server: ServerItem):
    ping_text = get_ping_text(server) + get_port_text(server)
    return f"{server.device_name} {server.name} {server.load} {server.entry_ip} {server.exit_ip} {server.public_key}{ping_text}"


def server_record(index: int, server: ServerItem) -> dict:
    """One server as plain JSON values. null = unknown, times are in ms."""
    from proton_wg.servers.naming import config_stem
    return {
        "rank": server.rank or index,
        "server": server.name,
        "config": config_stem(server),
        "country": server.exit_country or None,
        "type": server.kind,
        "features": list(server.extras or []),
        "entry_ip": server.entry_ip,
        "exit_ip": server.exit_ip,
        "load": server.load,
        "score": server.score,
        "ping_ms": None if server.ping is None else round(server.ping),
        "icmp_ms": round(server.icmp_rtt) if (server.icmp_ok and server.icmp_rtt is not None) else None,
        "tcp_ports": {str(port): round(rtt) for port, rtt in sorted((server.open_ports or {}).items())},
        "wireguard_ports": list(server.endpoint_ports or []),
    }


def write_server_list(path: Path, servers, free_only: bool, sort_note: str = "", limit_note: str = "") -> None:
    """
    The scored list as JSON, easy to parse in any language. Rows are in the order the configs are generated
    (best first). 'rank' is the number in the config file names. Written atomically.
    """
    document = {
        "schema": SCHEMA,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "plan_servers": "free" if free_only else "all",
        "sorted": sort_note,
        "score": SCORE_EXPLAIN,
        "limit": limit_note,
        "count": len(servers),
        "servers": [server_record(index, server) for index, server in enumerate(servers, 1)],
    }
    path.parent.mkdir(parents = True, exist_ok = True)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(json.dumps(document, indent = 2, ensure_ascii = False) + "\n", encoding = "utf-8")
    temp.replace(path)


def read_server_list(path: Path):
    """Returns a list of (server name, entry ip) from a list file in the format written by write_server_list."""
    try:
        document = json.loads(path.read_text(encoding = "utf-8"))
    except ValueError as e:
        raise ValueError(f"{path} is not a server list written by this tool (not valid JSON: {e})") from None
    rows = document.get("servers") if isinstance(document, dict) else None
    if (not isinstance(rows, list)):
        raise ValueError(f"{path} is not a server list written by this tool (no 'servers' list)")
    entries = []
    for row in rows:
        if (isinstance(row, dict) and isinstance(row.get("server"), str)):
            entries.append((row["server"], row.get("entry_ip") or None))
    return entries


def match_server_list(servers, entries, path: Path):
    wanted = {(name, ip) for name, ip in entries}
    wanted_names = {name for name, ip in entries if ip is None}

    matched = [x for x in servers if (x.name, x.entry_ip) in wanted or x.name in wanted_names]

    # keep the order of the list file (best score first), so the best servers are generated first
    position = {}
    for index, (name, ip) in enumerate(entries):
        position.setdefault((name, ip), index)
    last = len(entries)
    matched.sort(key = lambda x: min(position.get((x.name, x.entry_ip), last), position.get((x.name, None), last)))

    found = {(x.name, x.entry_ip) for x in matched} | {(x.name, None) for x in matched}
    for name, ip in [(name, ip) for name, ip in entries if (name, ip) not in found]:
        label = f"{name} {ip}" if ip else name
        ui.say(f"list file: WARNING '{label}' is not in the current server list (renamed, moved or removed?), skipping")

    ui.say(f"list file: using {path} ({len(entries)} entries): {len(matched)} server(s) selected")
    return matched
