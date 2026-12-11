"""The server list file written by -l and read when generating, and the text formats of a server."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

from proton_wg.models import ServerItem
from proton_wg.servers.scoring import SCORE_EXPLAIN, score_server
from proton_wg.ui import ui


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


def parse_saved_ping(tokens):
    """Reads the ping results that -l saved on a list line (ping=, icmp=, tcp=). None if the line has none."""
    fields = {}
    for token in tokens:
        if ("=" in token):
            key, _, value = token.partition("=")
            fields[key] = value

    def ms(text):
        match = re.fullmatch(r"(\d+(?:\.\d+)?)ms", text)
        return float(match.group(1)) if match else None

    ping = ms(fields.get("ping", ""))
    if (ping is None):
        return None

    info = {"ping": ping, "icmpOk": None, "icmpRtt": None, "tcp": None}
    if ("icmp" in fields):
        if (fields["icmp"] == "no"):
            info["icmpOk"] = False
        else:  # 'icmp=113ms', or 'icmp=yes' from older list files
            info["icmpOk"] = True
            info["icmpRtt"] = ms(fields["icmp"]) if (ms(fields["icmp"]) is not None) else ping
    if ("tcp" in fields):
        tcp = {}
        if (fields["tcp"] != "none"):
            for part in fields["tcp"].split(","):
                port, _, rtt = part.partition(":")  # older list files have just 'tcp=443,7770'
                if (port.isdigit()):
                    tcp[int(port)] = ms(rtt) if (ms(rtt) is not None) else ping
        info["tcp"] = tcp
    return info


def read_server_list(path: Path):
    """Returns a list of (server name, entry ip or None, saved ping results or None) from the list file."""
    entries = []
    for line in path.read_text(encoding = "utf-8").splitlines():
        line = line.strip()
        if (not line or line.startswith("#")):
            continue
        tokens = line.split()
        entry_ip = tokens[1] if (len(tokens) > 1 and "=" not in tokens[1]) else None
        entries.append((tokens[0], entry_ip, parse_saved_ping(tokens[2:] if entry_ip else tokens[1:])))
    return entries


def write_server_list(path: Path, servers, free_only: bool, sort_note: str = ""):
    label = "free servers" if free_only else "servers (all your plan can use)"
    lines = [
        f"# Proton {label}, saved by -l on {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        "# Format: <server name> <entry ip> then extra info that is ignored.",
        "# Delete lines to exclude servers. Running WITHOUT -l generates configs ONLY for the servers listed here",
        "# (use --ignorelist to bypass this file, or --listfile to use a different one).",
        f"# {SCORE_EXPLAIN}.",
        f"# {sort_note}" if sort_note else "# Order = the order configs are generated in.",
        "# tcp=<port>:<ms> lists every TCP port that answered. UDP cannot be tested while listing (see --help), it is tested during generation.",
        "# wgports = WireGuard UDP port(s) the generated config will use (first = active Endpoint, '(untested)' = no TCP evidence, default port).",
    ]
    for server in servers:
        lines.append(f"{server.name} {server.entry_ip} load={server.load}{get_ping_text(server)}{get_port_text(server)} exit={server.exit_ip}")

    path.parent.mkdir(parents = True, exist_ok = True)
    path.write_text("\n".join(lines) + "\n", encoding = "utf-8")


def match_server_list(servers, entries, path: Path):
    wanted = {(name, ip) for name, ip, _ in entries}
    wanted_names = {name for name, ip, _ in entries if ip is None}
    saved = {(name, ip): info for name, ip, info in entries if ip is not None and info is not None}

    matched = [x for x in servers if (x.name, x.entry_ip) in wanted or x.name in wanted_names]

    # keep the order of the list file (-l writes it best score first), so the best servers are generated first
    position = {}
    for index, (name, ip, _) in enumerate(entries):
        position.setdefault((name, ip), index)
    last = len(entries)
    matched.sort(key = lambda x: min(position.get((x.name, x.entry_ip), last), position.get((x.name, None), last)))

    found = {(x.name, x.entry_ip) for x in matched} | {(x.name, None) for x in matched}
    missing = [(name, ip) for name, ip, _ in entries if (name, ip) not in found]
    for name, ip in missing:
        label = f"{name} {ip}" if ip else name
        ui.say(f"list file: WARNING '{label}' is not in the current server list (renamed, moved or removed?), skipping")

    # attach the ping results that were saved in the file
    for server in matched:
        info = saved.get((server.name, server.entry_ip))
        if (info is not None):
            server.ping = info["ping"]
            server.icmp_ok = info["icmpOk"]
            server.icmp_rtt = info["icmpRtt"]
            server.open_ports = info["tcp"]
            server.score = score_server(None, server.open_ports, server.icmp_rtt if server.icmp_ok else None, server.load)

    ui.say(f"list file: using {path} ({len(entries)} entries): {len(matched)} server(s) will be generated")
    return matched
