"""Writing .conf files and reading the ones that already exist."""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from proton_wg.options import Options
from proton_wg.servers.naming import config_stem
from proton_wg.ui import ui

logger = logging.getLogger(__name__)


def describe_port_source(server, ports) -> str:
    """Short human readable reason for the chosen ports, with latencies, for the config comments."""
    def with_latency(source: dict):
        return ", ".join(f"{port} ({source[port]:.0f}ms)" for port in ports if port in source)

    if (server.port_source == "udp"):
        return "WireGuard handshake answered over UDP on " + with_latency(server.udp_ports or {})
    if (server.port_source == "tcp"):
        return "TCP ping answered on " + with_latency(server.open_ports or {}) + " (UDP was not verified)"
    if (server.port_source == "explicit"):
        return "set with --endpointports"
    return "no ping evidence, default port used"


def write_new_config_file(directory: Path, name: str, text: str, replaceable = ()) -> Path:
    """
    Write a config to a NEW file and never overwrite an existing one: NAME.conf, then NAME-2.conf,
    NAME-3.conf and so on. Every registered certificate therefore keeps its own config. The one exception are
    the files in 'replaceable' (configs whose certificate this one renews): the first of them that fits the name
    is replaced in one atomic step. Note: wg-quick uses the file name as the interface name, which
    Linux limits to 15 characters, so long names (ie with a port or number suffix) need renaming there.
    """
    directory.mkdir(parents = True, exist_ok = True)
    replaceable = {Path(item) for item in replaceable}

    number = 1
    while True:
        path = directory / (f"{name}.conf" if number == 1 else f"{name}-{number}.conf")
        if (path in replaceable):
            temp = path.with_name(f".{path.name}.new")
            descriptor = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(descriptor, "w", encoding = "utf-8") as file:
                file.write(text)
            os.replace(temp, path)
            return path
        try:
            # O_EXCL fails if the file exists, and 0o600 keeps the private key owner-only from the start
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            number += 1
            continue

        with os.fdopen(descriptor, "w", encoding = "utf-8") as file:
            file.write(text)
        return path


async def generate_config(server, keys, serial_number, options: Options, allowed_udp_ports, expires: int | None = None) -> list[Path]:
    """Writes the config file(s) of one server and returns their paths."""
    ports = server.endpoint_ports or [options.port]  # lowest latency first
    port_source = describe_port_source(server, ports)

    # the ports we already tested (and that did not answer) count as covered, so later runs do not
    # create the same config again. Only written when the UDP test really got answers.
    ports_checked = ""
    if (server.udp_ports):
        ports_checked = "# Ports checked = " + " ".join(str(port) for port in allowed_udp_ports) + "\n"

    template = """[Interface]
# Key for {server_device_name}
# Session only = {session}
# Serial Number = {serialnumber}
{expiresline}# Non-standard ports = {safemode}
# NetShield = {netshieldlevel}
# Moderate NAT = {moderatenat}
# NAT-PMP (Port Forwarding) = {portforwarding}
# VPN Accelerator = {accelerator}
PrivateKey = {client_private_key}
Address = 10.2.0.2/32
DNS = 10.2.0.1
[Peer]
# {servername}
# Score = {score}
# Endpoint port source = {portsource}
{portschecked}PublicKey = {server_public_key}
AllowedIPs = 0.0.0.0/0
{endpoints}"""

    def render(endpoints: str) -> str:
        return template.format(
            server_device_name = server.device_name,
            session = options.session,
            serialnumber = serial_number,
            expiresline = (f"# Expires = {datetime.fromtimestamp(expires, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}\n" if expires else ""),
            safemode = options.safe_mode,
            netshieldlevel = options.netshield_level,
            moderatenat = options.moderate_nat,
            portforwarding = options.port_forwarding,
            accelerator = options.accelerator,
            client_private_key = keys[1],
            servername = server.name,
            server_public_key = server.public_key,
            score = server.score if (server.score is not None) else "n/a",
            portsource = port_source,
            portschecked = ports_checked,
            endpoints = endpoints,
        )

    if (options.port_files):
        # one file per port: same key, a single Endpoint each
        written = []
        for port in ports:
            config_text = render(f"Endpoint = {server.entry_ip}:{port}\n")
            path = write_new_config_file(Path(options.dir), f"{config_stem(server)}-{port}", config_text, server.replace_paths or ())
            ui.detail(f"file: {path}")
            written.append(path)
        return written

    # one file: the lowest latency port is the active Endpoint, the rest are commented alternatives
    endpoints = f"Endpoint = {server.entry_ip}:{ports[0]}\n"
    if (len(ports) > 1):
        endpoints += ("# Other ports for this same server and key (lowest latency first). A peer can only have one\n"
                      "# Endpoint, so to switch comment out the Endpoint line above and uncomment one of these:\n")
        endpoints += "".join(f"# Endpoint = {server.entry_ip}:{port}\n" for port in ports[1:])

    config_text = render(endpoints)
    logger.debug(f"Config file contents: {config_text}")
    path = write_new_config_file(Path(options.dir), config_stem(server), config_text, server.replace_paths or ())
    ui.detail(f"file: {path}")
    return [path]


def read_existing_configs(directory: Path) -> dict:
    """
    Scan the .conf files in directory. Returns {(entry ip, server public key): {ports}}, counting both the
    active Endpoint, the commented '# Endpoint =' alternatives and the '# Ports checked =' line as covered.
    """
    known = {}
    if (not directory.is_dir()):
        return known

    for path in directory.glob("*.conf"):
        try:
            text = path.read_text(encoding = "utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        key_match = re.search(r"^\s*PublicKey\s*=\s*(\S+)", text, re.MULTILINE)
        if (not key_match):
            continue
        endpoints = re.findall(r"^\s*#?\s*Endpoint\s*=\s*(\S+):(\d+)[ \t\r]*$", text, re.MULTILINE)
        for ip, port in endpoints:
            known.setdefault((ip, key_match.group(1)), set()).add(int(port))

        # '# Ports checked = 443 88 ...' is written when the UDP test ran: those ports were already tested
        # for this server, including the ones that did not answer
        checked = re.search(r"^\s*#\s*Ports checked\s*=\s*([\d ,]+)", text, re.MULTILINE)
        if (checked):
            for ip in {ip for ip, _ in endpoints}:
                known.setdefault((ip, key_match.group(1)), set()).update(int(port) for port in re.findall(r"\d+", checked.group(1)))
    return known


@dataclass
class LocalConfig:
    """A .conf file in the output folder that this tool generated (it has a '# Serial Number' line)."""
    path: Path
    serial: str
    public_key: str
    device_name: str
    endpoints: dict = field(default_factory = dict)  # {entry ip: {ports}}
    expires: float | None = None  # unix time, None when the file does not say
    mtime: float = 0.0


def read_local_configs(directory: Path) -> list[LocalConfig]:
    """Configs made by this tool. Other .conf files in the folder (not generated here) are ignored on purpose."""
    found = []
    if (not directory.is_dir()):
        return found
    for path in sorted(directory.glob("*.conf")):
        try:
            text = path.read_text(encoding = "utf-8")
            mtime = path.stat().st_mtime
        except (OSError, UnicodeDecodeError):
            continue
        serial = re.search(r"^#\s*Serial Number\s*=\s*(\S+)", text, re.MULTILINE)
        key = re.search(r"^\s*PublicKey\s*=\s*(\S+)", text, re.MULTILINE)
        if (not serial or not key):
            continue
        device = re.search(r"^#\s*Key for\s+(.+?)\s*$", text, re.MULTILINE)
        config = LocalConfig(path, serial.group(1), key.group(1), device.group(1) if device else "", mtime = mtime)
        for ip, port in re.findall(r"^\s*#?\s*Endpoint\s*=\s*(\S+):(\d+)[ \t\r]*$", text, re.MULTILINE):
            config.endpoints.setdefault(ip, set()).add(int(port))
        expires = re.search(r"^#\s*Expires\s*=\s*(\S+)", text, re.MULTILINE)
        if (expires):
            try:
                config.expires = datetime.strptime(expires.group(1), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo = timezone.utc).timestamp()
            except ValueError:
                pass
        found.append(config)
    return found
