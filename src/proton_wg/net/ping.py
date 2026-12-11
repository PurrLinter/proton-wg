"""ICMP and TCP reachability tests. Pings go directly, never through the proxy."""

from __future__ import annotations

import asyncio
import math
import re
import shutil
import sys
import time

from proton_wg.ui import ui

PING_CONCURRENCY = 64


async def icmp_ping(ip: str, timeout: float):
    """ICMP echo using the system 'ping' command. Returns round trip in ms, or None if no reply."""
    if (sys.platform.startswith("win")):
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
    elif (sys.platform == "darwin"):
        cmd = ["ping", "-c", "1", "-W", str(int(timeout * 1000)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, math.ceil(timeout))), ip]

    start = time.monotonic()
    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout = asyncio.subprocess.PIPE, stderr = asyncio.subprocess.DEVNULL)
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout + 3)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return None

    if (proc.returncode != 0):
        return None

    match = re.search(r"time[=<]\s*([\d.]+)\s*ms", out.decode(errors = "ignore"))
    return float(match.group(1)) if match else (time.monotonic() - start) * 1000


async def tcp_ping(ip: str, port: int, timeout: float):
    """TCP connect test. Returns connect time in ms, or None. A refused/reset connection counts as a failure."""
    start = time.monotonic()
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    rtt = (time.monotonic() - start) * 1000
    writer.close()
    try:
        await writer.wait_closed()
    except Exception:
        pass
    return rtt


def get_tcp_ports(spec: str, client_config=None) -> list:
    """
    'auto' = every TCP port Proton advertises for its servers (WireGuard TCP + OpenVPN TCP ports
    from the client config). Otherwise a comma separated list such as 443,8443.
    """
    if (spec.strip().lower() == "auto"):
        ports = set()
        for attr in ("wireguard_ports", "openvpn_ports"):
            try:
                ports.update(int(port) for port in getattr(client_config, attr).tcp)
            except (AttributeError, TypeError, ValueError):
                pass
        return sorted(ports) or [443]

    try:
        ports = sorted({int(part) for part in spec.split(",") if part.strip()})
    except ValueError as e:
        raise ValueError(f"'{spec}' is not a valid port list. Use 'auto' or ie 443,8443") from e
    if (not ports or any(port < 1 or port > 65535 for port in ports)):
        raise ValueError(f"'{spec}' is not a valid port list. Use 'auto' or ie 443,8443")
    return ports


async def ping_ips(ips, method: str, timeout: float, ports: list, on_result = None) -> dict:
    """
    Test many IPs in parallel. Returns {ip: {"rtt": best ms or None, "icmp": True/False/None (None = not tested),
    "icmp_rtt": ms or None, "tcp": {open port: ms}, "tested": number of TCP ports tested}}.
    Every TCP port in 'ports' is tested for every IP. Pings go DIRECTLY, never through the proxy.
    """
    use_icmp = method in ("icmp", "either")
    use_tcp = method in ("tcp", "either")

    if (use_icmp and shutil.which("ping") is None):
        if (method == "icmp"):
            raise RuntimeError("The 'ping' command was not found. Install it or use --pingmethod tcp")
        ui.say("ping: 'ping' command not found, using TCP connect tests only")
        use_icmp = False

    semaphore = asyncio.Semaphore(PING_CONCURRENCY)

    async def limited(coroutine):
        async with semaphore:
            return await coroutine

    async def probe(ip):
        icmp_rtt = None
        tcp_rtts = {}

        jobs = []
        if (use_icmp):
            jobs.append(("icmp", limited(icmp_ping(ip, timeout))))
        if (use_tcp):
            jobs.extend((port, limited(tcp_ping(ip, port, timeout))) for port in ports)

        outcomes = await asyncio.gather(*(job for _, job in jobs))
        for (kind, _), rtt in zip(jobs, outcomes):
            if (kind == "icmp"):
                icmp_rtt = rtt
            elif (rtt is not None):
                tcp_rtts[kind] = rtt

        rtts = ([icmp_rtt] if icmp_rtt is not None else []) + list(tcp_rtts.values())
        result = {
            "rtt": min(rtts) if rtts else None,
            "icmp": (icmp_rtt is not None) if use_icmp else None,
            "icmp_rtt": icmp_rtt,
            "tcp": dict(sorted(tcp_rtts.items())),
            "tested": len(ports) if use_tcp else 0,
        }
        if (on_result is not None):
            on_result(ip, result)  # lets the caller update a progress bar
        return ip, result

    return dict(await asyncio.gather(*(probe(ip) for ip in ips)))
