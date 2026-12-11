"""Registering keys and writing configs for the selected servers."""

from __future__ import annotations

import asyncio
import base64
import logging
import time
import traceback
from dataclasses import dataclass
from pathlib import Path

from proton.session.exceptions import ProtonAPIError
from proton.vpn.session.session import VPNSession

from proton_wg.configs.keys import get_key_pair
from proton_wg.configs.registration import register_config
from proton_wg.configs.writer import generate_config, read_existing_configs
from proton_wg.jobs import clear_job, job_id, job_path, new_job, save_job, warn_changed_options
from proton_wg.net.wireguard_probe import UDP_PING_AVAILABLE, UDP_SETTLE_SECONDS, udp_ping_ports
from proton_wg.options import Options
from proton_wg.ratelimit import COOLDOWN_RECOVER_AFTER, AdaptiveCooldown, retry_after_seconds
from proton_wg.revoke import revoke_all_certificates
from proton_wg.servers.scoring import score_server
from proton_wg.ui import ui

logger = logging.getLogger(__name__)


@dataclass
class UdpStats:
    """How many UDP tests ran in this run and how many got an answer."""
    tested: int = 0
    answered: int = 0


async def verify_udp_ports(server, keys, options: Options, allowed_udp_ports, stats: UdpStats):
    """
    Real UDP ping: after the key is registered, send a WireGuard handshake to every WireGuard port of the server.
    The ports that answer become the config's endpoints, lowest latency first.
    """
    if (not options.udp_ping or server.port_source == "explicit"):
        return

    try:
        client_private = base64.b64decode(keys[1])
        server_public = base64.b64decode(server.public_key)
        if (len(client_private) != 32 or len(server_public) != 32):
            raise ValueError("unexpected key length")
    except Exception as e:
        ui.say(f"udp: skipped for {server.device_name}, cannot read the keys ({e})")
        return

    ports = allowed_udp_ports
    ui.detail(f"udp: testing WireGuard port(s) {', '.join(str(port) for port in ports)} on {server.entry_ip} with the new key...")
    ui.status(f"{server.device_name} {ui.DOT} testing UDP ports")
    await asyncio.sleep(UDP_SETTLE_SECONDS)
    try:
        answered = await udp_ping_ports(server.entry_ip, ports, client_private, server_public, options.ping_timeout)
    except Exception as e:
        logger.debug(traceback.format_exc())
        ui.say(f"udp: test failed for {server.device_name} ({e}), keeping the ports from the TCP test")
        return

    server.udp_ports = answered
    stats.tested += 1
    if (answered):
        stats.answered += 1
        server.endpoint_ports = [port for port, _ in sorted(answered.items(), key = lambda item: item[1])]
        server.port_source = "udp"
        server.score = score_server(answered, server.open_ports, server.icmp_rtt if server.icmp_ok else None, server.load)
        ui.detail(f"udp: OK    {server.device_name} {server.entry_ip} " + ", ".join(f"{port}:{ms:.0f}ms" for port, ms in sorted(answered.items(), key = lambda item: item[1])) + f" score={server.score}")
    else:
        ui.detail(f"udp: no answer on any of the {len(ports)} port(s) for {server.device_name} {server.entry_ip}: keeping the port(s) from the TCP test "
                  f"({','.join(str(port) for port in server.endpoint_ports)})")


async def provision_configs(session: VPNSession, servers, options: Options, allowed_udp_ports, job = None) -> int:
    if (options.udp_ping and not UDP_PING_AVAILABLE):
        ui.say("udp: the 'cryptography' package is not installed, so the UDP test is skipped (pip install cryptography)")
        options.udp_ping = False

    skipped = 0
    already_done = 0
    carried_cooldown = 0.0
    pending = []

    if (job is not None):
        # continuing an unfinished job: 'servers' is what was still left to do. The revoke and the "already
        # covered" check were done when that job started, so they are not repeated
        pending = servers
        already_done = len(job["done"])
        if (options.revoke_all):
            ui.say("resume: --revokeall is ignored, the earlier run already handled it")
        ui.say(f"resume: continuing the previous job, {len(pending)} server(s) left, {already_done} already done")
        warn_changed_options(job, options)
    else:
        revoked = False
        if (options.revoke_all):
            outcome = await revoke_all_certificates(session, options)
            if (not outcome.ok):
                return 4
            revoked = True
            carried_cooldown = outcome.cooldown_seconds

        # only create a config when it adds connectivity: a different entry ip, server key or port
        # that no .conf in --dir (or earlier in this run) already covers. After --revokeall nothing counts as
        # covered, because the old configs no longer work
        known = {} if (options.force or revoked) else read_existing_configs(Path(options.dir))
        for server in servers:
            ports = server.endpoint_ports or [options.port]
            key = (server.entry_ip, server.public_key)
            if (not options.force and not revoked and set(ports) <= known.get(key, set())):
                ui.detail(f"skip: {server.name} {server.entry_ip} port(s) {','.join(str(port) for port in ports)} already covered by an existing config")
                continue
            pending.append(server)
            known.setdefault(key, set()).update(ports)

        skipped = len(servers) - len(pending)
        if (skipped):
            ui.say(f"skip: {skipped} server(s) without any connectivity change (use --force to create them anyway)")

        if (pending):
            job = new_job(options, pending)  # from here on an interruption can be continued

    cooldown = AdaptiveCooldown(options.cooldown_base)
    cooldown.raise_to(carried_cooldown)
    if (job is not None):
        cooldown.raise_to(job.get("cooldown_seconds"))
    if (len(pending) > 1):
        ui.say(f"cooldown: adaptive, starts at {cooldown.seconds:g} s between certificate requests and grows to "
               f"{', '.join(f'{step:g}' for step in cooldown.steps[cooldown.level + 1:]) or 'no higher level'} s after each rate limit (HTTP 429), "
               f"then drops back after {COOLDOWN_RECOVER_AFTER} requests without one")
    if (options.udp_ping and pending):
        ui.say("udp: after each key is registered, every WireGuard UDP port is tested with a real handshake (during the cooldown)")

    created = 0
    failed = 0
    stats = UdpStats()
    bar = ui.progress("generate", len(pending))
    last_request = None
    if (job is not None and job.get("last_request_at")):
        # carry the cooldown over from the interrupted run
        last_request = time.monotonic() - max(0.0, time.time() - float(job["last_request_at"]))

    for server in pending:
        while (True):  # again after a rate limit, with a longer cooldown
            # the cooldown counts from the previous certificate request, so the UDP test time is not added to it
            if (last_request is not None):
                remaining = cooldown.seconds - (time.monotonic() - last_request)
                if (remaining > 0):
                    if (not ui.live):
                        ui.say(f"cooldown: waiting {remaining:.0f} s before the next request...")
                    await ui.wait(remaining, "cooldown")

            try:
                last_request = time.monotonic()
                ui.status(f"{server.device_name} {ui.DOT} requesting certificate")
                if (job is not None):
                    job["last_request_at"] = time.time()
                    job["cooldown_seconds"] = cooldown.seconds
                    save_job(options, job)

                # get unique keys for each server
                keys = await get_key_pair(session)
                if (len(keys) < 2):
                    logger.error("failed getting key pair")
                    failed += 1
                    bar.counts = f"{created} done {ui.DOT} {failed} failed"
                    bar.update(1, f"{server.device_name} {ui.BAD} no key pair")
                    break

                serial_number = await register_config(session, server, keys, options)
                if (serial_number == ""):
                    logger.error(f"failed to register server {server.name}")
                    failed += 1
                    bar.counts = f"{created} done {ui.DOT} {failed} failed"
                    bar.update(1, f"{server.device_name} {ui.BAD} not registered")
                    break

                if (cooldown.succeeded()):
                    ui.detail(f"cooldown: no rate limit for a while, lowering the cooldown to {cooldown.seconds:g} s")
                await verify_udp_ports(server, keys, options, allowed_udp_ports, stats)
                await generate_config(server, keys, serial_number, options, allowed_udp_ports)
                created += 1
                bar.counts = f"{created} done {ui.DOT} {failed} failed" if failed else f"{created} done"
                bar.update(1, f"{server.device_name} {ui.OK_SYMBOL} port {server.endpoint_ports[0] if server.endpoint_ports else options.port}")
                if (job is not None):
                    job["done"].append(job_id(server.name, server.entry_ip, server.public_key))
                    job["cooldown_seconds"] = cooldown.seconds
                    save_job(options, job)
                break
            except ProtonAPIError as e:
                if (getattr(e, "http_code", None) != 429):
                    raise
                last_request = time.monotonic()
                before = cooldown.seconds
                if (not cooldown.rate_limited(retry_after_seconds(e))):
                    bar.close()
                    # already at the highest level and still refused: stop instead of making it worse
                    if (job is not None):
                        job["cooldown_seconds"] = cooldown.seconds
                        save_job(options, job)
                    ui.say(ui.paint(f"RATE LIMIT REACHED: Proton keeps refusing the request (HTTP 429) while processing {server.name}, stopping.", "red", "bold") + "\n"
                           + ui.paint(f"{created} config(s) created so far. Try again later or use a smaller --limit. "
                                      f"The job is saved: run again and answer yes to continue it", "red"))
                    return 3
                ui.say(ui.paint(f"RATE LIMIT: Proton answered HTTP 429 for {server.name}. " + (f"Raising the cooldown from {before:g} s to {cooldown.seconds:g} s" if cooldown.seconds > before else f"Already at the highest cooldown ({before:g} s)") + " and retrying.", "yellow", "bold"))
                bar.counts = f"{created} done {ui.DOT} rate limited" if not failed else f"{created} done {ui.DOT} {failed} failed {ui.DOT} rate limited"

    bar.close()
    if (stats.tested > 0 and stats.answered == 0):
        # only worth a message when EVERY test failed: a single silent server says nothing about the network
        ui.say(f"udp: none of the {stats.tested} UDP test(s) got an answer: WireGuard on UDP may be blocked on your network. "
               f"The ports from the TCP test were used for the Endpoint instead")
    left = [item for item in (job["pending"] if job is not None else []) if job_id(item.get("name"), item.get("entry_ip"), item.get("public_key")) not in set(job["done"])]
    if (job is not None and not left):
        clear_job(options)
    elif (left):
        ui.say(f"job: {len(left)} server(s) could not be done (key or registration failed) and stay in {job_path(options)}: run again to retry them")

    ui.say(f"done: {created} server(s) configured in {options.dir}" + (f" (plus {already_done} in earlier run(s))" if already_done else "") + (f", {skipped} skipped (no connectivity change)" if skipped else ""))
    return 0
