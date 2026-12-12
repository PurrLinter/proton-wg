"""An unfinished generation run, remembered in .proton-job.json inside --dir so it can be continued."""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from proton.vpn.session.session import VPNSession

from proton_wg.models import ServerItem
from proton_wg.options import Options
from proton_wg.ui import ui

JOB_FILE_NAME = ".proton-job.json"
JOB_VERSION = 2
JOB_SERVER_FIELDS = ("name", "device_name", "tier", "entry_ip", "exit_ip", "public_key", "load", "ping", "open_ports",
                     "ports_tested", "icmp_ok", "icmp_rtt", "score", "udp_ports", "endpoint_ports", "port_source",
                     "exit_country", "entry_country", "kind", "extras", "replace_paths", "rank", "revoke_serial")


def job_path(options: Options) -> Path:
    return Path(options.dir) / JOB_FILE_NAME


def job_id(name, entry_ip, public_key) -> str:
    return f"{name}|{entry_ip}|{public_key}"


def server_to_dict(server) -> dict:
    return {field: getattr(server, field, None) for field in JOB_SERVER_FIELDS}


def server_from_dict(data: dict) -> ServerItem:
    server = ServerItem()
    for field in JOB_SERVER_FIELDS:
        value = data.get(field)
        if (field in ("open_ports", "udp_ports") and isinstance(value, dict)):
            value = {int(port): float(ms) for port, ms in value.items()}  # JSON keys are strings
        setattr(server, field, value)
    server.tier = int(server.tier or 0)
    server.ports_tested = server.ports_tested or 0
    return server


def job_options(options: Options) -> dict:
    return {name: str(getattr(options, name, None)) for name in
            ("session", "safe_mode", "netshield_level", "moderate_nat", "port_forwarding", "accelerator", "expire_hours", "port_files")}


def new_job(options: Options, pending) -> dict:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    job = {
        "version": JOB_VERSION,
        "created": now,
        "updated": now,
        "servers_mode": options.servers,
        "options": job_options(options),
        "pending": [server_to_dict(server) for server in pending],  # everything the job has to do, in order
        "done": [],  # ids of the servers whose config was written
        "last_request_at": None,  # time of the last certificate request, so the cooldown carries over
    }
    save_job(options, job)
    return job


def save_job(options: Options, job: dict) -> None:
    """Written after every server (to a temp file first), so an interruption at any moment loses nothing."""
    job["updated"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    path = job_path(options)
    path.parent.mkdir(parents = True, exist_ok = True)
    temp = path.with_name(path.name + ".tmp")
    descriptor = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding = "utf-8") as file:
        json.dump(job, file, indent = 1)
    os.replace(temp, path)


def load_job(options: Options):
    path = job_path(options)
    if (not path.is_file()):
        return None
    try:
        job = json.loads(path.read_text(encoding = "utf-8"))
        if (job.get("version") != JOB_VERSION or not isinstance(job.get("pending"), list) or not isinstance(job.get("done"), list)):
            raise ValueError("unknown format")
        return job
    except (OSError, ValueError, AttributeError) as e:
        ui.say(f"job: ignoring the unreadable job file {path} ({e}), it will be replaced")
        return None


def clear_job(options: Options) -> None:
    try:
        job_path(options).unlink()
    except FileNotFoundError:
        pass


def offer_resume(options: Options):
    """If an unfinished job is stored in --dir, ask whether to continue it. Returns the job, or None to start fresh."""
    job = load_job(options)
    if (job is None):
        return None

    done = set(job["done"])
    remaining = [item for item in job["pending"] if job_id(item.get("name"), item.get("entry_ip"), item.get("public_key")) not in done]
    if (not remaining):
        clear_job(options)
        return None

    ui.say(f"job: an unfinished job from {job.get('created', '?')} was found ({job_path(options)}):")
    ui.say(f"  {len(job['pending']) - len(remaining)} of {len(job['pending'])} server(s) done, {len(remaining)} left (servers: {job.get('servers_mode', '?')}, last update {job.get('updated', '?')})")

    if (options.resume is True):
        choice = True
    elif (options.resume is False):
        choice = False
    elif (sys.stdin.isatty()):
        choice = ui.confirm("Continue the previous job?", default = True)
    else:
        ui.say("job: not running in a terminal, so not asking: starting a NEW job (add --resume to continue the old one).")
        return None

    if (not choice):
        clear_job(options)
        ui.say("job: previous job discarded, starting a new one.")
        return None
    return job


def servers_from_job(session: VPNSession, job: dict) -> list:
    """The servers an unfinished job still has to do. Servers that no longer exist (or changed key) are dropped."""
    live = {(logical.name, physical.entry_ip, physical.x25519_pk)
            for logical in session.server_list.logicals for physical in logical.physical_servers}
    done = set(job["done"])
    servers = []
    kept = []
    for item in job["pending"]:
        server = server_from_dict(item)
        if (job_id(server.name, server.entry_ip, server.public_key) in done):
            kept.append(item)
            continue
        if ((server.name, server.entry_ip, server.public_key) not in live):
            ui.say(f"resume: WARNING {server.name} {server.entry_ip} is no longer in Proton's server list (or its key changed), removed from the job")
            continue
        kept.append(item)
        servers.append(server)
    job["pending"] = kept
    return servers


def warn_changed_options(job: dict, options: Options) -> None:
    changed = [f"{name} ({old} -> {new})" for name, new in job_options(options).items()
               if (old := job.get("options", {}).get(name)) is not None and old != new]
    if (changed):
        ui.say(f"resume: WARNING these options differ from the earlier run, the NEW values are used for the remaining servers: {', '.join(changed)}")
