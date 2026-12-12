"""Show the selected servers and save them to the list file."""

from __future__ import annotations

from pathlib import Path

from proton_wg.options import Options
from proton_wg.servers.listfile import server_summary, write_server_list
from proton_wg.ui import ui


def sort_note_for(options: Options) -> str:
    if (options.low_load or options.low_ping):
        return "Sorted as requested (--lowload / --lowping), not by score."
    if (options.ping):
        return "Sorted by score, best first (ties: lower ping). Configs are generated in this order."
    return "Sorted by lowest load (no ping test, so no score). Configs are generated in this order."


def limit_note_for(options: Options) -> str:
    if (options.limit == -1):
        return "no limit"
    return f"best {options.limit}" + (" (default)" if options.limit_is_default else "")


def save_server_list(servers, options: Options, policy) -> None:
    """Written on every run, hidden, in the output folder."""
    if (not servers):
        return
    try:
        write_server_list(Path(options.list_path), servers, policy.free_only, sort_note_for(options), limit_note_for(options))
        ui.say(f"list file: saved {len(servers)} server(s) to {options.list_path}")
    except OSError as e:
        ui.say(f"list file: WARNING could not write {options.list_path} ({e.strerror or e})")


def list_servers(servers, options: Options, policy):
    """--no-certs: show the selection. The list file itself is written by save_server_list on every run."""
    if (ui.boxed):
        print_server_table(servers)
    else:
        for server in servers:
            ui.say(f"config: {server_summary(server)}")
    if (not servers):
        ui.say("list: no servers matched")
    ui.say("No certificates or config files were created (--no-certs).")


def print_server_table(servers) -> None:
    """Coloured table for the terminal (the list file keeps its own plain format)."""
    best = max([server.score or 0 for server in servers] + [1])
    name_width = max([len(server.device_name) for server in servers] + [6])
    ui.say(ui.paint(f"{'#':>3}  {'server':<{name_width}}  {'entry ip':<15}  {'score':>5}  {'ping':>7}  {'load':>5}  ports", "bold", "dim"))
    for index, server in enumerate(servers, 1):
        if (server.score is None):
            score = ui.paint(f"{'n/a':>5}", "dim")
        else:
            share = server.score / best
            score = ui.paint(f"{server.score:>5}", "green" if share >= 0.66 else ("yellow" if share >= 0.33 else "red"), "bold")
        ping = ui.paint(f"{'n/a':>7}", "dim") if server.ping is None else f"{server.ping:>5.0f}ms"
        load = f"{server.load}%" if server.load is not None else "?"
        ports = ",".join(str(port) for port in (server.endpoint_ports or (server.open_ports or {}).keys())) or "-"
        ui.say(f"{ui.paint(f'{index:>3}', 'dim')}  {ui.paint(f'{server.device_name:<{name_width}}', 'cyan')}  {server.entry_ip:<15}  {score}  {ping}  {load:>5}  {ui.paint(ports, 'dim')}")
