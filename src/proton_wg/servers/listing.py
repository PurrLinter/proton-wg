"""-l: show the selected servers and save them to the list file."""

from __future__ import annotations

from pathlib import Path

from proton_wg.options import Options
from proton_wg.servers.listfile import server_summary, write_server_list
from proton_wg.ui import ui


def list_servers(servers, options: Options, policy):
    # best score first, ties go to the lower ping. Servers without a score (--no-ping) keep their order at the end.
    # --lowload / --lowping are explicit other sort orders, so they are left alone
    sort_note = ""
    if (options.low_load or options.low_ping):
        sort_note = "Sorted as requested (--lowload / --lowping), not by score."
    else:
        servers = sorted(servers, key = lambda x: (x.score is None, -(x.score or 0), x.ping if x.ping is not None else float("inf")))
        sort_note = "Sorted by score, best first (ties: lower ping). Configs are generated in this order."

    if (ui.live):
        print_server_table(servers)
    else:
        for server in servers:
            ui.say(f"config: {server_summary(server)}")

    if (servers):
        write_server_list(Path(options.list_path), servers, policy.free_only, sort_note)
        ui.say(f"list file: saved {len(servers)} server(s) to {options.list_path}. Edit it if you like, then run again without -l to generate configs for only these servers")
    else:
        ui.say(f"list file: no servers matched, {options.list_path} was not changed")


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
