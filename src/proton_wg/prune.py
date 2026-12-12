"""At the end of a run: offer to revoke the certificates and delete the configs of servers that are not in the list."""

from __future__ import annotations

import sys
from pathlib import Path

from proton.vpn.session.session import VPNSession

from proton_wg.certs import find_orphans
from proton_wg.configs.writer import LocalConfig, read_local_configs
from proton_wg.options import Options
from proton_wg.revoke import revoke_serials
from proton_wg.ui import ui


def group_by_serial(configs: list[LocalConfig]) -> dict:
    groups = {}
    for config in configs:
        groups.setdefault(config.serial, []).append(config)
    return groups


async def revoke_and_delete(session: VPNSession, configs: list[LocalConfig], options: Options, label: str) -> tuple[int, int]:
    """Revokes the certificates, then deletes the files of the ones that were revoked. Returns (removed, kept)."""
    groups = group_by_serial(configs)
    result = await revoke_serials(session, list(groups), options, label)
    removed = 0
    for serial in result.revoked:
        for config in groups[serial]:
            try:
                config.path.unlink()
                removed += 1
            except OSError as e:
                ui.say(f"{label}: could not delete {config.path} ({e.strerror or e})")
    kept = len(configs) - removed
    if (result.stopped):
        ui.say(f"{label}: stopped, {result.stopped}. {kept} config file(s) were kept; run again later.")
    elif (result.failed):
        ui.say(f"{label}: {len(result.failed)} certificate(s) could not be revoked, their config files were kept.")
    return removed, kept


async def offer_prune(session: VPNSession, options: Options, servers) -> None:
    """Asks (or follows --prune / --no-prune) about configs that are not in the current scored list."""
    if (options.session or options.prune is False or not servers):
        return
    orphans = find_orphans(read_local_configs(Path(options.dir)), servers)
    if (not orphans):
        return

    groups = group_by_serial(orphans)
    ui.say(f"prune: {len(orphans)} config file(s) in {options.dir} ({len(groups)} certificate(s)) made earlier by this tool are not in the current list:")
    for config in orphans[:15]:
        ui.say(f"  {config.path.name}")
    if (len(orphans) > 15):
        ui.say(f"  ... and {len(orphans) - 15} more")

    if (options.prune is None):
        if (not sys.stdin.isatty()):
            ui.say("prune: not asking because this is not a terminal. Use --prune to revoke and delete them.")
            return
        if (not ui.confirm("Revoke their certificates and delete these config files?", default = False)):
            ui.say("prune: kept them.")
            return

    removed, _ = await revoke_and_delete(session, orphans, options, "prune")
    if (removed):
        ui.ok(f"prune: revoked the certificates and removed {removed} config file(s)")
