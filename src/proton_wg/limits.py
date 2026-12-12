"""Before generating: will the account's certificate limit be exceeded? If so, warn and offer to make room."""

from __future__ import annotations

import sys
import time

from proton.vpn.session.session import VPNSession

from proton_wg.certs import AccountCert, CertPlan, cert_limit, find_orphans, replan
from proton_wg.configs.writer import LocalConfig
from proton_wg.options import Options
from proton_wg.prune import revoke_and_delete
from proton_wg.revoke import revoke_serials
from proton_wg.ui import ui


def free_room(limit: int, account_count: int) -> int:
    return max(0, limit - account_count)


async def make_room(session: VPNSession, options: Options, plan: CertPlan, account: list[AccountCert] | None,
                    local: list[LocalConfig], servers) -> tuple[int | None, bool]:
    """
    Returns (how many certificates may be created, cancelled). None = not limited or not checkable.
    Servers that already have a valid certificate are not part of 'plan.to_create()', so they never count.
    'account' is updated in place when certificates are revoked here.
    """
    needed = plan.to_create()
    if (options.session or account is None or needed == 0):
        return None, False

    limit, source = cert_limit(session, options)
    room = free_room(limit, len(account))
    ui.detail(f"limit: {len(account)} certificate(s) on the account, limit {limit} ({source}), {needed} to create")
    if (needed <= room):
        return room, False

    renewals = len(plan.renew)
    ui.say(ui.paint(f"LIMIT: your account holds {len(account)} certificate(s) and the limit is {limit} ({source}). "
                    f"This run needs {needed} new one(s)" + (f" ({renewals} of them renewals)" if renewals else "")
                    + f", but only {room} fit.", "yellow", "bold"))
    ui.say("  Servers that already have a valid certificate are not counted. The best-scored servers are created first.")

    local_serials = {config.serial for config in local}
    on_account = {cert.serial for cert in account}
    orphans = [config for config in find_orphans(local, servers) if config.serial in on_account]
    wanted_names = {server.device_name for server in servers}
    others = [cert for cert in account if cert.serial not in local_serials and cert.device_name not in wanted_names]

    if (not sys.stdin.isatty()):
        ui.say("  Not a terminal, so nothing is revoked. Creating as many as fit (use --prune or --revokeall to free room).")
        return room, False

    while (True):
        choices, actions = [], []
        if (orphans):
            choices.append(f"Revoke {len({c.serial for c in orphans})} certificate(s) of configs that are not in the current list, and delete those config files")
            actions.append("orphans")
        if (others):
            choices.append(f"As above, and also revoke {len(others)} other certificate(s) on the account that this run does not need "
                           "(made on another device or the website: THEY STOP WORKING)")
            actions.append("others")
        choices.append(f"Revoke ALL {len(account)} previous certificate(s) on the account and start fresh (every config this tool made is deleted; "
                       "other devices STOP WORKING)")
        actions.append("all")
        choices.append(f"Revoke nothing, create as many as fit ({room})" if room else "Revoke nothing and create nothing")
        actions.append("continue")
        choices.append("Cancel")
        actions.append("cancel")

        action = actions[ui.choose("How do you want to make room?", choices, default = actions.index("continue"))]
        if (action == "all" and not ui.confirm(f"Really revoke all {len(account)} certificate(s) on your account? This cannot be undone.", default = False)):
            continue  # not sure after all: back to the choices
        break

    if (action == "cancel"):
        ui.say("limit: cancelled, nothing was created.")
        return 0, True

    if (action in ("orphans", "others")):
        await revoke_and_delete(session, orphans, options, "revoke")
        gone = {config.serial for config in orphans if not config.path.exists()}
        if (action == "others"):
            result = await revoke_serials(session, [cert.serial for cert in others], options, "revoke")
            gone |= set(result.revoked)
        account[:] = [cert for cert in account if cert.serial not in gone]
        room = free_room(limit, len(account))
        ui.say(f"limit: {len(gone)} certificate(s) revoked, room for {room} new one(s) now.")

    elif (action == "all"):
        result = await revoke_serials(session, [cert.serial for cert in account], options, "revoke")
        gone = set(result.revoked)
        for config in [config for config in local if config.serial in gone]:
            try:
                config.path.unlink()  # its certificate is gone, so the file is dead
            except OSError as e:
                ui.say(f"revoke: could not delete {config.path} ({e.strerror or e})")
        account[:] = [cert for cert in account if cert.serial not in gone]
        local[:] = [config for config in local if config.serial not in gone]
        replan(plan, servers, local, account, options, time.time())  # every server now needs a new certificate
        room = free_room(limit, len(account))
        ui.say(f"limit: {len(gone)} certificate(s) revoked. {plan.to_create()} server(s) will get a new certificate, room for {room}.")
    return room, False
