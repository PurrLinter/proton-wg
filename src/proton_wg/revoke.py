"""--revokeall: revoke every persistent certificate (WireGuard config) on the account."""

from __future__ import annotations

import logging
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from proton.session.exceptions import ProtonAPIError
from proton.vpn.session.session import VPNSession

from proton_wg.options import Options
from proton_wg.ratelimit import AdaptiveCooldown, retry_after_seconds
from proton_wg.ui import ui

logger = logging.getLogger(__name__)


@dataclass
class RevokeOutcome:
    ok: bool
    cooldown_seconds: float = 0.0


def find_certificates(response) -> list:
    """Finds the list of certificate dicts (they have a SerialNumber) in an API response, whatever key it is under."""
    if (isinstance(response, dict)):
        for value in response.values():
            if (isinstance(value, list) and value and all(isinstance(item, dict) and "SerialNumber" in item for item in value)):
                return value
    return []


def describe_api_error(e: Exception) -> str:
    code = getattr(e, "code", None) or getattr(e, "error_code", None)
    return f"HTTP {getattr(e, 'http_code', '?')}" + (f", code {code}" if code else "") + f": {e}"


async def revoke_certificate(session: VPNSession, serial_number: str) -> int:
    """Revokes one certificate. Returns how many Proton revoked (0 = no certificate with that serial)."""
    try:
        response = await session.async_api_request("/api/vpn/v1/certificate", jsondata = { "SerialNumber": serial_number }, method = "DELETE")
    except ProtonAPIError as e:
        if (getattr(e, "http_code", None) not in (404, 405)):
            raise
        # some API versions take the serial in the path instead of the body
        response = await session.async_api_request(f"/api/vpn/v1/certificate/{serial_number}", method = "DELETE")
    logger.debug(f"revoke response: {response}")
    count = response.get("Count") if isinstance(response, dict) else None
    return count if isinstance(count, int) else 1


async def revoke_all_certificates(session: VPNSession, options: Options) -> RevokeOutcome:
    """
    Revokes every PERSISTENT certificate on the account (= the WireGuard configs/keys, from this script or
    the Proton website). Session certificates of Proton's own apps are not touched.
    Says whether none are left (False: it could not, generation is then cancelled) and how long the generation phase should
    start waiting between requests, so a rate limit met while revoking carries over.
    """
    cooldown = AdaptiveCooldown(options.revoke_base)
    help_text = ("  Proton may not allow this login to delete certificates. You can delete them in the browser instead:\n"
                "  https://account.proton.me/u/0/vpn/WireGuard , then run again WITHOUT --revokeall. No configs were generated.")

    ui.say("revoke: asking Proton for the persistent certificates (WireGuard configs) on the account...")
    try:
        response = await session.async_api_request("/api/vpn/v1/certificate/all?Mode=persistent")
        certificates = find_certificates(response)
    except ProtonAPIError as e:
        ui.say(f"revoke: FAILED to list the certificates ({describe_api_error(e)})\n{help_text}")
        return RevokeOutcome(False)

    if (not certificates):
        ui.say("revoke: no persistent certificates on the account, nothing to revoke.")
        return RevokeOutcome(True)

    ui.say(f"revoke: Proton lists {len(certificates)} persistent certificate(s) (it returns them in batches, so more can follow once these are revoked):")
    for certificate in certificates:
        expires = certificate.get("ExpirationTime")
        expires_text = datetime.fromtimestamp(expires, timezone.utc).strftime("%Y-%m-%d") if isinstance(expires, (int, float)) else "?"
        ui.say(f"  {certificate.get('SerialNumber')}  {certificate.get('DeviceName') or '(no name)'}  expires {expires_text}")
    ui.say("  Revoking stops EVERY device that uses one of these WireGuard configs, not only the ones this script made.")

    if (sys.stdin.isatty()):
        if (ui.ask("Type 'yes' to revoke them all", plain_prompt = "Type 'yes' to revoke them all: ", hint = "this cannot be undone").strip().lower() != "yes"):
            ui.say("revoke: cancelled. Nothing was revoked and no configs were generated.")
            return RevokeOutcome(False)

    requests = 0
    revoked_total = 0
    bar = ui.progress("revoke", len(certificates))
    for _ in range(200):  # list again after each round: Proton returns the certificates in batches
        revoked_now = 0
        bar.total = bar.done + len(certificates)
        for certificate in certificates:
            serial_number = str(certificate.get("SerialNumber"))
            while (True):  # again with a longer cooldown after a rate limit
                if (requests > 0 and cooldown.seconds > 0):
                    if (not ui.boxed):
                        ui.say(f"revoke: waiting {cooldown.seconds:g} s before the next request...")
                    await ui.wait(cooldown.seconds, "revoke cooldown")
                requests += 1
                try:
                    count = await revoke_certificate(session, serial_number)
                    if (cooldown.succeeded()):
                        ui.detail(f"cooldown: no rate limit for a while, lowering the revoke cooldown to {cooldown.seconds:g} s")
                    break
                except ProtonAPIError as e:
                    if (getattr(e, "http_code", None) == 429):
                        before = cooldown.seconds
                        if (cooldown.rate_limited(retry_after_seconds(e))):
                            ui.say(ui.paint("RATE LIMIT: Proton answered HTTP 429 while revoking. " + (f"Raising the revoke cooldown from {before:g} s to {cooldown.seconds:g} s" if cooldown.seconds > before else f"Already at the highest cooldown ({before:g} s)") + " and retrying.", "yellow", "bold"))
                            continue
                        bar.close()
                        ui.say(ui.paint(f"RATE LIMIT REACHED: Proton keeps refusing the revoke requests (HTTP 429), stopping. {revoked_total} revoked so far.", "red", "bold") + "\n"
                               + ui.paint("Try again later. Nothing was generated.", "red"))
                        return RevokeOutcome(False)
                    bar.close()
                    ui.say(f"revoke: FAILED for {serial_number} ({describe_api_error(e)}). {revoked_total} revoked so far.\n{help_text}")
                    return RevokeOutcome(False)
            if (count > 0):
                revoked_now += 1
                revoked_total += 1
                ui.detail(f"revoke: revoked {serial_number} ({revoked_total})")
            else:
                ui.say(f"revoke: {serial_number} was not found (already revoked?)")
            bar.counts = f"{revoked_total} revoked"
            bar.update(1, f"{serial_number}")

        certificates = None
        while (True):  # the re-list can be rate limited too
            try:
                certificates = find_certificates(await session.async_api_request("/api/vpn/v1/certificate/all?Mode=persistent"))
                break
            except ProtonAPIError as e:
                if (getattr(e, "http_code", None) == 429 and cooldown.rate_limited(retry_after_seconds(e))):
                    ui.say(ui.paint(f"RATE LIMIT: Proton answered HTTP 429 while listing. Waiting {cooldown.seconds:g} s and trying again.", "yellow", "bold"))
                    await ui.wait(cooldown.seconds, "revoke cooldown")
                    continue
                bar.close()
                ui.say(f"revoke: WARNING could not check for more certificates ({describe_api_error(e)}). Some may be left, run again to check.")
                break
        if (not certificates):
            bar.more = False
            break
        if (revoked_now == 0):
            bar.close()
            ui.say(f"revoke: {len(certificates)} certificate(s) are still listed and could not be revoked.\n{help_text}")
            return RevokeOutcome(False)
        ui.say(f"revoke: Proton listed {len(certificates)} more certificate(s), continuing")
        bar.more = True

    bar.close()
    carried_cooldown = cooldown.seconds if cooldown.level > 0 else 0.0  # the generation phase starts at least this careful
    local_configs = len(list(Path(options.dir).glob("*.conf"))) if Path(options.dir).is_dir() else 0
    ui.say(f"revoke: done, {revoked_total} certificate(s) revoked.")
    if (local_configs):
        ui.say(f"revoke: NOTE the {local_configs} .conf file(s) already in {options.dir} belong to revoked keys and no longer work. "
              f"Move or delete them: new files with the same name get a -2 suffix.")
    return RevokeOutcome(True, carried_cooldown)


@dataclass
class RevokeResult:
    revoked: list  # serials Proton revoked (or reported as already gone)
    failed: list   # serials that could not be revoked
    stopped: str = ""  # why it stopped early (rate limit), empty when it went through


async def revoke_serials(session: VPNSession, serials: list, options: Options, label: str = "revoke") -> RevokeResult:
    """Revokes the given certificates one by one, with the same adaptive wait after a rate limit as --revokeall."""
    cooldown = AdaptiveCooldown(options.revoke_base)
    result = RevokeResult([], [])
    bar = ui.progress(label, len(serials))
    for index, serial_number in enumerate(serials):
        while (True):
            if (index > 0 and cooldown.seconds > 0):
                await ui.wait(cooldown.seconds, f"{label} cooldown")
            try:
                await revoke_certificate(session, serial_number)  # 0 = it was not there any more, which is fine too
                result.revoked.append(serial_number)
                cooldown.succeeded()
                break
            except ProtonAPIError as e:
                if (getattr(e, "http_code", None) == 429):
                    if (cooldown.rate_limited(retry_after_seconds(e))):
                        ui.say(ui.paint(f"RATE LIMIT: Proton answered HTTP 429 while revoking. Waiting {cooldown.seconds:g} s and retrying.", "yellow", "bold"))
                        continue
                    result.failed.extend(serials[index:])
                    result.stopped = "Proton keeps refusing the revoke requests (HTTP 429)"
                    bar.close()
                    return result
                ui.say(f"{label}: FAILED for {serial_number} ({describe_api_error(e)})")
                result.failed.append(serial_number)
                break
        bar.counts = f"{len(result.revoked)} revoked"
        bar.update(1, serial_number)
    bar.close()
    return result
