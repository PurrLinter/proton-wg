"""What certificates the account has, which ones are still good, and how many more it may hold."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from proton.session.exceptions import ProtonAPIError
from proton.vpn.session.session import VPNSession

from proton_wg.configs.writer import LocalConfig
from proton_wg.errors import explain
from proton_wg.options import Options
from proton_wg.revoke import find_certificates
from proton_wg.ui import ui

logger = logging.getLogger(__name__)

# How many persistent certificates (WireGuard configs) an account may hold. UNVERIFIED: Proton does not state
# the numbers in its documentation, so these are assumptions that only decide when a warning is shown. Proton
# enforces the real limit itself, and a refusal is handled during generation. Override with --cert-limit.
CERT_LIMIT_FREE = 50
CERT_LIMIT_PAID = 50

DAY = 86400


@dataclass
class AccountCert:
    serial: str
    device_name: str = ""
    expires: float | None = None
    peer: tuple | None = None  # (entry ip, server public key) when Proton lists the features of the certificate


async def list_account_certs(session: VPNSession) -> list[AccountCert] | None:
    """The persistent certificates on the account, or None when Proton does not let us list them.
    Proton returns them in batches, so on a very full account this can be a part of them."""
    try:
        response = await session.async_api_request("/api/vpn/v1/certificate/all?Mode=persistent")
    except ProtonAPIError as e:
        ui.say(f"certs: could not read the certificates on your account ({explain(e).message}). "
               "Validity and limit checks use the local files only.")
        return None
    found = []
    for item in find_certificates(response):
        expires = item.get("ExpirationTime")
        features = item.get("Features") if isinstance(item.get("Features"), dict) else {}
        peer = (features.get("peerIp"), features.get("peerPublicKey")) if features.get("peerIp") and features.get("peerPublicKey") else None
        found.append(AccountCert(str(item.get("SerialNumber")), str(item.get("DeviceName") or ""),
                                 float(expires) if isinstance(expires, (int, float)) else None, peer))
    return found


def cert_limit(session: VPNSession, options: Options) -> tuple[int, str]:
    if (options.cert_limit):
        return options.cert_limit, "--cert-limit"
    try:
        paid = int(session.vpn_account.max_tier) > 0
    except (AttributeError, TypeError, ValueError):
        paid = False
    return (CERT_LIMIT_PAID, "assumed for paid plans") if paid else (CERT_LIMIT_FREE, "assumed for free plans")


def expiry_status(expires: float | None, now: float, renew_days: int) -> str:
    if (expires is None):
        return "valid"
    if (expires <= now):
        return "expired"
    return "expiring" if (expires - now) <= renew_days * DAY else "valid"


def local_expiry(config: LocalConfig, by_serial: dict | None, options: Options) -> float:
    """Best knowledge of when a local config's certificate ends: the account, else the file, else an estimate."""
    if (by_serial is not None and config.serial in by_serial and by_serial[config.serial].expires):
        return by_serial[config.serial].expires
    if (config.expires):
        return config.expires
    return config.mtime + options.expire_hours * 3600  # old files: modification time plus the usual lifetime


def server_key(server) -> tuple:
    return (server.entry_ip, server.public_key)


def configs_by_server(local: list[LocalConfig]) -> dict:
    index = {}
    for config in local:
        for ip in config.endpoints:
            index.setdefault((ip, config.public_key), []).append(config)
    return index


@dataclass
class CertPlan:
    new: list = field(default_factory = list)      # servers without any certificate
    renew: list = field(default_factory = list)    # servers whose certificate is (nearly) expired: replace the config
    covered: list = field(default_factory = list)  # (server, config) already fine
    foreign: list = field(default_factory = list)  # (server, account cert): valid on the account, no config here
    replace: list = field(default_factory = list)  # (server, account cert) whose lost certificate is revoked and replaced (--replace-lost)

    def to_create(self) -> int:
        return len(self.new) + len(self.renew)


def _same_server(cert: AccountCert, server) -> bool:
    return (cert.peer == server_key(server)) if cert.peer else (cert.device_name == server.device_name)


def plan_certs(servers, local: list[LocalConfig], account: list[AccountCert] | None, options: Options, now: float) -> CertPlan:
    plan = CertPlan()
    by_serial = {cert.serial: cert for cert in account} if account is not None else None
    index = configs_by_server(local)
    local_serials = {config.serial for config in local}

    for server in servers:
        if (options.force):
            plan.new.append(server)
            continue

        configs = index.get(server_key(server))
        if (configs):
            # several certificates for one server (made with --force): look at the one that lasts longest
            best = max(configs, key = lambda config: local_expiry(config, by_serial, options))
            status = expiry_status(local_expiry(best, by_serial, options), now, options.renew_days)
            if (status == "valid" or options.session):
                plan.covered.append((server, best))
            else:
                server.replace_paths = [str(config.path) for config in configs if config.serial == best.serial]
                plan.renew.append(server)
            continue

        # no config here: does the account already hold a good certificate for this server?
        match = None
        for cert in (account or []):
            if (cert.serial in local_serials):
                continue
            if (_same_server(cert, server) and expiry_status(cert.expires, now, options.renew_days) == "valid"):
                match = cert
                break
        if (options.replace_lost and not options.session):
            # the private key of an old certificate is shown by Proton only once, so a lost config cannot be rebuilt:
            # revoke the old certificate and issue a new one (it takes the old one's place, so it needs no extra room)
            match = next((cert for cert in (account or []) if cert.serial not in local_serials and _same_server(cert, server)
                          and expiry_status(cert.expires, now, 0) != "expired"), None)
            if (match is not None):
                server.revoke_serial = match.serial
                plan.replace.append((server, match))
                continue
        if (match is not None):
            plan.foreign.append((server, match))
        else:
            plan.new.append(server)
    return plan


def find_orphans(local: list[LocalConfig], servers) -> list[LocalConfig]:
    """Configs made by this tool for servers that are not in the current list."""
    wanted = {server_key(server) for server in servers}
    return [config for config in local if not any((ip, config.public_key) in wanted for ip in config.endpoints)]


def replan(plan: CertPlan, servers, local: list[LocalConfig], account: list[AccountCert] | None, options: Options, now: float) -> None:
    """Makes the plan again (in place) after certificates were revoked, so it matches what is left."""
    for server in servers:
        server.revoke_serial = None
        server.replace_paths = None
    fresh = plan_certs(servers, local, account, options, now)
    plan.new, plan.renew, plan.covered, plan.foreign, plan.replace = fresh.new, fresh.renew, fresh.covered, fresh.foreign, fresh.replace
