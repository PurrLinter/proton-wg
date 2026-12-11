"""Registering a certificate (the WireGuard config) with the account."""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from proton.vpn.session.session import VPNSession

from proton_wg.options import Options

logger = logging.getLogger(__name__)


async def register_config(session: VPNSession, server, keys, options: Options):
    body = {
        "ClientPublicKey": keys[0],
        "DeviceName": server.device_name,
        "Features": {
            "peerName": server.name,
            "peerIp": server.entry_ip,
            "peerPublicKey": server.public_key,
            "platform": "Linux",
            "SafeMode": options.netshield_level,
            "SplitTCP": options.accelerator,
            "PortForwarding": options.port_forwarding,
            "RandomNAT": not options.moderate_nat,
            "NetShieldLevel": options.netshield_level
        }
    }

    if (options.session):
        body["Mode"] = "session"
    else:
        body["Mode"] = "persistent"
        body["ExpirationTime"] = (round(datetime.now(timezone.utc).timestamp()) + (options.expire_hours * 60 * 60))

    logger.debug(f"Registration request: {body}")

    response = await session.async_api_request("/api/vpn/v1/certificate", jsondata = body)

    logger.debug(f"Registration response: {response}")

    if ("SerialNumber" in response):
        return response["SerialNumber"]

    return ""
