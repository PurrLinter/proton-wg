"""Key pair from Proton, converted to WireGuard format."""

from __future__ import annotations

import base64
import hashlib
import logging

from proton.vpn.session.session import VPNSession

logger = logging.getLogger(__name__)


def get_private_x25519(private_key):
    hash__ = hashlib.sha512(base64.b64decode(private_key)[-32:]).digest()
    hash_ = list(hash__)[:32]
    hash_[0] &= 0xf8
    hash_[31] &= 0x7f
    hash_[31] |= 0x40
    new_key = base64.b64encode(bytes(hash_)).decode()
    return new_key


async def get_key_pair(session: VPNSession):
    logger.info("Getting key-pair...")

    response = await session.async_api_request("/api/vpn/v1/certificate/key/EC")

    logger.debug(f"key pair response: {response}")

    if ((not "PrivateKey" in response) or (not "PublicKey" in response)):
        return []

    private_key = response["PrivateKey"].split("\n")[1]
    public_key = response["PublicKey"].split("\n")[1]
    private_key_wireguard = get_private_x25519(private_key)

    logger.debug(f"got private key: {private_key} to wireguard format: {private_key_wireguard}")
    logger.debug(f"got public key: {public_key}")

    return [ public_key,  private_key_wireguard ]
