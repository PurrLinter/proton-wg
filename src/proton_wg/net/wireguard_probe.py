"""UDP 'ping' with a real WireGuard handshake.

A WireGuard server never answers random UDP packets: it only answers a valid handshake from a key it knows.
So the probe sends a handshake initiation (Noise_IKpsk2) signed with the key that was just registered for the
server and waits for the handshake response. A reply proves that exact ip:port works over UDP and gives the
real round trip time. It is only possible AFTER the key is registered."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import struct
import time

try:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    UDP_PING_AVAILABLE = True
except ImportError:  # the UDP test needs it, everything else works without
    UDP_PING_AVAILABLE = False

WG_CONSTRUCTION = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"


WG_IDENTIFIER = b"WireGuard v1 zx2c4 Jason@zx2c4.com"


WG_LABEL_MAC1 = b"mac1----"


UDP_TRIES = 2             # attempts per port (the first one can be lost while the new key is still spreading)


UDP_SETTLE_SECONDS = 1.0  # short wait after registering a key before probing


def _wg_hash(data: bytes) -> bytes:
    return hashlib.blake2s(data).digest()


def _wg_hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.blake2s).digest()


def _wg_kdf1(key: bytes, data: bytes) -> bytes:
    return _wg_hmac(_wg_hmac(key, data), b"\x01")


def _wg_kdf2(key: bytes, data: bytes):
    temp = _wg_hmac(key, data)
    first = _wg_hmac(temp, b"\x01")
    return first, _wg_hmac(temp, first + b"\x02")


def build_handshake_initiation(client_private: bytes, server_public: bytes):
    """Returns (148 byte WireGuard handshake initiation packet, our sender index)."""
    ephemeral = X25519PrivateKey.generate()
    ephemeral_public = ephemeral.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    static = X25519PrivateKey.from_private_bytes(client_private)
    static_public = static.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    server_key = X25519PublicKey.from_public_bytes(server_public)

    chain = _wg_hash(WG_CONSTRUCTION)
    digest = _wg_hash(_wg_hash(chain + WG_IDENTIFIER) + server_public)

    chain = _wg_kdf1(chain, ephemeral_public)
    digest = _wg_hash(digest + ephemeral_public)

    chain, key = _wg_kdf2(chain, ephemeral.exchange(server_key))
    encrypted_static = ChaCha20Poly1305(key).encrypt(b"\x00" * 12, static_public, digest)
    digest = _wg_hash(digest + encrypted_static)

    chain, key = _wg_kdf2(chain, static.exchange(server_key))
    seconds, nanoseconds = divmod(time.time_ns(), 1_000_000_000)
    timestamp = struct.pack(">QI", seconds + 0x400000000000000a, nanoseconds)  # TAI64N
    encrypted_timestamp = ChaCha20Poly1305(key).encrypt(b"\x00" * 12, timestamp, digest)

    sender_index = os.urandom(4)
    packet = b"\x01\x00\x00\x00" + sender_index + ephemeral_public + encrypted_static + encrypted_timestamp
    mac1_key = _wg_hash(WG_LABEL_MAC1 + server_public)
    packet += hashlib.blake2s(packet, key = mac1_key, digest_size = 16).digest() + b"\x00" * 16
    return packet, sender_index


def is_handshake_reply(data: bytes, sender_index: bytes) -> bool:
    """A handshake response (type 2, 92 bytes) or a cookie reply (type 3, 64 bytes) addressed to us."""
    if (len(data) == 92 and data[0] == 2 and data[8:12] == sender_index):
        return True
    return len(data) == 64 and data[0] == 3 and data[4:8] == sender_index


async def udp_ping(ip: str, port: int, client_private: bytes, server_public: bytes, timeout: float):
    """One WireGuard handshake probe. Returns the round trip in ms, or None (no reply / port closed)."""
    packet, sender_index = build_handshake_initiation(client_private, server_public)
    loop = asyncio.get_running_loop()
    answer = loop.create_future()

    class Probe(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            if (not answer.done() and is_handshake_reply(data, sender_index)):
                answer.set_result(True)

        def error_received(self, exc):  # ICMP port unreachable and similar: nothing listens there
            if (not answer.done()):
                answer.set_result(False)

    try:
        transport, _ = await loop.create_datagram_endpoint(Probe, remote_addr = (ip, port))
    except OSError:
        return None

    start = time.monotonic()
    try:
        transport.sendto(packet)
        answered = await asyncio.wait_for(answer, timeout)
    except (asyncio.TimeoutError, OSError):
        answered = False
    finally:
        transport.close()
    return (time.monotonic() - start) * 1000 if answered else None


async def udp_ping_ports(ip: str, ports: list, client_private: bytes, server_public: bytes, timeout: float) -> dict:
    """
    Test every UDP port of one server, one after the other: a WireGuard server rate limits handshakes
    from the same key (about 50 per second) and rejects old timestamps, so parallel probes would get dropped.
    Returns {port: ms} for the ports that answered.
    """
    answered = {}
    for port in ports:
        for _ in range(UDP_TRIES):
            rtt = await udp_ping(ip, port, client_private, server_public, timeout)
            if (rtt is not None):
                answered[port] = rtt
                break
            await asyncio.sleep(0.05)
        await asyncio.sleep(0.05)
    return answered
