import base64

from proton_wg.configs.keys import get_private_x25519


def test_private_key_is_clamped_wireguard_format():
    key = base64.b64encode(bytes(range(64))).decode()
    converted = base64.b64decode(get_private_x25519(key))
    assert len(converted) == 32
    assert converted[0] & 0b111 == 0        # low 3 bits cleared
    assert converted[31] & 0x80 == 0        # top bit cleared
    assert converted[31] & 0x40 == 0x40     # second-highest bit set


def test_conversion_is_deterministic():
    key = base64.b64encode(b"\x01" * 64).decode()
    assert get_private_x25519(key) == get_private_x25519(key)
