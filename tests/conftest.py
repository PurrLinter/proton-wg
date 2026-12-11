"""Shared fixtures."""

from types import SimpleNamespace

import pytest

from proton_wg.models import ServerItem
from proton_wg.options import Options


@pytest.fixture
def options(tmp_path):
    """Default Options writing into a temp directory."""
    return Options(dir = str(tmp_path), list_path = str(tmp_path / "proton-servers.txt"))


@pytest.fixture
def client_config():
    """Stand-in for Proton's client config: the ports it allows."""
    return SimpleNamespace(
        wireguard_ports = SimpleNamespace(udp = [443, 88, 1224, 51820, 500, 4500], tcp = [443]),
        openvpn_ports = SimpleNamespace(udp = [1194], tcp = [443, 8443]),
    )


@pytest.fixture
def make_server():
    def factory(name = "NL#55", entry_ip = "1.2.3.4", **kwargs):
        defaults = dict(name = name, device_name = "NL-55", entry_ip = entry_ip, exit_ip = "5.6.7.8",
                        public_key = "SERVERPUBKEY=", load = 10, tier = 2)
        defaults.update(kwargs)
        return ServerItem(**defaults)
    return factory
