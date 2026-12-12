"""Shared fixtures."""

from types import SimpleNamespace

import pytest

from proton_wg.models import ServerItem
from proton_wg.net.proxy import ENV_VARS
from proton_wg.options import Options


@pytest.fixture(autouse = True)
def isolated_environment(tmp_path, monkeypatch):
    """No test may see the developer's real saved settings, Proton store or proxy variables."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    for name in ENV_VARS + ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising = False)


@pytest.fixture
def options(tmp_path):
    """Default Options writing into a temp directory."""
    return Options(dir = str(tmp_path), list_path = str(tmp_path / ".proton-servers.json"))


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
