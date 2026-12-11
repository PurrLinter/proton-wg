from types import SimpleNamespace

import pytest

from proton_wg.net.ping import get_tcp_ports
from proton_wg.servers.ports import (assign_endpoint_ports, get_allowed_udp_ports, parse_endpoint_ports,
                                     resolve_default_port)


def test_parse_endpoint_ports_dedupes_and_keeps_order():
    assert parse_endpoint_ports("443, 51820,443") == [443, 51820]


@pytest.mark.parametrize("bad", ["", " , ", "abc", "0", "65536", "443,x"])
def test_parse_endpoint_ports_rejects_invalid(bad):
    with pytest.raises(ValueError):
        parse_endpoint_ports(bad)


def test_get_allowed_udp_ports_sorted(client_config):
    assert get_allowed_udp_ports(client_config) == [88, 443, 500, 1224, 4500, 51820]


def test_default_port_prefers_51820(options, client_config):
    resolve_default_port(client_config, options)
    assert options.port == 51820


def test_default_port_falls_back_to_443(options):
    config = SimpleNamespace(wireguard_ports = SimpleNamespace(udp = [443, 88]))
    resolve_default_port(config, options)
    assert options.port == 443


def test_default_port_falls_back_to_first_allowed(options):
    config = SimpleNamespace(wireguard_ports = SimpleNamespace(udp = [88, 500]))
    resolve_default_port(config, options)
    assert options.port == 88


def test_explicit_port_must_be_allowed(options, client_config):
    options.port = 9999
    with pytest.raises(ValueError):
        resolve_default_port(client_config, options)


def test_no_allowed_ports_is_an_error(options):
    with pytest.raises(ValueError):
        resolve_default_port(SimpleNamespace(wireguard_ports = SimpleNamespace(udp = [])), options)


def test_assign_ports_default_when_nothing_was_tested(options, client_config, make_server):
    options.port = 51820
    server = make_server()
    assign_endpoint_ports([server], client_config, options)
    assert server.endpoint_ports == [51820]
    assert server.port_source == "default"


def test_assign_ports_uses_tcp_answers_fastest_first(options, client_config, make_server):
    options.port = 51820
    server = make_server(open_ports = {443: 80.0, 500: 20.0, 8443: 5.0})  # 8443 is not a WireGuard port
    assign_endpoint_ports([server], client_config, options)
    assert server.endpoint_ports == [500, 443]
    assert server.port_source == "tcp"


def test_assign_ports_explicit_list(options, client_config, make_server):
    options.endpoint_ports = "443,51820"
    server = make_server()
    assign_endpoint_ports([server], client_config, options)
    assert server.endpoint_ports == [443, 51820]
    assert server.port_source == "explicit"


def test_assign_ports_rejects_ports_proton_does_not_allow(options, client_config, make_server):
    options.endpoint_ports = "443,9999"
    with pytest.raises(ValueError):
        assign_endpoint_ports([make_server()], client_config, options)


def test_get_tcp_ports_auto_collects_advertised_ports(client_config):
    assert get_tcp_ports("auto", client_config) == [443, 8443]


def test_get_tcp_ports_auto_without_config_is_443():
    assert get_tcp_ports("auto") == [443]


def test_get_tcp_ports_list():
    assert get_tcp_ports("8443, 443") == [443, 8443]
    with pytest.raises(ValueError):
        get_tcp_ports("nope")
