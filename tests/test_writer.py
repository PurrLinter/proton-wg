import asyncio
import os
import stat

import pytest

from proton_wg.configs.writer import (describe_port_source, generate_config, read_existing_configs,
                                      write_new_config_file)

KEYS = ["CLIENTPUB=", "CLIENTPRIV="]


def run_generate(server, options, allowed = (443, 51820)):
    asyncio.run(generate_config(server, KEYS, "SERIAL1", options, list(allowed)))


def test_write_new_config_file_never_overwrites(tmp_path):
    first = write_new_config_file(tmp_path, "NL-55", "one")
    second = write_new_config_file(tmp_path, "NL-55", "two")
    third = write_new_config_file(tmp_path, "NL-55", "three")
    assert [p.name for p in (first, second, third)] == ["NL-55.conf", "NL-55-2.conf", "NL-55-3.conf"]
    assert first.read_text() == "one" and second.read_text() == "two"


@pytest.mark.skipif(os.name == "nt", reason = "POSIX permissions")
def test_config_files_are_owner_only(tmp_path):
    path = write_new_config_file(tmp_path, "NL-55", "secret")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_write_new_config_file_creates_the_directory(tmp_path):
    path = write_new_config_file(tmp_path / "a" / "b", "X", "t")
    assert path.is_file()


def test_generate_config_single_file_with_alternative_ports(options, make_server, tmp_path):
    server = make_server(endpoint_ports = [443, 51820], port_source = "explicit", score = 42)
    run_generate(server, options)

    files = list(tmp_path.glob("*.conf"))
    assert [f.name for f in files] == ["NL-55.conf"]
    text = files[0].read_text()
    assert "PrivateKey = CLIENTPRIV=" in text
    assert "PublicKey = SERVERPUBKEY=" in text
    assert "Endpoint = 1.2.3.4:443\n" in text
    assert "# Endpoint = 1.2.3.4:51820\n" in text
    assert "# Score = 42" in text
    assert "Address = 10.2.0.2/32" in text


def test_generate_config_port_files(options, make_server, tmp_path):
    options.port_files = True
    server = make_server(endpoint_ports = [443, 51820], port_source = "default")
    run_generate(server, options)
    assert sorted(f.name for f in tmp_path.glob("*.conf")) == ["NL-55-443.conf", "NL-55-51820.conf"]
    assert "Endpoint = 1.2.3.4:51820" in (tmp_path / "NL-55-51820.conf").read_text()


def test_generate_config_falls_back_to_default_port(options, make_server, tmp_path):
    options.port = 51820
    run_generate(make_server(), options)
    assert "Endpoint = 1.2.3.4:51820" in (tmp_path / "NL-55.conf").read_text()


def test_ports_checked_line_only_when_udp_answered(options, make_server, tmp_path):
    options.dir = str(tmp_path / "plain")
    run_generate(make_server(endpoint_ports = [443], port_source = "default"), options)
    assert "Ports checked" not in (tmp_path / "plain" / "NL-55.conf").read_text()

    options.dir = str(tmp_path / "udp")
    run_generate(make_server(endpoint_ports = [443], port_source = "udp", udp_ports = {443: 20.0}), options)
    assert "# Ports checked = 443 51820" in (tmp_path / "udp" / "NL-55.conf").read_text()


def test_read_existing_configs_round_trip(options, make_server, tmp_path):
    run_generate(make_server(endpoint_ports = [443, 51820], port_source = "udp", udp_ports = {443: 20.0}), options,
                 allowed = (443, 51820, 88))
    known = read_existing_configs(tmp_path)
    assert known == {("1.2.3.4", "SERVERPUBKEY="): {443, 51820, 88}}


def test_read_existing_configs_ignores_junk(tmp_path):
    (tmp_path / "notes.conf").write_text("no keys here", encoding = "utf-8")
    (tmp_path / "binary.conf").write_bytes(b"\xff\xfe\x00")
    assert read_existing_configs(tmp_path) == {}
    assert read_existing_configs(tmp_path / "missing") == {}


def test_describe_port_source(make_server):
    assert "handshake" in describe_port_source(make_server(port_source = "udp", udp_ports = {443: 10.0}), [443])
    assert "TCP" in describe_port_source(make_server(port_source = "tcp", open_ports = {443: 10.0}), [443])
    assert "--endpointports" in describe_port_source(make_server(port_source = "explicit"), [443])
    assert "default" in describe_port_source(make_server(), [443])
