import pytest

from proton_wg.servers.listfile import (get_ping_text, get_port_text, match_server_list, read_server_list,
                                        server_summary, write_server_list)


def test_ping_and_port_text(make_server):
    server = make_server(ping = 12.4, score = 33, icmp_ok = True, icmp_rtt = 11.0, open_ports = {443: 12.0},
                         endpoint_ports = [443], port_source = "default")
    assert get_ping_text(server) == " ping=12ms score=33 icmp=11ms tcp=443:12ms"
    assert get_port_text(server) == " wgports=443(untested)"
    assert get_ping_text(make_server()) == ""
    assert get_port_text(make_server()) == ""


def test_server_summary_contains_identifying_fields(make_server):
    text = server_summary(make_server())
    for part in ("NL-55", "NL#55", "1.2.3.4", "5.6.7.8", "SERVERPUBKEY="):
        assert part in text


def test_list_file_is_json_with_one_object_per_server(tmp_path, make_server):
    import json
    path = tmp_path / "list.json"
    write_server_list(path, [make_server("NL#1", "1.1.1.1", ping = 10.0, score = 40, icmp_ok = True, icmp_rtt = 9.0,
                                         open_ports = {443: 11.0}, endpoint_ports = [443, 51820], exit_country = "NL",
                                         extras = ["p2p"], rank = 3)],
                      free_only = False, sort_note = "best first", limit_note = "best 15 (default)")
    document = json.loads(path.read_text(encoding = "utf-8"))
    assert document["schema"] == "proton-wg/servers/2" and document["count"] == 1
    assert document["plan_servers"] == "all" and document["limit"] == "best 15 (default)" and document["sorted"] == "best first"
    (row,) = document["servers"]
    assert row["rank"] == 3 and row["server"] == "NL#1" and row["config"] == "03-NL-55"
    assert row["country"] == "NL" and row["type"] == "normal" and row["features"] == ["p2p"]
    assert row["entry_ip"] == "1.1.1.1" and row["score"] == 40 and row["ping_ms"] == 10 and row["icmp_ms"] == 9
    assert row["tcp_ports"] == {"443": 11} and row["wireguard_ports"] == [443, 51820]


def test_unknown_values_are_null_not_empty_strings(tmp_path, make_server):
    import json
    path = tmp_path / "list.json"
    write_server_list(path, [make_server("NL#1", "1.1.1.1")], free_only = True)
    (row,) = json.loads(path.read_text())["servers"]
    assert row["ping_ms"] is None and row["icmp_ms"] is None and row["tcp_ports"] == {} and row["wireguard_ports"] == []
    assert json.loads(path.read_text())["plan_servers"] == "free"


def test_rank_defaults_to_the_row_number(tmp_path, make_server):
    import json
    path = tmp_path / "list.json"
    write_server_list(path, [make_server("A#1", "1.1.1.1"), make_server("B#2", "2.2.2.2")], free_only = False)
    assert [row["rank"] for row in json.loads(path.read_text())["servers"]] == [1, 2]


def test_write_then_read_round_trip(tmp_path, make_server):
    path = tmp_path / "sub" / "list.json"
    servers = [make_server("NL#1", "1.1.1.1", ping = 10.0), make_server("SE#2", "2.2.2.2")]
    write_server_list(path, servers, free_only = False)
    assert read_server_list(path) == [("NL#1", "1.1.1.1"), ("SE#2", "2.2.2.2")]
    assert not list(path.parent.glob("*.tmp"))


def test_unicode_survives(tmp_path, make_server):
    path = tmp_path / "list.json"
    write_server_list(path, [make_server("Z\u00fcrich#1", "1.1.1.1")], free_only = False)
    assert read_server_list(path) == [("Z\u00fcrich#1", "1.1.1.1")]


@pytest.mark.parametrize("text", ["# just notes", "[]", '{"servers": 5}', ""])
def test_read_rejects_a_file_that_is_not_a_server_list(tmp_path, text):
    path = tmp_path / "list.json"
    path.write_text(text, encoding = "utf-8")
    with pytest.raises(ValueError, match = "not a server list"):
        read_server_list(path)


def test_match_server_list_keeps_file_order_and_skips_missing(tmp_path, make_server):
    a = make_server("A#1", "1.1.1.1")
    b = make_server("B#2", "2.2.2.2")
    c = make_server("C#3", "3.3.3.3")
    entries = [("C#3", "3.3.3.3"), ("A#1", "1.1.1.1"), ("GONE#9", "9.9.9.9")]
    assert match_server_list([a, b, c], entries, tmp_path / "list.md") == [c, a]


def test_match_server_list_by_name_only_matches_every_entry_ip(tmp_path, make_server):
    first = make_server("A#1", "1.1.1.1")
    second = make_server("A#1", "1.1.1.2")
    other = make_server("B#2", "2.2.2.2")
    assert match_server_list([first, second, other], [("A#1", None)], tmp_path / "list.md") == [first, second]
