from proton_wg.servers.listfile import (get_ping_text, get_port_text, match_server_list, parse_saved_ping,
                                        read_server_list, server_summary, write_server_list)


def test_parse_saved_ping_full_line():
    info = parse_saved_ping(["load=5", "ping=23ms", "score=40", "icmp=20ms", "tcp=443:25ms,8443:30ms", "wgports=443"])
    assert info == {"ping": 23.0, "icmpOk": True, "icmpRtt": 20.0, "tcp": {443: 25.0, 8443: 30.0}}


def test_parse_saved_ping_icmp_no_and_tcp_none():
    info = parse_saved_ping(["ping=10ms", "icmp=no", "tcp=none"])
    assert info["icmpOk"] is False and info["icmpRtt"] is None
    assert info["tcp"] == {}


def test_parse_saved_ping_older_formats():
    info = parse_saved_ping(["ping=50ms", "icmp=yes", "tcp=443,7770"])
    assert info["icmpOk"] is True and info["icmpRtt"] == 50.0
    assert info["tcp"] == {443: 50.0, 7770: 50.0}


def test_parse_saved_ping_without_ping_is_none():
    assert parse_saved_ping(["load=5", "exit=1.1.1.1"]) is None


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


def test_write_then_read_round_trip(tmp_path, make_server):
    path = tmp_path / "sub" / "list.txt"
    servers = [
        make_server("NL#1", "1.1.1.1", ping = 10.0, icmp_ok = True, icmp_rtt = 9.0, open_ports = {443: 11.0}),
        make_server("SE#2", "2.2.2.2"),
    ]
    write_server_list(path, servers, free_only = False)
    entries = read_server_list(path)
    assert [(name, ip) for name, ip, _ in entries] == [("NL#1", "1.1.1.1"), ("SE#2", "2.2.2.2")]
    assert entries[0][2]["ping"] == 10.0 and entries[0][2]["tcp"] == {443: 11.0}
    assert entries[1][2] is None


def test_read_server_list_skips_comments_blank_lines_and_accepts_name_only(tmp_path):
    path = tmp_path / "list.txt"
    path.write_text("# comment\n\nNL#1\nSE#2 2.2.2.2 load=3\n", encoding = "utf-8")
    entries = read_server_list(path)
    assert [(name, ip) for name, ip, _ in entries] == [("NL#1", None), ("SE#2", "2.2.2.2")]


def test_match_server_list_keeps_file_order_and_skips_missing(tmp_path, make_server):
    a = make_server("A#1", "1.1.1.1")
    b = make_server("B#2", "2.2.2.2")
    c = make_server("C#3", "3.3.3.3")
    entries = [("C#3", "3.3.3.3", None), ("A#1", "1.1.1.1", None), ("GONE#9", "9.9.9.9", None)]
    matched = match_server_list([a, b, c], entries, tmp_path / "list.txt")
    assert matched == [c, a]


def test_match_server_list_by_name_only_matches_every_entry_ip(tmp_path, make_server):
    first = make_server("A#1", "1.1.1.1")
    second = make_server("A#1", "1.1.1.2")
    other = make_server("B#2", "2.2.2.2")
    matched = match_server_list([first, second, other], [("A#1", None, None)], tmp_path / "list.txt")
    assert matched == [first, second]


def test_match_server_list_attaches_saved_ping_and_score(tmp_path, make_server):
    server = make_server("A#1", "1.1.1.1", load = 0)
    info = {"ping": 10.0, "icmpOk": True, "icmpRtt": 0.0, "tcp": {443: 0.0}}
    match_server_list([server], [("A#1", "1.1.1.1", info)], tmp_path / "list.txt")
    assert server.ping == 10.0
    assert server.open_ports == {443: 0.0}
    assert server.score == 15  # tcp 10 + icmp 5 at zero latency and zero load
