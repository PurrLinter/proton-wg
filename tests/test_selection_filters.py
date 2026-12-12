from proton.vpn.session.servers.types import ServerFeatureEnum as F

from proton_wg.options import Options
from proton_wg.servers.selection import (country_matches, rank_servers, server_extras, server_kind, type_matches)


def test_server_kind_and_extras():
    assert server_kind([]) == "normal"
    assert server_kind([F.P2P]) == "normal"
    assert server_kind([F.TOR]) == "tor"
    assert server_kind([F.SECURE_CORE, F.TOR]) == "secure-core"
    assert server_extras([F.P2P, F.STREAMING, F.TOR]) == ["p2p", "streaming"]


def test_default_type_is_normal_only():
    assert type_matches([], ("normal",))
    assert type_matches([F.P2P], ("normal",))
    assert not type_matches([F.TOR], ("normal",))
    assert not type_matches([F.SECURE_CORE], ("normal",))


def test_type_choices_combine_with_or_and_all_disables_the_filter():
    assert type_matches([F.TOR], ("normal", "tor"))
    assert type_matches([F.SECURE_CORE], ("secure-core",))
    assert type_matches([F.P2P], ("p2p",))
    assert not type_matches([], ("p2p",))
    assert type_matches([F.TOR], ("all",))


class Server:
    def __init__(self, exit_country):
        self.exit_country = exit_country


def test_country_filter_uses_exit_country():
    assert country_matches(Server("NL"), Options(country_codes = ["NL", "SE"]))
    assert not country_matches(Server("US"), Options(country_codes = ["NL", "SE"]))
    assert country_matches(Server("US"), Options())


def test_default_ranking_is_best_score_first_then_ping(make_server):
    a = make_server("A#1", "1.1.1.1", score = 10, ping = 5.0)
    b = make_server("B#1", "2.2.2.2", score = 90, ping = 50.0)
    c = make_server("C#1", "3.3.3.3", score = 90, ping = 20.0)
    assert rank_servers([a, b, c], Options()) == [c, b, a]


def test_ranking_without_ping_falls_back_to_lowest_load(make_server):
    a = make_server("A#1", "1.1.1.1", load = 80)
    b = make_server("B#1", "2.2.2.2", load = 5)
    assert rank_servers([a, b], Options(ping = False)) == [b, a]


def test_lowload_flag_still_wins(make_server):
    a = make_server("A#1", "1.1.1.1", score = 99, load = 80)
    b = make_server("B#1", "2.2.2.2", score = 1, load = 5)
    assert rank_servers([a, b], Options(low_load = True)) == [b, a]
