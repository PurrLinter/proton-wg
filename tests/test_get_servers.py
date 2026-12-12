"""Server selection against a fake Proton server list: country, type, default limit and ordering."""

import asyncio
from types import SimpleNamespace

import pytest
from proton.vpn.session.servers.types import ServerFeatureEnum as F

from proton_wg.errors import UserError
from proton_wg.servers.selection import ServerPolicy, get_servers

POLICY = ServerPolicy(max_tier = 2, free_only = False)


def logical(number, country = "NL", features = (), load = 10, entry_country = None):
    return SimpleNamespace(name = f"{country}#{number}", load = load, tier = 2, enabled = True,
                           entry_country = entry_country or country, exit_country = country, features = list(features),
                           physical_servers = [SimpleNamespace(entry_ip = f"10.{ord(country[0])}.0.{number}", exit_ip = "5.5.5.5",
                                                               x25519_pk = f"KEY{country}{number}=")])


@pytest.fixture
def session(client_config):
    logicals = ([logical(n, "NL", load = n) for n in range(1, 21)]
                + [logical(n, "SE", load = n) for n in range(1, 4)]
                + [logical(1, "CH", features = [F.TOR]), logical(2, "IS", features = [F.SECURE_CORE], entry_country = "CH")]
                + [logical(30, "US", features = [F.P2P])])
    return SimpleNamespace(client_config = client_config, server_list = SimpleNamespace(logicals = logicals))


def select(session, options):
    options.ping = False  # no network in tests: servers are then ranked by load
    return asyncio.run(get_servers(session, options, POLICY))


def test_default_selection_is_normal_servers_best_15(session, options, capsys):
    servers = select(session, options)
    assert len(servers) == 15
    assert all(server.kind == "normal" for server in servers)
    assert [server.load for server in servers] == sorted(server.load for server in servers)  # best (lowest load) first
    text = capsys.readouterr().out
    assert "best 15 of 24" in text and "rate limits" in text and "-i all" in text


def test_limit_notice_is_not_shown_when_the_user_chose_a_limit(session, options, capsys):
    options.limit, options.limit_is_default = 5, False
    assert len(select(session, options)) == 5
    assert "default limit" not in capsys.readouterr().out


def test_no_limit(session, options):
    options.limit = -1
    assert len(select(session, options)) == 24  # 20 NL + 3 SE + 1 US(p2p, still normal)


def test_country_filter_only_keeps_those_countries(session, options):
    options.country_codes = ["SE"]
    assert {server.exit_country for server in select(session, options)} == {"SE"}
    options.country_codes = ["SE", "US"]
    assert {server.exit_country for server in select(session, options)} == {"SE", "US"}


def test_unknown_country_is_a_plain_error_listing_what_exists(session, options):
    options.country_codes = ["ZZ"]
    with pytest.raises(UserError) as exc:
        select(session, options)
    assert "ZZ" in exc.value.message and "NL" in exc.value.hint


def test_partly_unknown_countries_warn_but_continue(session, options, capsys):
    options.country_codes = ["SE", "ZZ"]
    assert {server.exit_country for server in select(session, options)} == {"SE"}
    assert "Proton has no servers in ZZ" in capsys.readouterr().out


def test_type_filter(session, options):
    options.limit = -1
    options.server_types = ("tor",)
    assert [s.kind for s in select(session, options)] == ["tor"]
    options.server_types = ("secure-core",)
    (server,) = select(session, options)
    assert server.kind == "secure-core" and server.entry_country == "CH" and server.exit_country == "IS"
    options.server_types = ("tor", "secure-core")
    assert len(select(session, options)) == 2
    options.server_types = ("all",)
    assert len(select(session, options)) == 26


def test_country_and_type_combine(session, options):
    options.country_codes, options.server_types = ["CH"], ("tor",)
    assert [server.name for server in select(session, options)] == ["CH#1"]
    # CH only has a Tor server, so asking for normal servers there leaves nothing
    options.server_types = ("normal",)
    with pytest.raises(UserError) as exc:
        select(session, options)
    assert "normal servers in CH" in exc.value.message


def test_servers_get_their_rank_in_the_scored_list(session, options):
    servers = select(session, options)
    assert [server.rank for server in servers] == list(range(1, 16))
    assert servers[0].load <= servers[-1].load


def test_random_keeps_the_rank_from_the_scored_list(session, options):
    options.random = 3
    servers = select(session, options)
    assert len(servers) == 3 and all(1 <= server.rank <= 15 for server in servers)


# ---- an empty result is explained, including when the plan is the reason ----

def tiered(session, free_countries = ("NL",)):
    """The same list, but only the servers in free_countries are free (tier 0); the rest need a paid plan."""
    for server in session.server_list.logicals:
        server.tier = 0 if (server.exit_country in free_countries and not server.features) else 2
    return session


def select_as(session, options, max_tier, free_only = False):
    options.ping = False
    return asyncio.run(get_servers(session, options, ServerPolicy(max_tier = max_tier, free_only = free_only)))


def test_free_plan_asking_for_tor_is_told_the_plan_is_the_reason(session, options):
    tiered(session)
    options.server_types = ("tor",)
    with pytest.raises(UserError) as exc:
        select_as(session, options, max_tier = 0, free_only = True)
    assert "Free plan cannot use tor servers" in exc.value.message
    assert "paid plans" in exc.value.message
    assert "NL" in exc.value.hint  # the free countries are listed


def test_free_plan_asking_for_a_paid_country_is_told_so(session, options):
    tiered(session)
    options.country_codes = ["SE"]
    with pytest.raises(UserError) as exc:
        select_as(session, options, max_tier = 0, free_only = True)
    assert "Free plan cannot use normal servers in SE" in exc.value.message


def test_free_only_on_a_paid_account_points_at_servers_all(session, options):
    tiered(session)
    options.server_types = ("secure-core",)
    with pytest.raises(UserError) as exc:
        select_as(session, options, max_tier = 2, free_only = True)
    assert "No FREE servers" in exc.value.message and "--servers all" in exc.value.hint


def test_free_plan_still_works_for_what_it_may_use(session, options):
    tiered(session)
    options.country_codes = ["NL"]
    assert {server.exit_country for server in select_as(session, options, max_tier = 0, free_only = True)} == {"NL"}


def test_partly_paid_countries_warn_that_the_plan_cannot_use_them(session, options, capsys):
    tiered(session)
    options.country_codes = ["NL", "SE"]
    select_as(session, options, max_tier = 0, free_only = True)
    assert "SE has servers, but none that your plan can use" in capsys.readouterr().out


def test_a_load_threshold_that_excludes_everything_is_named(session, options):
    options.threshold = 0
    with pytest.raises(UserError) as exc:
        select(session, options)
    assert "load of 0%" in exc.value.message and "--threshold" in exc.value.hint
