"""Rank numbers in config file names (03-NL-55.conf) and keeping them current."""

import time
from pathlib import Path

import pytest

from proton_wg.configs.ranks import new_stem, rename_for_ranks
from proton_wg.configs.writer import LocalConfig, read_local_configs
from proton_wg.servers.naming import config_stem, rank_label
from tests.test_provisioning import DAY, FakeProton, conf_files, opts, run, servers  # noqa: F401


def test_rank_label_has_at_least_two_digits():
    assert [rank_label(n) for n in (1, 9, 10, 99, 100)] == ["01", "09", "10", "99", "100"]


def test_config_stem_puts_the_rank_before_the_country(make_server):
    assert config_stem(make_server(rank = 3)) == "03-NL-55"
    assert config_stem(make_server()) == "NL-55"  # no rank known (ie an old job)


def test_new_files_carry_the_rank_and_the_device_name_stays_plain(opts):
    session = FakeProton()
    run(session, servers(1, 2, 3, ranked = True), opts)
    assert conf_files(opts) == ["01-NL-1.conf", "02-NL-2.conf", "03-NL-3.conf"]
    assert "# Key for NL-1\n" in (Path(opts.dir) / "01-NL-1.conf").read_text()
    assert [cert["DeviceName"] for cert in session.certs.values()] == ["NL-1", "NL-2", "NL-3"]  # Proton sees no rank


def test_second_run_renames_existing_configs_to_the_new_ranks_without_new_certificates(opts):
    session = FakeProton()
    run(session, servers(1, 2, 3, ranked = True), opts)
    contents = {name: (Path(opts.dir) / name).read_text() for name in conf_files(opts)}
    created = list(session.created)

    # the scoring changed: 3 is now the best, then 1, then 2
    reordered = servers(3, 1, 2, ranked = True)
    assert run(session, reordered, opts) == 0

    assert session.created == created  # nothing new was issued
    assert conf_files(opts) == ["01-NL-3.conf", "02-NL-1.conf", "03-NL-2.conf"]
    assert (Path(opts.dir) / "01-NL-3.conf").read_text() == contents["03-NL-3.conf"]
    assert (Path(opts.dir) / "02-NL-1.conf").read_text() == contents["01-NL-1.conf"]
    assert (Path(opts.dir) / "03-NL-2.conf").read_text() == contents["02-NL-2.conf"]
    assert not list(Path(opts.dir).glob(".*.rank"))


def test_two_servers_swapping_ranks_do_not_overwrite_each_other(opts):
    session = FakeProton()
    run(session, servers(1, 2, ranked = True), opts)
    before = {name: (Path(opts.dir) / name).read_text() for name in conf_files(opts)}
    run(session, servers(2, 1, ranked = True), opts)
    assert (Path(opts.dir) / "01-NL-2.conf").read_text() == before["02-NL-2.conf"]
    assert (Path(opts.dir) / "02-NL-1.conf").read_text() == before["01-NL-1.conf"]


def test_old_configs_without_a_rank_get_one(opts):
    session = FakeProton()
    run(session, servers(1, 2), opts)  # unranked, like files from before this feature
    assert conf_files(opts) == ["NL-1.conf", "NL-2.conf"]
    run(session, servers(2, 1, ranked = True), opts)
    assert conf_files(opts) == ["01-NL-2.conf", "02-NL-1.conf"] and len(session.created) == 2


def test_a_config_that_left_the_list_is_marked_xx_instead_of_a_rank(opts):
    session = FakeProton()
    run(session, servers(1, 2, 3, ranked = True), opts)
    opts.prune = False
    run(session, servers(3, 1, ranked = True), opts)
    assert conf_files(opts) == ["01-NL-3.conf", "02-NL-1.conf", "xx-NL-2.conf"]  # NL-2 is not in the list any more
    assert "# Serial Number = SERIAL2" in (Path(opts.dir) / "xx-NL-2.conf").read_text()  # same file, only renamed
    assert len(session.created) == 3 and session.revoked == []


def test_marking_is_stable_when_nothing_changes(opts):
    session = FakeProton()
    run(session, servers(1, 2, ranked = True), opts)
    opts.prune = False
    run(session, servers(1, ranked = True), opts)
    run(session, servers(1, ranked = True), opts)
    assert conf_files(opts) == ["01-NL-1.conf", "xx-NL-2.conf"]


def test_a_config_that_comes_back_into_the_list_gets_a_rank_again(opts):
    session = FakeProton()
    run(session, servers(1, 2, ranked = True), opts)
    opts.prune = False
    run(session, servers(1, ranked = True), opts)
    assert "xx-NL-2.conf" in conf_files(opts)
    run(session, servers(2, 1, ranked = True), opts)
    assert conf_files(opts) == ["01-NL-2.conf", "02-NL-1.conf"] and len(session.created) == 2


def test_unranked_configs_with_the_same_name_do_not_collide(opts):
    from proton_wg.configs.ranks import mark_out_of_ranking
    session = FakeProton()
    run(session, servers(1, ranked = True), opts)
    opts.force = True
    run(session, servers(1, ranked = True), opts)  # a second certificate for the same server: 01-NL-1-2.conf
    opts.force = False
    local = read_local_configs(Path(opts.dir))
    assert len(local) == 2
    assert mark_out_of_ranking([], local) == 2
    assert conf_files(opts) == ["xx-NL-1-2.conf", "xx-NL-1.conf"]


def test_prune_still_finds_and_removes_configs_marked_xx(opts):
    session = FakeProton()
    run(session, servers(1, 2, ranked = True), opts)
    opts.prune = False
    run(session, servers(1, ranked = True), opts)
    assert "xx-NL-2.conf" in conf_files(opts)
    opts.prune = True
    run(session, servers(1, ranked = True), opts)
    assert conf_files(opts) == ["01-NL-1.conf"] and session.revoked == ["SERIAL2"]


def test_without_any_servers_nothing_is_marked(opts):
    from proton_wg.configs.ranks import mark_out_of_ranking
    session = FakeProton()
    run(session, servers(1, ranked = True), opts)
    # an empty list (ie the network was down) must never turn every config into "not ranked" through provisioning
    assert run(session, [], opts) == 0
    assert conf_files(opts) == ["01-NL-1.conf"]


def test_rank_grows_to_three_digits(opts):
    session = FakeProton()
    chosen = servers(1, ranked = True)
    chosen[0].rank = 100
    run(session, chosen, opts)
    assert conf_files(opts) == ["100-NL-1.conf"]


def test_port_files_keep_their_suffix_when_renamed(opts):
    session = FakeProton()
    opts.port_files = True
    run(session, servers(1, 2, ranked = True), opts)
    assert conf_files(opts) == ["01-NL-1-51820.conf", "02-NL-2-51820.conf"]
    run(session, servers(2, 1, ranked = True), opts)
    assert conf_files(opts) == ["01-NL-2-51820.conf", "02-NL-1-51820.conf"]


def test_renewal_writes_the_new_rank_name_and_removes_the_old_file(opts):
    session = FakeProton()
    run(session, servers(1, 2, ranked = True), opts)
    session.certs["SERIAL2"]["ExpirationTime"] = time.time() + 2 * DAY
    run(session, servers(2, 1, ranked = True), opts)  # NL-2 is now rank 1 and its certificate is expiring
    assert conf_files(opts) == ["01-NL-2.conf", "02-NL-1.conf"]
    assert "SERIAL3" in (Path(opts.dir) / "01-NL-2.conf").read_text()


def test_a_rename_never_overwrites_a_file_that_is_something_else(opts, capsys):
    session = FakeProton()
    run(session, servers(1, ranked = True), opts)
    (Path(opts.dir) / "02-NL-1.conf").write_text("a file the user made")  # not generated by this tool, in the way
    run(session, servers(2, 1, ranked = True), opts)
    assert (Path(opts.dir) / "02-NL-1.conf").read_text() == "a file the user made"
    assert "01-NL-1.conf" in conf_files(opts)
    assert "not renaming" in capsys.readouterr().out


def test_new_stem_only_touches_names_this_tool_made(tmp_path):
    def config(name, device = "NL-1"):
        return LocalConfig(tmp_path / f"{name}.conf", "S", "K=", device)
    assert new_stem(config("NL-1"), 4) == "04-NL-1"
    assert new_stem(config("01-NL-1"), 4) == "04-NL-1"
    assert new_stem(config("007-NL-1-443"), 4) == "04-NL-1-443"
    assert new_stem(config("01-NL-1-2"), 4) == "04-NL-1-2"
    assert new_stem(config("my-own-name"), 4) is None
    assert new_stem(config("work-NL-1"), 4) is None  # something in front that is not a rank
    assert new_stem(config("01-NL-1", device = ""), 4) is None
    assert new_stem(config("03-NL-1"), None) == "xx-NL-1"
    assert new_stem(config("xx-NL-1"), 2) == "02-NL-1"
    assert new_stem(config("xx-NL-1"), None) == "xx-NL-1"


def test_rename_for_ranks_returns_how_many(tmp_path, make_server):
    from proton_wg.configs.writer import write_new_config_file
    text = "[Interface]\n# Key for NL-55\n# Serial Number = S1\n[Peer]\nPublicKey = SERVERPUBKEY=\nEndpoint = 1.2.3.4:51820\n"
    write_new_config_file(tmp_path, "NL-55", text)
    assert rename_for_ranks([make_server(rank = 2)], read_local_configs(tmp_path)) == 1
    assert [p.name for p in tmp_path.glob("*.conf")] == ["02-NL-55.conf"]
    assert rename_for_ranks([make_server(rank = 2)], read_local_configs(tmp_path)) == 0


# ---- replacing certificates whose config is lost ----

def test_default_leaves_a_lost_certificate_alone(opts):
    session = FakeProton()
    run(session, servers(1, ranked = True), opts)
    (Path(opts.dir) / "01-NL-1.conf").unlink()
    run(session, servers(1, ranked = True), opts)
    assert session.revoked == [] and len(session.created) == 1 and conf_files(opts) == []


def test_replace_lost_revokes_the_old_certificate_and_issues_a_new_one(opts):
    session = FakeProton()
    run(session, servers(1, 2, ranked = True), opts)
    (Path(opts.dir) / "01-NL-1.conf").unlink()
    opts.replace_lost = True
    assert run(session, servers(1, 2, ranked = True), opts) == 0
    assert session.revoked == ["SERIAL1"]
    assert conf_files(opts) == ["01-NL-1.conf", "02-NL-2.conf"]
    assert "SERIAL3" in (Path(opts.dir) / "01-NL-1.conf").read_text()
    assert len(session.certs) == 2  # replaced, not added


def test_replace_lost_works_on_a_full_account_because_it_takes_the_old_ones_place(opts):
    session = FakeProton(limit = 3)
    opts.cert_limit = 3
    run(session, servers(1, 2, 3, ranked = True), opts)
    for path in Path(opts.dir).glob("*.conf"):
        path.unlink()  # every config is gone, the account is full
    opts.replace_lost = True
    assert run(session, servers(1, 2, 3, ranked = True), opts) == 0
    assert sorted(session.revoked) == ["SERIAL1", "SERIAL2", "SERIAL3"] and len(conf_files(opts)) == 3 and len(session.certs) == 3


def test_replace_lost_only_touches_certificates_of_the_wanted_servers(opts):
    session = FakeProton()
    run(session, servers(1, 2, ranked = True), opts)
    for path in Path(opts.dir).glob("*.conf"):
        path.unlink()
    opts.replace_lost = True
    run(session, servers(1, ranked = True), opts)
    assert session.revoked == ["SERIAL1"] and "SERIAL2" in session.certs


def test_replace_lost_asks_in_a_terminal_and_no_keeps_the_old_certificate(opts, monkeypatch):
    import sys
    from types import SimpleNamespace
    from proton_wg.ui import ui
    session = FakeProton()
    run(session, servers(1, ranked = True), opts)
    (Path(opts.dir) / "01-NL-1.conf").unlink()
    opts.replace_lost = True
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty = lambda: True, fileno = lambda: 0))
    asked = []
    monkeypatch.setattr(ui, "confirm", lambda question, default = True: (asked.append(default), False)[1])
    run(session, servers(1, ranked = True), opts)
    assert asked == [False] and session.revoked == [] and len(session.created) == 1


# ---- the free suffix is a single letter ----

def test_free_server_device_names_end_in_a_single_letter():
    from proton_wg.servers.naming import make_device_name
    assert make_device_name("NL-FREE#55", free = True) == "NL-55-F"
    assert len(config_stem(type("S", (), {"rank": 12, "device_name": make_device_name("NL-FREE#55", free = True)})())) == len("12-NL-55-F")
