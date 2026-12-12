import dataclasses

import pytest

from proton_wg.cli import parse_args
from proton_wg.options import Options


def test_cli_defaults_match_options_defaults():
    """Options documents that its defaults match cli.py: this is the test that checks it."""
    parsed = parse_args([])
    default = Options()
    # these are intentionally different from a bare Options(): derived while parsing
    derived = {"no_logout", "username", "password"}
    for field in dataclasses.fields(Options):
        if (field.name in derived):
            continue
        assert getattr(parsed, field.name) == getattr(default, field.name), field.name


def test_remember_keeps_login_by_default():
    assert parse_args([]).no_logout is True


def test_no_remember_logs_out():
    assert parse_args(["--no-remember"]).no_logout is False


def test_session_implies_no_logout():
    assert parse_args(["--no-remember", "--session"]).no_logout is True


def test_flags_are_mapped_to_option_fields():
    options = parse_args(["-l", "-d", "out", "-r", "x-", "--portfiles", "--udpping", "--no-ping", "-e", "NL", "-e", "SE", "-i", "5"])
    assert options.no_certs is True
    assert options.dir == "out"
    assert options.prefix == "x-"
    assert options.port_files is True
    assert options.ping is False
    assert options.entry_country_codes == ["NL", "SE"]
    assert options.limit == 5


def test_list_path_is_a_hidden_json_file_inside_dir_and_can_be_overridden():
    assert parse_args(["-d", "out"]).list_path.replace("\\", "/") == "out/.proton-servers.json"
    assert parse_args([]).list_path.replace("\\", "/") == "configs/.proton-servers.json"
    assert parse_args(["--list-file", "my.json"]).list_path == "my.json"


@pytest.mark.parametrize("flag", ["--lowping", "--bestscore"])
def test_sort_flags_imply_ping(flag):
    assert parse_args(["--no-ping", flag]).ping is True


def test_accelerator_flag_disables_accelerator():
    assert parse_args([]).accelerator is True
    assert parse_args(["-c"]).accelerator is False


def test_cooldown_numbers_are_converted_to_seconds():
    options = parse_args(["--cooldown", "2"])
    assert options.cooldown_base == 120
    assert options.revoke_base == 20  # one sixth


def test_revoke_cooldown_override():
    assert parse_args(["--revokecooldown", "7"]).revoke_base == 7


def test_features_are_parsed():
    assert len(parse_args(["-f", "p2p", "-f", "Tor"]).features) == 2


@pytest.mark.parametrize("argv", [
    ["--cooldown", "abc"],
    ["--cooldown", "-1"],
    ["--revokecooldown", "-1"],
    ["--pingtimeout", "0"],
    ["--endpointports", "99999"],
    ["--pingport", "x"],
    ["-f", "nonsense"],
    ["--servers", "some"],
])
def test_invalid_arguments_exit_with_usage_error(argv, capsys):
    with pytest.raises(SystemExit) as exc:
        parse_args(argv)
    assert exc.value.code == 2


# ---- defaults, filters, saved settings ----

def test_default_limit_is_15_and_marked_as_default():
    options = parse_args([])
    assert options.limit == 15 and options.limit_is_default is True


def test_explicit_limit_is_not_default_and_minus_one_means_all():
    assert parse_args(["-i", "40"]).limit_is_default is False
    assert parse_args(["-i", "all"]).limit == -1
    assert parse_args(["--limit=-1"]).limit == -1


def test_dir_defaults_to_configs_folder():
    assert parse_args([]).dir == "configs"


def test_country_flag_takes_several_codes_and_normalises():
    assert parse_args(["--country", "nl", "se"]).country_codes == ["NL", "SE"]
    assert parse_args(["-C", "nl,se", "us"]).country_codes == ["NL", "SE", "US"]
    assert parse_args([]).country_codes is None


@pytest.mark.parametrize("bad", ["nld", "n", "1a", "n!"])
def test_country_flag_rejects_non_two_letter_codes(bad):
    with pytest.raises(SystemExit):
        parse_args(["--country", bad])


def test_type_flag():
    assert parse_args([]).server_types == ("normal",)
    assert parse_args(["--type", "tor", "secure-core"]).server_types == ("tor", "secure-core")
    assert parse_args(["-T", "all"]).server_types == ("all",)
    with pytest.raises(SystemExit):
        parse_args(["--type", "bogus"])


def test_old_list_flag_is_now_no_certs_and_old_extras_are_gone():
    assert parse_args(["--no-certs"]).no_certs is True
    for gone in ("--list", "--ignorelist", "--reping"):
        with pytest.raises(SystemExit):
            parse_args([gone])


def test_renew_days_default_and_validation():
    assert parse_args([]).renew_days == 7
    assert parse_args(["--renew-days", "30"]).renew_days == 30
    with pytest.raises(SystemExit):
        parse_args(["--renew-days", "-1"])


def test_saved_prefs_fill_in_features_and_flags_override_them():
    from proton_wg.prefs import Prefs
    prefs = Prefs(netshield = 2, moderate_nat = True, port_forwarding = True, safe_mode = True, accelerator = False)
    options = parse_args([], prefs)
    assert (options.netshield_level, options.moderate_nat, options.port_forwarding, options.safe_mode, options.accelerator) == (2, True, True, True, False)
    assert parse_args(["-s", "0"], prefs).netshield_level == 0


def test_netshield_is_an_int():
    assert parse_args(["-s", "1"]).netshield_level == 1
    with pytest.raises(SystemExit):
        parse_args(["-s", "5"])


def test_proxy_comes_from_environment_only_when_declared(monkeypatch):
    assert parse_args([]).proxy is None
    monkeypatch.setenv("HTTPS_PROXY", "http://sys:3128")
    options = parse_args([])
    assert options.proxy == "http://sys:3128" and "HTTPS_PROXY" in options.proxy_source


def test_proxy_priority_flag_saved_environment(monkeypatch):
    from proton_wg.prefs import Prefs
    monkeypatch.setenv("HTTPS_PROXY", "http://sys:3128")
    assert parse_args([], Prefs(proxy = "http://saved:1")).proxy == "http://saved:1"
    assert parse_args(["-y", "http://flag:1"], Prefs(proxy = "http://saved:1")).proxy == "http://flag:1"


def test_bad_proxy_flag_is_a_usage_error():
    with pytest.raises(SystemExit):
        parse_args(["--proxy", "socks5://x:1"])


# ---- every saved setting: flag > saved > default ----

def saved(**kwargs):
    from proton_wg.prefs import Prefs
    return Prefs(**kwargs)


def test_saved_settings_fill_in_when_no_flag_is_given():
    options = parse_args([], saved(limit = 40, server_types = "tor", countries = "NL SE", threshold = 60, dir = "out", prefix = "x-",
                                   port_files = True, renew_days = 21, replace_lost = True, cert_limit = 30, ping = False,
                                   udp_ping = False, remember = False, prune = "always"))
    assert (options.limit, options.limit_is_default) == (40, False)
    assert options.server_types == ("tor",) and options.country_codes == ["NL", "SE"] and options.threshold == 60
    assert (options.dir, options.prefix, options.port_files, options.renew_days) == ("out", "x-", True, 21)
    assert (options.replace_lost, options.cert_limit, options.ping, options.udp_ping, options.remember, options.prune) == (True, 30, False, False, False, True)
    assert options.list_path.replace("\\", "/") == "out/.proton-servers.json"


def test_flags_override_saved_settings():
    prefs = saved(limit = 40, server_types = "tor", countries = "NL", threshold = 60, dir = "out", port_files = True, renew_days = 21,
                  replace_lost = True, ping = False, remember = False, prune = "never")
    options = parse_args(["-i", "5", "-T", "normal", "-C", "SE", "-j", "90", "-d", "other", "--no-portfiles", "--renew-days", "2",
                          "--no-replace-lost", "--ping", "--remember", "--prune"], prefs)
    assert options.limit == 5 and options.server_types == ("normal",) and options.country_codes == ["SE"] and options.threshold == 90
    assert options.dir == "other" and options.port_files is False and options.renew_days == 2
    assert options.replace_lost is False and options.ping is True and options.remember is True and options.prune is True


def test_saved_prune_modes():
    assert parse_args([], saved(prune = "ask")).prune is None
    assert parse_args([], saved(prune = "never")).prune is False
    assert parse_args(["--prune"], saved(prune = "never")).prune is True


def test_a_saved_limit_equal_to_the_default_still_counts_as_the_default():
    assert parse_args([], saved(limit = 15)).limit_is_default is True
    assert parse_args(["-i", "15"], saved()).limit_is_default is False


def test_saved_all_limit():
    assert parse_args([], saved(limit = -1)).limit == -1


def test_hand_edited_nonsense_in_saved_countries_or_types_does_not_stop_a_run(capsys):
    options = parse_args([], saved(countries = "nld", server_types = "bogus"))
    assert options.country_codes is None and options.server_types == ("normal",)
    out = capsys.readouterr().out
    assert "saved countries" in out and "saved server type" in out


def test_auto_cert_limit_is_none():
    assert parse_args([], saved(cert_limit = 0)).cert_limit is None
    assert parse_args(["--cert-limit", "9"], saved(cert_limit = 30)).cert_limit == 9


def test_countries_may_be_separated_by_spaces_commas_or_both():
    assert parse_args(["-C", "nl se"]).country_codes == ["NL", "SE"]
    assert parse_args(["-C", "nl, se;us"]).country_codes == ["NL", "SE", "US"]
