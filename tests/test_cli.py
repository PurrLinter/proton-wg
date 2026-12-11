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
    assert options.list_only is True
    assert options.dir == "out"
    assert options.prefix == "x-"
    assert options.port_files is True
    assert options.ping is False
    assert options.entry_country_codes == ["NL", "SE"]
    assert options.limit == 5


def test_list_path_defaults_inside_dir_and_can_be_overridden():
    assert parse_args(["-d", "out"]).list_path.replace("\\", "/") == "out/proton-servers.txt"
    assert parse_args(["--listfile", "my.txt"]).list_path == "my.txt"


@pytest.mark.parametrize("flag", ["--lowping", "--bestscore", "--reping"])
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
