import time

from proton_wg.certs import AccountCert, CertPlan, expiry_status, find_orphans, plan_certs
from proton_wg.configs.writer import LocalConfig
from proton_wg.options import Options

NOW = 1_800_000_000.0
DAY = 86400


def local(tmp_path, name, serial, ip = "1.2.3.4", key = "SERVERPUBKEY=", expires = None):
    return LocalConfig(tmp_path / f"{name}.conf", serial, key, name, {ip: {443}}, expires, mtime = NOW)


def test_expiry_status_uses_the_renew_threshold():
    assert expiry_status(NOW + 30 * DAY, NOW, 7) == "valid"
    assert expiry_status(NOW + 6 * DAY, NOW, 7) == "expiring"
    assert expiry_status(NOW + 8 * DAY, NOW, 7) == "valid"
    assert expiry_status(NOW + 8 * DAY, NOW, 14) == "expiring"
    assert expiry_status(NOW - 1, NOW, 7) == "expired"


def test_valid_config_is_covered_and_creates_nothing(tmp_path, make_server):
    server = make_server()
    plan = plan_certs([server], [local(tmp_path, "NL-55", "S1", expires = NOW + 100 * DAY)], [AccountCert("S1", "NL-55", NOW + 100 * DAY)], Options(), NOW)
    assert plan.covered and not plan.new and not plan.renew and plan.to_create() == 0


def test_config_expiring_within_the_threshold_is_renewed_in_place(tmp_path, make_server):
    server = make_server()
    config = local(tmp_path, "NL-55", "S1", expires = NOW + 3 * DAY)
    plan = plan_certs([server], [config], [AccountCert("S1", "NL-55", NOW + 3 * DAY)], Options(), NOW)
    assert plan.renew == [server] and server.replace_paths == [str(config.path)]


def test_renew_threshold_is_configurable(tmp_path, make_server):
    config = local(tmp_path, "NL-55", "S1", expires = NOW + 20 * DAY)
    assert plan_certs([make_server()], [config], None, Options(renew_days = 7), NOW).covered
    assert plan_certs([make_server()], [config], None, Options(renew_days = 30), NOW).renew


def test_account_expiry_wins_over_the_file(tmp_path, make_server):
    config = local(tmp_path, "NL-55", "S1", expires = NOW + 300 * DAY)
    plan = plan_certs([make_server()], [config], [AccountCert("S1", "NL-55", NOW + DAY)], Options(), NOW)
    assert plan.renew


def test_old_config_without_expiry_is_estimated_from_its_age(tmp_path, make_server):
    config = local(tmp_path, "NL-55", "S1")
    config.mtime = NOW - 364.5 * DAY  # made with the default 365 day lifetime, so about 12 hours are left
    assert plan_certs([make_server()], [config], None, Options(), NOW).renew


def test_server_without_any_certificate_is_new(make_server):
    plan = plan_certs([make_server()], [], [], Options(), NOW)
    assert plan.new and plan.to_create() == 1


def test_valid_certificate_on_account_without_config_is_not_duplicated(make_server):
    server = make_server()
    plan = plan_certs([server], [], [AccountCert("OTHER", "NL-55", NOW + 100 * DAY)], Options(), NOW)
    assert plan.foreign == [(server, plan.foreign[0][1])] and plan.to_create() == 0


def test_account_certificate_matched_by_peer_when_proton_lists_it(make_server):
    server = make_server()
    cert = AccountCert("OTHER", "some other name", NOW + 100 * DAY, peer = ("1.2.3.4", "SERVERPUBKEY="))
    assert plan_certs([server], [], [cert], Options(), NOW).foreign


def test_expiring_account_certificate_without_config_gets_a_new_one(make_server):
    plan = plan_certs([make_server()], [], [AccountCert("OTHER", "NL-55", NOW + 2 * DAY)], Options(), NOW)
    assert plan.new and not plan.foreign


def test_certificate_already_tied_to_a_local_config_is_not_a_foreign_match(tmp_path, make_server):
    # the local config is for another server of the same device name: its certificate must not hide this server
    other = local(tmp_path, "NL-55", "S1", ip = "9.9.9.9", expires = NOW + 100 * DAY)
    plan = plan_certs([make_server()], [other], [AccountCert("S1", "NL-55", NOW + 100 * DAY)], Options(), NOW)
    assert plan.new


def test_force_creates_everything_new(tmp_path, make_server):
    config = local(tmp_path, "NL-55", "S1", expires = NOW + 100 * DAY)
    plan = plan_certs([make_server()], [config], [AccountCert("S1", "NL-55", NOW + 100 * DAY)], Options(force = True), NOW)
    assert plan.new and not plan.covered


def test_session_mode_never_renews(tmp_path, make_server):
    config = local(tmp_path, "NL-55", "S1", expires = NOW + DAY)
    assert plan_certs([make_server()], [config], None, Options(session = True), NOW).covered


def test_orphans_are_configs_whose_server_is_not_in_the_list(tmp_path, make_server):
    keep = local(tmp_path, "NL-55", "S1")
    drop = local(tmp_path, "SE-9", "S2", ip = "7.7.7.7", key = "OTHERKEY=")
    assert find_orphans([keep, drop], [make_server()]) == [drop]
    assert find_orphans([keep, drop], []) == [keep, drop]
