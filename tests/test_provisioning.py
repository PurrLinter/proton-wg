"""A whole generation run against a fake Proton session: reuse, renewal, limits and pruning."""

import asyncio
import base64
import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from proton.session.exceptions import ProtonAPIError, ProtonAPINotReachable

from proton_wg import limits as limits_module
from proton_wg import prune as prune_module
from proton_wg.models import ServerItem
from proton_wg.options import Options
from proton_wg.provisioning import provision_configs
from proton_wg.ui import ui

DAY = 86400


class FakeProton:
    """Just enough of Proton's API: key pairs, certificates (create, list, revoke) and an account limit."""

    def __init__(self, limit = None, tier = 2):
        self.certs = {}
        self.vpn_account = SimpleNamespace(max_tier = tier)
        self.limit = limit
        self.created = []
        self.revoked = []
        self.refuse = False
        self.unreachable = False
        self.can_list = True
        self._serial = 0

    async def async_api_request(self, path, jsondata = None, method = None):
        if (self.unreachable):
            raise ProtonAPINotReachable("Connection error.")
        if (path.endswith("/certificate/key/EC")):
            seed = base64.b64encode(os.urandom(48)).decode()
            return {"PrivateKey": f"-----BEGIN-----\n{seed}\n-----END-----", "PublicKey": f"-----BEGIN-----\n{base64.b64encode(os.urandom(44)).decode()}\n-----END-----"}
        if (path.startswith("/api/vpn/v1/certificate/all")):
            if (not self.can_list):
                raise ProtonAPIError(403, {}, {"Code": 2011, "Error": "not allowed"})
            return {"Code": 1000, "Certificates": list(self.certs.values())}
        if (method == "DELETE"):
            serial = jsondata["SerialNumber"]
            self.revoked.append(serial)
            return {"Code": 1000, "Count": 1 if self.certs.pop(serial, None) else 0}
        if (path == "/api/vpn/v1/certificate"):
            if (self.refuse or (self.limit is not None and len(self.certs) >= self.limit)):
                raise ProtonAPIError(422, {}, {"Code": 2000, "Error": "Too many certificates"})
            self._serial += 1
            serial = f"SERIAL{self._serial}"
            cert = {"SerialNumber": serial, "DeviceName": jsondata["DeviceName"], "ExpirationTime": jsondata["ExpirationTime"],
                    "Features": jsondata["Features"]}
            self.certs[serial] = cert
            self.created.append(serial)
            return dict(cert, Code = 1000)
        raise AssertionError(f"unexpected request {path}")


def servers(*numbers, ranked = False):
    """Servers NL#n. ranked=True gives them their place in the list as rank (like a real run), which the file names then carry."""
    items = [ServerItem(name = f"NL#{n}", device_name = f"NL-{n}", entry_ip = f"10.0.0.{n}", exit_ip = f"10.1.0.{n}",
                       public_key = f"KEY{n}=", load = 10, tier = 2, endpoint_ports = [51820], port_source = "explicit",
                       exit_country = "NL") for n in numbers]
    if (ranked):
        for position, item in enumerate(items, 1):
            item.rank = position
    return items


@pytest.fixture
def opts(tmp_path):
    return Options(dir = str(tmp_path / "configs"), udp_ping = False, ping = False, cooldown_base = 0.0, revoke_base = 0.0, port = 51820)


def run(session, chosen, options):
    return asyncio.run(provision_configs(session, chosen, options, [51820]))


def conf_files(options):
    return sorted(path.name for path in Path(options.dir).glob("*.conf"))


def test_first_run_creates_configs_with_serial_and_expiry(opts):
    session = FakeProton()
    assert run(session, servers(1, 2, 3), opts) == 0
    assert conf_files(opts) == ["NL-1.conf", "NL-2.conf", "NL-3.conf"]
    text = (Path(opts.dir) / "NL-1.conf").read_text()
    assert "# Serial Number = SERIAL1" in text and "# Expires = " in text
    assert len(session.created) == 3


def test_second_run_creates_nothing_new(opts):
    session = FakeProton()
    run(session, servers(1, 2), opts)
    before = (list(session.created), conf_files(opts))
    assert run(session, servers(1, 2), opts) == 0
    assert (session.created, conf_files(opts)) == before


def test_only_the_missing_servers_get_a_certificate(opts):
    session = FakeProton()
    run(session, servers(1, 2), opts)
    run(session, servers(1, 2, 3), opts)
    assert len(session.created) == 3 and conf_files(opts) == ["NL-1.conf", "NL-2.conf", "NL-3.conf"]


def test_certificate_close_to_expiry_is_renewed_in_place(opts):
    session = FakeProton()
    run(session, servers(1, 2), opts)
    old_text = (Path(opts.dir) / "NL-1.conf").read_text()
    session.certs["SERIAL1"]["ExpirationTime"] = time.time() + 2 * DAY  # now inside the 7 day window

    assert run(session, servers(1, 2), opts) == 0
    assert len(session.created) == 3  # only the one renewal
    assert conf_files(opts) == ["NL-1.conf", "NL-2.conf"]  # replaced, no NL-1-2.conf
    new_text = (Path(opts.dir) / "NL-1.conf").read_text()
    assert "SERIAL3" in new_text and new_text != old_text
    assert not list(Path(opts.dir).glob(".*.new"))


def test_renew_threshold_flag_changes_what_is_renewed(opts):
    session = FakeProton()
    run(session, servers(1), opts)
    session.certs["SERIAL1"]["ExpirationTime"] = time.time() + 20 * DAY
    run(session, servers(1), opts)
    assert len(session.created) == 1
    opts.renew_days = 30
    run(session, servers(1), opts)
    assert len(session.created) == 2


def test_valid_certificate_on_account_without_config_is_reused_not_duplicated(opts):
    session = FakeProton()
    run(session, servers(1, 2), opts)
    (Path(opts.dir) / "NL-1.conf").unlink()  # the config is gone from this device, the certificate is not
    run(session, servers(1, 2), opts)
    assert len(session.created) == 2 and conf_files(opts) == ["NL-2.conf"]


def test_force_creates_again(opts):
    session = FakeProton()
    run(session, servers(1), opts)
    opts.force = True
    run(session, servers(1), opts)
    assert len(session.created) == 2


def test_listing_not_allowed_still_works_from_local_files(opts):
    session = FakeProton()
    session.can_list = False
    run(session, servers(1, 2), opts)
    run(session, servers(1, 2), opts)
    assert len(session.created) == 2


# ---- limits ----

def test_exceeding_the_limit_creates_only_what_fits_best_first(opts, capsys):
    session = FakeProton(limit = 2)
    opts.cert_limit = 2
    assert run(session, servers(1, 2, 3), opts) == 0
    assert conf_files(opts) == ["NL-1.conf", "NL-2.conf"]  # the first (best scored) ones
    assert "LIMIT" in capsys.readouterr().out


def test_servers_that_already_have_a_certificate_do_not_count_toward_the_limit(opts):
    session = FakeProton(limit = 3)
    opts.cert_limit = 3
    run(session, servers(1, 2, 3), opts)  # account is now full
    assert run(session, servers(1, 2, 3), opts) == 0  # nothing new needed, so no warning and no failure
    assert len(session.created) == 3


def test_free_and_paid_plans_pick_their_own_limit(opts):
    from proton_wg.certs import cert_limit
    assert cert_limit(FakeProton(tier = 0), opts)[1] == "assumed for free plans"
    assert cert_limit(FakeProton(tier = 2), opts)[1] == "assumed for paid plans"
    opts.cert_limit = 9
    assert cert_limit(FakeProton(), opts) == (9, "--cert-limit")


@pytest.fixture
def terminal(monkeypatch):
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty = lambda: True, fileno = lambda: 0))


def test_user_can_revoke_old_certificates_to_make_room(opts, terminal, monkeypatch):
    session = FakeProton(limit = 3)
    opts.cert_limit = 3
    run(session, servers(1, 2, 3), opts)  # account full with NL-1..3
    asked = []
    monkeypatch.setattr(ui, "choose", lambda question, options, default = 0: (asked.append(options), 0)[1])
    # a new list without those servers: their certificates are orphans and make room
    assert run(session, servers(4, 5), opts) == 0
    assert "Revoke 3 certificate(s)" in asked[0][0]
    assert sorted(session.revoked) == ["SERIAL1", "SERIAL2", "SERIAL3"]
    assert conf_files(opts) == ["NL-4.conf", "NL-5.conf"]


def test_user_can_cancel_at_the_limit_prompt(opts, terminal, monkeypatch):
    session = FakeProton(limit = 1)
    opts.cert_limit = 1
    run(session, servers(1), opts)
    monkeypatch.setattr(ui, "choose", lambda question, options, default = 0: len(options) - 1)
    assert run(session, servers(2), opts) == 5
    assert len(session.created) == 1


def test_choosing_to_continue_without_revoking_revokes_nothing(opts, terminal, monkeypatch):
    session = FakeProton(limit = 1)
    opts.cert_limit = 1
    run(session, servers(1), opts)
    monkeypatch.setattr(ui, "choose", lambda question, options, default = 0: len(options) - 2)
    monkeypatch.setattr(ui, "confirm", lambda question, default = True: False)  # the end-of-run prune question
    run(session, servers(2), opts)
    assert session.revoked == [] and len(session.created) == 1


def test_repeated_refusals_stop_with_a_message_not_a_traceback(opts, capsys):
    session = FakeProton()
    session.refuse = True
    assert run(session, servers(1, 2, 3, 4), opts) == 5
    assert "certificate limit" in capsys.readouterr().out
    assert conf_files(opts) == []


def test_network_failure_is_not_swallowed_as_a_refusal(opts):
    session = FakeProton()
    session.unreachable = True
    with pytest.raises(ProtonAPINotReachable):
        run(session, servers(1), opts)


# ---- pruning ----

def test_prune_revokes_and_deletes_configs_not_in_the_list(opts):
    session = FakeProton()
    run(session, servers(1, 2, 3), opts)
    opts.prune = True
    run(session, servers(1), opts)
    assert conf_files(opts) == ["NL-1.conf"]
    assert sorted(session.revoked) == ["SERIAL2", "SERIAL3"]


def test_prune_asks_in_a_terminal_and_default_is_no(opts, terminal, monkeypatch):
    session = FakeProton()
    run(session, servers(1, 2), opts)
    questions = []
    monkeypatch.setattr(ui, "confirm", lambda question, default = True: (questions.append(default), False)[1])
    run(session, servers(1), opts)
    assert questions == [False] and session.revoked == [] and conf_files(opts) == ["NL-1.conf", "xx-NL-2.conf"]


def test_prune_confirmed_in_terminal_removes_them(opts, terminal, monkeypatch):
    session = FakeProton()
    run(session, servers(1, 2), opts)
    monkeypatch.setattr(ui, "confirm", lambda question, default = True: True)
    run(session, servers(1), opts)
    assert conf_files(opts) == ["NL-1.conf"] and session.revoked == ["SERIAL2"]


def test_without_a_terminal_prune_only_reports(opts, capsys):
    session = FakeProton()
    run(session, servers(1, 2), opts)
    run(session, servers(1), opts)
    assert session.revoked == [] and "Use --prune" in capsys.readouterr().out


def test_no_prune_never_touches_anything(opts):
    session = FakeProton()
    run(session, servers(1, 2), opts)
    opts.prune = False
    run(session, servers(1), opts)
    assert session.revoked == [] and len(conf_files(opts)) == 2


def test_prune_only_touches_configs_made_by_this_tool(opts):
    session = FakeProton()
    run(session, servers(1, 2), opts)
    (Path(opts.dir) / "mine.conf").write_text("[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = K=\nEndpoint = 1.1.1.1:51820\n")
    opts.prune = True
    run(session, servers(1), opts)
    assert "mine.conf" in conf_files(opts)


def test_a_failed_revoke_keeps_the_config_file(opts):
    session = FakeProton()
    run(session, servers(1, 2), opts)
    original = session.async_api_request

    async def failing(path, jsondata = None, method = None):
        if (method == "DELETE"):
            raise ProtonAPIError(403, {}, {"Code": 2011, "Error": "no"})
        return await original(path, jsondata, method)

    session.async_api_request = failing
    opts.prune = True
    run(session, servers(1), opts)
    assert conf_files(opts) == ["NL-1.conf", "xx-NL-2.conf"]  # the revoke failed, so the file is kept (marked as unranked)


# ---- "How do you want to make room?": revoke everything ----

def pick(text):
    """A stand-in for ui.choose that picks the option containing 'text'."""
    return lambda question, options, default = 0: next(index for index, option in enumerate(options) if text in option)


def test_the_room_dialog_offers_to_revoke_all_previous_certificates(opts, terminal, monkeypatch):
    session = FakeProton(limit = 3)
    opts.cert_limit = 3
    run(session, servers(1, 2, 3), opts)
    offered = []
    monkeypatch.setattr(ui, "choose", lambda question, options, default = 0: (offered.append(list(options)), len(options) - 1)[1])
    run(session, servers(4, 5), opts)
    assert any("Revoke ALL 3 previous certificate(s)" in option for option in offered[0])
    assert "Cancel" == offered[0][-1]


def test_revoke_all_clears_the_account_and_creates_the_new_certificates(opts, terminal, monkeypatch):
    session = FakeProton(limit = 3)
    opts.cert_limit = 3
    run(session, servers(1, 2, 3), opts)
    monkeypatch.setattr(ui, "choose", pick("Revoke ALL"))
    monkeypatch.setattr(ui, "confirm", lambda question, default = True: True)
    assert run(session, servers(4, 5), opts) == 0
    assert sorted(session.revoked) == ["SERIAL1", "SERIAL2", "SERIAL3"]
    assert conf_files(opts) == ["NL-4.conf", "NL-5.conf"]  # the old configs are dead and deleted
    assert len(session.certs) == 2


def test_revoke_all_also_reissues_certificates_for_servers_that_were_fine(opts, terminal, monkeypatch):
    session = FakeProton(limit = 3)
    opts.cert_limit = 3
    run(session, servers(1, 2, 3), opts)
    monkeypatch.setattr(ui, "choose", pick("Revoke ALL"))
    monkeypatch.setattr(ui, "confirm", lambda question, default = True: True)
    # 1 and 2 are still wanted and their certificates were valid, but revoking everything revokes those too
    assert run(session, servers(1, 2, 4), opts) == 0
    assert len(session.revoked) == 3 and conf_files(opts) == ["NL-1.conf", "NL-2.conf", "NL-4.conf"]
    assert all(serial not in ("SERIAL1", "SERIAL2", "SERIAL3") for serial in session.certs)


def test_revoke_all_needs_a_second_confirmation_that_defaults_to_no(opts, terminal, monkeypatch):
    session = FakeProton(limit = 1)
    opts.cert_limit = 1
    run(session, servers(1), opts)
    choices = iter(["Revoke ALL", "Cancel"])
    asked = []
    monkeypatch.setattr(ui, "choose", lambda question, options, default = 0: next(i for i, o in enumerate(options) if next_text[0] in o))
    next_text = [next(choices)]

    def confirm(question, default = True):
        asked.append((question, default))
        next_text[0] = "Cancel"  # after saying no the menu comes back: choose cancel this time
        return False

    monkeypatch.setattr(ui, "confirm", confirm)
    assert run(session, servers(2), opts) == 5
    assert asked and "Really revoke all 1 certificate" in asked[0][0] and asked[0][1] is False
    assert session.revoked == [] and len(session.certs) == 1


def test_revoke_all_is_not_offered_without_a_terminal(opts, monkeypatch):
    session = FakeProton(limit = 1)
    opts.cert_limit = 1
    run(session, servers(1), opts)
    monkeypatch.setattr(ui, "choose", lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not ask")))
    run(session, servers(2), opts)
    assert session.revoked == []
