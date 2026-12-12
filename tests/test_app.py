"""The whole run() flow with a fake sign in and a fake server list."""

import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest

from proton_wg import app
from proton_wg.options import Options
from tests.test_get_servers import logical
from tests.test_provisioning import FakeProton


class FakeAccount(FakeProton):
    def __init__(self, client_config, logicals):
        super().__init__()
        self.client_config = client_config
        self.server_list = SimpleNamespace(logicals = logicals)


@pytest.fixture
def setup(client_config, tmp_path, monkeypatch):
    session = FakeAccount(client_config, [logical(n, "NL", load = n) for n in range(1, 6)])
    state = SimpleNamespace(session = session, logged_out = 0)

    async def fake_login(options):
        return session

    async def fake_logout(sess):
        state.logged_out += 1

    monkeypatch.setattr(app, "login", fake_login)
    monkeypatch.setattr(app, "logout", fake_logout)
    options = Options(dir = str(tmp_path / "configs"), list_path = str(tmp_path / "configs" / ".proton-servers.json"),
                      ping = False, udp_ping = False, cooldown_base = 0.0, no_logout = True)
    return state, options


def test_no_certs_lists_writes_the_hidden_list_and_creates_nothing(setup, capsys):
    state, options = setup
    options.no_certs = True
    assert asyncio.run(app.run(options)) == 0
    assert state.session.created == []
    assert not list(Path(options.dir).glob("*.conf"))
    assert Path(options.list_path).name == ".proton-servers.json" and Path(options.list_path).is_file()
    assert "No certificates or config files were created" in capsys.readouterr().out


def test_normal_run_writes_configs_and_the_list_file_without_any_flag(setup):
    state, options = setup
    assert asyncio.run(app.run(options)) == 0
    assert len(list(Path(options.dir).glob("*.conf"))) == 5
    import json
    document = json.loads(Path(options.list_path).read_text())
    assert document["count"] == 5 and [row["rank"] for row in document["servers"]] == [1, 2, 3, 4, 5]


def test_second_run_adds_nothing(setup):
    state, options = setup
    asyncio.run(app.run(options))
    created = list(state.session.created)
    asyncio.run(app.run(options))
    assert state.session.created == created


def test_a_shared_login_is_never_signed_out(setup):
    state, options = setup
    options.no_logout, options.session_is_shared = False, True
    asyncio.run(app.run(options))
    assert state.logged_out == 0


def test_a_private_session_is_signed_out(setup):
    state, options = setup
    options.no_logout, options.session_is_shared = False, False
    asyncio.run(app.run(options))
    assert state.logged_out == 1


def test_network_failure_during_the_run_is_a_message_not_a_traceback(setup, capsys):
    state, options = setup
    state.session.unreachable = True
    assert asyncio.run(app.run(options)) == 2
    captured = capsys.readouterr()
    assert "could not be reached" in captured.err and "Traceback" not in captured.out + captured.err


def test_filters_that_match_nothing_are_explained(setup, capsys):
    state, options = setup
    options.server_types = ("tor",)
    assert asyncio.run(app.run(options)) == 2
    assert "No tor servers found" in capsys.readouterr().err
