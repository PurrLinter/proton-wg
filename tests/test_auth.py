import asyncio

import pytest
from proton.session.exceptions import ProtonAPIAuthenticationNeeded, ProtonAPINotReachable

from proton_wg.auth import session as auth
from proton_wg.options import Options


class Saved:
    """A stored session whose check against Proton behaves as told."""
    authenticated = True
    needs_twofa = False

    def __init__(self, error = None):
        self.error = error

    async def fetch_session_data(self):
        if (self.error):
            raise self.error


def test_working_saved_login_is_used():
    saved = Saved()
    assert asyncio.run(auth.check_saved_session(saved)) is saved


def test_revoked_saved_login_falls_back_to_signing_in():
    assert asyncio.run(auth.check_saved_session(Saved(ProtonAPIAuthenticationNeeded(401, {}, {"Code": 1, "Error": "x"})))) is None


def test_network_problem_is_not_mistaken_for_a_bad_login():
    """A dead proxy must be reported as such, not answered with a password prompt."""
    with pytest.raises(ProtonAPINotReachable):
        asyncio.run(auth.check_saved_session(Saved(ProtonAPINotReachable("Connection error."))))


def test_not_logged_in_session_is_ignored():
    saved = Saved()
    saved.authenticated = False
    assert asyncio.run(auth.check_saved_session(saved)) is None


def test_legacy_login_copy_is_removed(tmp_path):
    legacy = tmp_path / "xdg" / "proton-wg" / "login.json"
    legacy.parent.mkdir(parents = True)
    legacy.write_text("{}")
    auth.remove_legacy_login_file()
    assert not legacy.exists()


def test_proton_store_path_comes_from_proton_core():
    from proton.utils import ExecutionEnvironment
    assert auth.proton_store_path() == __import__("pathlib").Path(ExecutionEnvironment().path_config)


def test_no_remember_session_is_private_and_never_shared(monkeypatch):
    """--no-remember: no ProtonSSO (the shared store) is created at all, and the session is signed out at the end."""
    created = []

    class Private:
        authenticated = True
        needs_twofa = False
        AccountName = "me"

        def __init__(self, *args):
            created.append(args)

        async def login(self, user, password):
            from types import SimpleNamespace
            return SimpleNamespace(authenticated = True, twofa_required = False, success = True)

        async def fetch_session_data(self):
            pass

    def forbidden(*args, **kwargs):
        raise AssertionError("the shared Proton store must not be touched with --no-remember")

    monkeypatch.setattr(auth, "VPNSession", Private)
    monkeypatch.setattr(auth, "ProtonSSO", forbidden)
    options = Options(username = "me", password = "pw", remember = False)
    session = asyncio.run(auth.login(options))
    assert isinstance(session, Private) and created and options.session_is_shared is False
