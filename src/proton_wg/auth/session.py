"""Sign in to Proton, reuse a saved login, sign out and forget."""

from __future__ import annotations

import logging
from typing import cast

from proton.keyring.textfile import KeyringBackendJsonFiles
from proton.loader import Loader
from proton.session.environments import ProdEnvironment
from proton.session.transports.aiohttp import AiohttpTransport
from proton.sso import ProtonSSO
from proton.vpn.session.session import VPNSession

from proton_wg.auth.store import delete_login_file, login_file_path, read_login_file, write_login_file
from proton_wg.constants import PROTONVPN_APP_VERSION, USER_AGENT
from proton_wg.options import Options
from proton_wg.ui import ui

logger = logging.getLogger(__name__)


def configure_proton_loader() -> None:
    """Tell proton-core which transport, keyring and environment implementations to use."""
    Loader.set_all("transport", {"AiohttpTransport": AiohttpTransport})
    Loader.set_all("keyring", {"KeyringBackendJsonFiles": KeyringBackendJsonFiles})
    Loader.set_all("environment", {"prod": ProdEnvironment})


def is_logged_in(session) -> bool:
    logged_in = getattr(session, "logged_in", None)
    if (logged_in is None):
        logged_in = session.authenticated and not session.needs_twofa
    return bool(logged_in)


async def check_saved_session(session, source: str):
    """Returns (usable session or None, whether a saved login existed at all)."""
    if (not is_logged_in(session)):
        return None, False
    try:
        logger.info(f"Found a saved login ({source}), checking that it still works")
        await session.fetch_session_data()  # needs a valid token, so an expired or revoked login is noticed here
        return session, True
    except Exception as e:
        ui.say(f"login: the saved login ({source}) could not be used ({e}), signing in again")
        return None, True


async def restore_session(sso, username: str):
    """The login of an earlier run, when it is still valid. None means: sign in normally."""
    # 1. Proton's own keyring entry
    session = None
    try:
        if (username):
            session = cast(VPNSession, sso.get_session(username, override_class = VPNSession))
        else:
            session = cast(VPNSession, sso.get_default_session(override_class = VPNSession))
    except Exception as e:
        ui.say(f"login: Proton's saved login could not be read ({e})")

    if (session is not None):
        restored, existed = await check_saved_session(session, "Proton keyring")
        if (restored is not None):
            return restored
        if (existed):
            return None  # it was there but the server refused it; the login file holds the same token

    # 2. this script's own login file
    state = read_login_file()
    if (state is None or (username and str(state.get("AccountName", "")).lower() != username.lower())):
        return None
    try:
        session = cast(VPNSession, sso.get_session(None, override_class = VPNSession))  # blank session, keyring observer attached
        session.__setstate__(state)
    except Exception as e:
        ui.say(f"login: the saved login file could not be read ({e})")
        return None
    restored, _ = await check_saved_session(session, "login file")
    return restored


def save_login(session, options: Options) -> None:
    """Keep the login for the next run (session token only, never the password)."""
    if (not options.remember):
        return
    try:
        if (not session.authenticated):
            return
        state = dict(session.__getstate__())
        state.pop("vpn", None)  # rebuilt after every restore, no need to keep keys around
        if (state):
            write_login_file(state)
            logger.info(f"Saved the login to {login_file_path()}")
    except Exception as e:
        ui.say(f"login: could not save the login ({e})")


async def login(options: Options) -> VPNSession:
    username, password = options.username, options.password
    ui.busy("Signing in to Proton...")

    sso = ProtonSSO(user_agent = USER_AGENT, appversion = PROTONVPN_APP_VERSION)

    if (options.remember):
        session = await restore_session(sso, username)
        if (session is not None):
            name = getattr(session, "AccountName", None) or username or "your account"
            ui.ok(f"Signed in as {name} (saved login, no password needed)")
            save_login(session, options)
            return session

    # a normal sign in: ask for whatever was not given
    if (not username):
        username = ui.ask("Proton username").strip()
    if (not password):
        password = ui.ask("Proton password", secret = True)
    if (not username or not password):
        raise Exception("username and password are required")
    ui.busy("Signing in to Proton...")
    logger.info(f"Logging in to ProtonVPN with username {username}...")

    session = cast(VPNSession, sso.get_session(username, override_class = VPNSession))

    logger.info("Authenticating credentials with ProtonVPN")

    login_result = await session.login(username, password)
    if (not login_result.authenticated):
        raise Exception("Authentication credentials are invalid")

    if (login_result.twofa_required):
        twofa_code = ui.ask("2FA code", plain_prompt = "Enter 2FA code for account: ", hint = "from your authenticator app").strip()
        logger.info("Verifying 2FA code...")
        login_result = await session.provide_2fa(twofa_code)
        if login_result.twofa_required:
            raise Exception("Invalid 2FA code")

    if (not login_result.success):
        raise Exception("Unable to authenticate to ProtonVPN")

    logger.info("Fetching client session data")

    await session.fetch_session_data()

    logger.info("Logged in to ProtonVPN")
    ui.ok(f"Signed in as {username}")
    save_login(session, options)
    if (options.remember and options.no_logout):
        ui.say("login: saved, so the next run needs no password (only the session token is kept, never your password). Run with --forget to log out and delete it")

    return session


async def logout(session: VPNSession) -> None:
    delete_login_file()
    if (session.authenticated):
        logger.info("Logging out...")
        await session.async_logout()

    logger.info("Logged out from ProtonVPN")


async def forget_login(options: Options) -> int:
    """--forget: log out of the saved login (on Proton's side too, if reachable), delete it locally and stop."""
    sso = ProtonSSO(user_agent = USER_AGENT, appversion = PROTONVPN_APP_VERSION)
    username = options.username
    sessions = []
    try:
        sessions.append(cast(VPNSession, sso.get_session(username, override_class = VPNSession) if username
                             else sso.get_default_session(override_class = VPNSession)))
    except Exception as e:
        ui.say(f"forget: Proton's saved login could not be read ({e})")
    state = read_login_file()
    if (state is not None and (not username or str(state.get("AccountName", "")).lower() == username.lower())):
        try:
            file_session = cast(VPNSession, sso.get_session(None, override_class = VPNSession))
            file_session.__setstate__(state)
            sessions.append(file_session)
        except Exception as e:
            ui.say(f"forget: the saved login file could not be read ({e})")

    found = False
    done = set()  # the keyring and the login file usually hold the same session
    for session in sessions:
        if (not session.authenticated or session.UID in done):
            continue
        done.add(session.UID)
        found = True
        name = session.AccountName or "the account"
        try:
            await session.logout()
            ui.ok(f"Logged out {name} from Proton")
        except Exception as e:
            # no network or proxy down: still wipe it locally so it is never used again
            ui.say(f"forget: could not reach Proton to log out {name} ({e}), deleting the local login anyway")
            session._requests_lock()
            session._clear_local_data()
            session._requests_unlock()
    delete_login_file()
    ui.say("forget: saved login deleted." if found else "forget: there was no saved login.")
    return 0
