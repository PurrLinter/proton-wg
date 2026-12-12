"""Sign in to Proton, reuse the login stored by Proton's own libraries, sign out and forget.

The login (session token, never the password) is kept by proton-core in its own store: ~/.config/Proton
(the folder name and place come from proton-core). The Proton VPN app uses the same store, so a login made
there is found here and the other way round. This tool keeps no login file of its own."""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path
from typing import cast

from proton.keyring.textfile import KeyringBackendJsonFiles
from proton.loader import Loader
from proton.session.environments import ProdEnvironment
from proton.session.exceptions import ProtonAPIAuthenticationNeeded, ProtonAPIError
from proton.session.transports.aiohttp import AiohttpTransport
from proton.sso import ProtonSSO
from proton.utils import ExecutionEnvironment
from proton.vpn.session.session import VPNSession

from proton_wg.constants import PROTONVPN_APP_VERSION, USER_AGENT
from proton_wg.errors import UserError
from proton_wg.options import Options
from proton_wg.ui import ui

logger = logging.getLogger(__name__)


def configure_proton_loader() -> None:
    """Tell proton-core which transport, keyring and environment implementations to use."""
    keyrings = {"KeyringBackendJsonFiles": KeyringBackendJsonFiles}
    try:
        # when python-proton-keyring-linux is installed the Proton VPN app keeps its login in the system keyring
        # (Secret Service); offering it here lets both find the same login. Optional, not needed otherwise.
        from proton.keyring_linux import KeyringBackendLinuxSecretService  # type: ignore
        keyrings["KeyringBackendLinuxSecretService"] = KeyringBackendLinuxSecretService
    except Exception:
        pass
    Loader.set_all("transport", {"AiohttpTransport": AiohttpTransport})
    Loader.set_all("keyring", keyrings)
    Loader.set_all("environment", {"prod": ProdEnvironment})


def proton_store_path() -> Path:
    """Where proton-core keeps the login (shown to the user)."""
    return Path(ExecutionEnvironment().path_config)


def remove_legacy_login_file() -> None:
    """Older versions of this tool kept a copy of the token in ~/.config/proton-wg/login.json. It is not used any more."""
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    legacy = Path(base) / "proton-wg" / "login.json"
    try:
        if (legacy.exists()):
            legacy.unlink()
            ui.say(f"login: removed the old login copy {legacy}; the login now lives only in Proton's own store ({proton_store_path()})")
    except OSError:
        pass


def is_logged_in(session) -> bool:
    logged_in = getattr(session, "logged_in", None)
    if (logged_in is None):
        logged_in = session.authenticated and not session.needs_twofa
    return bool(logged_in)


async def check_saved_session(session):
    """The session when the saved login still works, None when Proton refused it.
    A network problem is NOT treated as 'refused': it is raised, so a dead proxy is not mistaken for a bad login."""
    if (not is_logged_in(session)):
        return None
    try:
        logger.info("Found a saved login, checking that it still works")
        await session.fetch_session_data()  # needs a valid token, so an expired or revoked login is noticed here
        return session
    except ProtonAPIAuthenticationNeeded:
        ui.say("login: the saved login has expired or was revoked, signing in again")
        return None
    except ProtonAPIError as e:
        if (getattr(e, "http_code", None) in (400, 401, 403, 422)):
            ui.say("login: Proton refused the saved login, signing in again")
            return None
        raise


async def restore_session(sso, username: str):
    """The login stored by Proton's libraries (or by the Proton VPN app), when it is still valid."""
    try:
        if (username):
            session = cast(VPNSession, sso.get_session(username, override_class = VPNSession))
        else:
            session = cast(VPNSession, sso.get_default_session(override_class = VPNSession))
    except Exception as e:
        ui.say(f"login: the stored login could not be read ({e})")
        return None
    return await check_saved_session(session) if session is not None else None


async def login(options: Options) -> VPNSession:
    username, password = options.username, options.password
    ui.busy("Signing in to Proton...")
    remove_legacy_login_file()

    if (options.remember):
        sso = ProtonSSO(user_agent = USER_AGENT, appversion = PROTONVPN_APP_VERSION)
        session = await restore_session(sso, username)
        if (session is not None):
            name = getattr(session, "AccountName", None) or username or "your account"
            ui.ok(f"Signed in as {name} (stored login, no password needed)")
            options.session_is_shared = True
            return session

    # a normal sign in: ask for whatever was not given
    if (not username):
        username = ui.ask("Proton username").strip()
    if (not password):
        password = ui.ask("Proton password", secret = True)
    if (not username or not password):
        raise UserError("A username and a password are required to sign in.")
    ui.busy("Signing in to Proton...")
    logger.info(f"Logging in to ProtonVPN with username {username}...")

    if (options.remember):
        # persisted by proton-core in its own store, where the Proton VPN app finds it as well
        session = cast(VPNSession, sso.get_session(username, override_class = VPNSession))
        options.session_is_shared = True
    else:
        # --no-remember: a private session that is never written to Proton's store (so a login made in the
        # Proton VPN app is left alone) and that is signed out at the end
        session = VPNSession(PROTONVPN_APP_VERSION, USER_AGENT)

    login_result = await session.login(username, password)
    if (not login_result.authenticated):
        raise UserError("Wrong username or password.")

    if (login_result.twofa_required):
        twofa_code = ui.ask("2FA code", plain_prompt = "Enter 2FA code for account: ", hint = "from your authenticator app").strip()
        logger.info("Verifying 2FA code...")
        login_result = await session.provide_2fa(twofa_code)
        if login_result.twofa_required:
            raise UserError("The 2FA code was not accepted.")

    if (not login_result.success):
        raise UserError("Proton did not accept the sign in.")

    await session.fetch_session_data()

    logger.info("Logged in to ProtonVPN")
    ui.ok(f"Signed in as {username}")
    if (options.remember):
        ui.say(f"login: stored in Proton's own store ({proton_store_path()}), shared with the Proton VPN app; "
               "the next run needs no password. Run with --forget to remove it")
    return session


async def logout(session: VPNSession) -> None:
    if (session.authenticated):
        logger.info("Logging out...")
        await session.async_logout()
    logger.info("Logged out from ProtonVPN")


async def forget_login(options: Options) -> int:
    """--forget: log out of the stored login (on Proton's side too, if reachable) and delete it, then stop."""
    sso = ProtonSSO(user_agent = USER_AGENT, appversion = PROTONVPN_APP_VERSION)
    username = options.username
    try:
        session = cast(VPNSession, sso.get_session(username, override_class = VPNSession) if username
                       else sso.get_default_session(override_class = VPNSession))
    except Exception as e:
        ui.say(f"forget: the stored login could not be read ({e})")
        session = None

    if (session is None or not session.authenticated):
        ui.say("forget: there was no stored login.")
        return 0

    name = session.AccountName or "the account"
    if (sys.stdin.isatty()):
        ui.say(f"forget: the login for {name} is stored in {proton_store_path()}, which the Proton VPN app shares. "
               "Removing it also signs that app out.")
        if (not ui.confirm("Remove it?", default = False)):
            ui.say("forget: nothing changed.")
            return 0
    try:
        await session.logout()
        ui.ok(f"Logged out {name} from Proton")
    except Exception as e:
        # no network or proxy down: still wipe it locally so it is never used again
        ui.say(f"forget: could not reach Proton to log out {name} ({e}), deleting the local login anyway")
        session._requests_lock()
        session._clear_local_data()
        session._requests_unlock()
    ui.say("forget: stored login deleted.")
    return 0
