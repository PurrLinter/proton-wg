"""Turn exceptions into messages a person can act on, instead of Python tracebacks."""

from __future__ import annotations

import asyncio
import errno
import socket
import ssl


class UserError(Exception):
    """A problem that is explained to the user in plain words (no traceback)."""

    def __init__(self, message: str, hint: str = ""):
        super().__init__(message)
        self.message = message
        self.hint = hint


def _chain(error: BaseException) -> list:
    """The exception and everything that caused it (proton-core wraps the real network error as __cause__)."""
    seen, out, current = set(), [], error
    while (current is not None and id(current) not in seen and len(out) < 10):
        seen.add(id(current))
        out.append(current)
        current = current.__cause__ or current.__context__
    return out


def _proxy_hint() -> str:
    from proton_wg.net.proxy import describe_active_proxy
    active = describe_active_proxy()
    if (active):
        return f"A proxy is in use ({active}). Check that it is running, or change it with --proxy / --config / the HTTPS_PROXY variable."
    return ("If Proton is blocked on your network, give a proxy with --proxy URL, save one with --config, "
            "or set HTTPS_PROXY system wide.")


def explain(error: BaseException) -> UserError:
    """Message plus hint for any exception. Never raises."""
    if (isinstance(error, UserError)):
        return error
    try:
        return _explain(error)
    except Exception:
        return UserError(f"Unexpected error: {type(error).__name__}: {error}", "Run with -v 2 for details.")


def _explain(error: BaseException) -> UserError:
    import aiohttp
    from proton.session.exceptions import (ProtonAPIAuthenticationNeeded, ProtonAPIError, ProtonAPINotAvailable,
                                           ProtonAPINotReachable)

    chain = _chain(error)

    for item in chain:
        if (isinstance(item, aiohttp.ClientHttpProxyError)):
            if (item.status == 407):
                return UserError("The proxy server wants a username and password (HTTP 407) and refused the ones given.",
                                 "Use http://user:pass@host:port, or change the proxy with --proxy / --config.")
            return UserError(f"The proxy server refused to connect to Proton (HTTP {item.status}).", _proxy_hint())
        if (isinstance(item, aiohttp.ClientProxyConnectionError)):
            return UserError("No response from the proxy server (it could not be reached).", _proxy_hint())
        if (isinstance(item, (ssl.SSLError, aiohttp.ClientSSLError)) or "pinning" in str(item).lower()):
            return UserError("The secure connection to Proton could not be verified.",
                             "A proxy, firewall or antivirus that inspects HTTPS can cause this. Try another proxy or network.")
        if (isinstance(item, aiohttp.ClientConnectorError)):
            os_error = getattr(item, "os_error", None)
            if (isinstance(os_error, socket.gaierror)):
                return UserError("The address of Proton's servers could not be looked up (DNS failed).",
                                 "Check your internet connection. " + _proxy_hint())
            return UserError(f"Could not connect to Proton's servers ({getattr(os_error, 'strerror', None) or 'connection failed'}).",
                             "Check your internet connection. " + _proxy_hint())

    if (any(isinstance(item, (asyncio.TimeoutError, TimeoutError)) for item in chain)):
        return UserError("Proton did not answer in time (timeout).", "Check your connection and try again. " + _proxy_hint())

    if (isinstance(error, ProtonAPINotReachable)):
        return UserError("Proton's servers could not be reached.", "Check your internet connection. " + _proxy_hint())
    if (isinstance(error, ProtonAPINotAvailable)):
        return UserError("Proton's API is reachable but not working right now.", "Try again later.")

    if (isinstance(error, ProtonAPIError)):
        data = getattr(error, "json_data", None)
        data = data if isinstance(data, dict) else {}  # Proton's own properties raise KeyError when a reply lacks these
        code = getattr(error, "http_code", None)
        body_code = data.get("Code")
        detail = str(data.get("Error") or "").strip()
        if (isinstance(error, ProtonAPIAuthenticationNeeded) or code == 401):
            return UserError("Proton rejected the login (it expired or was revoked).", "Run again to sign in; use --forget to clear the saved login.")
        if (body_code == 8002):
            return UserError("Wrong username or password.")
        if (body_code in (9001, 12087)):
            return UserError("Proton asks for human verification (a captcha), which this tool cannot do.",
                             "Sign in once on account.proton.me or in the Proton VPN app, then run this again.")
        if (code == 429):
            return UserError("Proton says there were too many requests (HTTP 429).", "Wait a while and try again.")
        if (code is not None and code >= 500):
            return UserError(f"Proton's servers had a problem (HTTP {code}).", "Try again later.")
        if (code == 403):
            return UserError("Proton refused this request (HTTP 403)" + (f": {detail}" if detail else "."))
        return UserError(f"Proton refused the request (HTTP {code}" + (f", code {body_code}" if body_code else "") + ")" + (f": {detail}" if detail else "."))

    if (isinstance(error, PermissionError)):
        return UserError(f"No permission to write {getattr(error, 'filename', None) or 'a file'}.", "Pick another folder with -d, or fix its permissions.")
    if (isinstance(error, FileNotFoundError)):
        return UserError(f"File or folder not found: {getattr(error, 'filename', None) or error}.")
    if (isinstance(error, OSError) and error.errno == errno.ENOSPC):
        return UserError("The disk is full.")
    if (isinstance(error, EOFError)):
        return UserError("Input was closed while a question was waiting for an answer.", "Pass -u/-p, or run in a terminal.")
    if (isinstance(error, ValueError)):
        return UserError(str(error))

    return UserError(f"Unexpected error: {type(error).__name__}: {error}", "Run with -v 2 for details.")
