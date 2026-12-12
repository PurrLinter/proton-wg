"""Routing Proton API traffic through an HTTP proxy.

A proxy is only ever taken from: the --proxy flag, the app's saved settings (--config) or the system wide
environment variables (HTTPS_PROXY ...). It is never read from source code or from a .env file.
It is used for Proton API calls only: reachability and WireGuard tests always go directly."""

from __future__ import annotations

import asyncio
import os
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

import aiohttp

from proton_wg.errors import UserError

ENV_VARS = ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy")
PREFLIGHT_TIMEOUT = 5.0

_active: "ProxySetting | None" = None
_patched = False


@dataclass(frozen = True)
class ProxySetting:
    url: str
    source: str  # "--proxy", "saved settings (--config)" or "environment variable HTTPS_PROXY"


def redact_proxy(proxy: str) -> str:
    # hide any user:password@ part of a proxy url before logging it
    parts = urlsplit(proxy)
    if (parts.username or parts.password):
        return proxy.replace(parts.netloc, f"***@{parts.hostname}" + (f":{parts.port}" if parts.port else ""), 1)
    return proxy


def validate_proxy_url(proxy: str) -> None:
    parts = urlsplit(proxy)
    if (parts.scheme not in ("http", "https") or not parts.hostname):
        raise ValueError("Proxy must look like http://host:port or http://user:pass@host:port")


def proxy_from_environment(environ = None) -> tuple["ProxySetting | None", list[str]]:
    """The system wide proxy, if one is declared and usable. Second value: warnings about unusable ones."""
    environ = os.environ if environ is None else environ
    warnings = []
    for name in ENV_VARS:
        value = (environ.get(name) or "").strip()
        if (not value):
            continue
        if ("://" not in value):
            value = "http://" + value  # many systems write just host:port
        try:
            validate_proxy_url(value)
        except ValueError:
            warnings.append(f"proxy: ignoring {name}={redact_proxy(value)}, only http:// and https:// proxies are supported")
            continue
        return ProxySetting(value, f"environment variable {name}"), warnings
    return None, warnings


def resolve_proxy(flag: str | None, saved: str | None, environ = None) -> tuple["ProxySetting | None", list[str]]:
    """Order: --proxy flag, then the saved setting, then the system wide environment."""
    if (flag and flag.strip()):
        return ProxySetting(flag.strip(), "--proxy"), []
    warnings = []
    if (saved and saved.strip()):
        try:
            validate_proxy_url(saved.strip())
            return ProxySetting(saved.strip(), "saved settings (--config)"), []
        except ValueError:
            warnings.append("proxy: the proxy saved with --config is not a valid URL and is ignored")
    setting, more = proxy_from_environment(environ)
    return setting, warnings + more


def describe_active_proxy() -> str:
    return f"{redact_proxy(_active.url)}, from {_active.source}" if _active else ""


def configure_proxy(proxy: str, source: str = "--proxy", keep_no_proxy: bool = False) -> None:
    """
    Route all Proton API traffic through an HTTP proxy (CONNECT tunnel).
    The TLS session (including Proton's certificate pinning) is still end-to-end with Proton, so the proxy only
    sees which host you connect to. The proxy also does the DNS lookup, which helps where DNS is blocked.
    """
    global _active, _patched
    validate_proxy_url(proxy)

    for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        os.environ[name] = proxy
    if (not keep_no_proxy):
        for name in ("NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy"):
            os.environ.pop(name, None)
    _active = ProxySetting(proxy, source)

    # proton-core creates its own aiohttp.ClientSession for every request without a proxy option,
    # so make every session honour the proxy environment variables
    if (not _patched):
        original_client_session = aiohttp.ClientSession
        aiohttp.ClientSession = lambda *a, **kw: original_client_session(*a, **{**kw, "trust_env": True})
        _patched = True


async def check_proxy_reachable(proxy: str, timeout: float = PREFLIGHT_TIMEOUT) -> None:
    """Fail early with a clear message when the proxy does not answer. The connection is direct, not via any proxy."""
    parts = urlsplit(proxy)
    host = parts.hostname
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except asyncio.TimeoutError:
        raise UserError(f"No response from the proxy server {host}:{port} (nothing answered within {timeout:g} s).",
                        "Check the proxy address and port, and that the proxy is running. " + _source_hint()) from None
    except socket.gaierror:
        raise UserError(f"The proxy host '{host}' could not be found (DNS lookup failed).", _source_hint()) from None
    except ConnectionRefusedError:
        raise UserError(f"The proxy server {host}:{port} refused the connection (nothing is listening on that port).", _source_hint()) from None
    except OSError as e:
        raise UserError(f"Could not connect to the proxy server {host}:{port}: {e.strerror or e}.", _source_hint()) from None
    writer.close()
    try:
        await writer.wait_closed()
    except Exception:
        pass


def _source_hint() -> str:
    return f"The proxy comes from {_active.source}." if _active else ""
