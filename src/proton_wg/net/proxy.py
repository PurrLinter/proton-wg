"""Routing Proton API traffic through an HTTP proxy."""

from __future__ import annotations

import os
from urllib.parse import urlsplit

import aiohttp


def redact_proxy(proxy: str) -> str:
    # hide any user:password@ part of a proxy url before logging it
    parts = urlsplit(proxy)
    if (parts.username or parts.password):
        return proxy.replace(parts.netloc, f"***@{parts.hostname}" + (f":{parts.port}" if parts.port else ""), 1)
    return proxy


def configure_proxy(proxy: str) -> None:
    """
    Route all Proton API traffic through an HTTP proxy (CONNECT tunnel).
    The TLS session (including Proton's certificate pinning) is still end-to-end
    with Proton, so the proxy only sees which host you connect to, not the content.
    The proxy also does the DNS lookup, which helps where DNS is blocked.
    """
    parts = urlsplit(proxy)
    if (parts.scheme not in ("http", "https") or not parts.hostname):
        raise ValueError("Proxy must look like http://host:port or http://user:pass@host:port")

    for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        os.environ[name] = proxy
    for name in ("NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy"):
        os.environ.pop(name, None)

    # proton-core creates its own aiohttp.ClientSession for every request without
    # a proxy option, so make every session honour the proxy environment variables
    original_client_session = aiohttp.ClientSession
    aiohttp.ClientSession = lambda *a, **kw: original_client_session(*a, **{**kw, "trust_env": True})
