import asyncio

import aiohttp
from aiohttp.client_reqrep import ConnectionKey
from proton.session.exceptions import ProtonAPIError, ProtonAPINotReachable

from proton_wg.errors import UserError, explain
from proton_wg.net import proxy as proxy_module


def key():
    return ConnectionKey("proxy.example", 3128, False, None, None, None, None)


def wrapped(cause):
    """proton-core hides the real aiohttp error as the __cause__ of ProtonAPINotReachable."""
    error = ProtonAPINotReachable("Connection error.")
    error.__cause__ = cause
    return error


def test_dead_proxy_is_explained_not_dumped():
    problem = explain(wrapped(aiohttp.ClientProxyConnectionError(key(), OSError(111, "refused"))))
    assert "No response from the proxy server" in problem.message


def test_proxy_authentication_failure():
    cause = aiohttp.ClientHttpProxyError(None, (), status = 407, message = "Proxy Authentication Required")
    assert "407" in explain(wrapped(cause)).message


def test_dns_failure():
    import socket
    cause = aiohttp.ClientConnectorError(key(), socket.gaierror(-2, "Name or service not known"))
    assert "DNS" in explain(wrapped(cause)).message


def test_timeout():
    assert "timeout" in explain(wrapped(asyncio.TimeoutError())).message.lower()


def test_plain_unreachable_mentions_proxy_options():
    problem = explain(ProtonAPINotReachable("Connection error."))
    assert "could not be reached" in problem.message and "proxy" in problem.hint.lower()


def test_hint_names_the_active_proxy(monkeypatch):
    monkeypatch.setattr(proxy_module, "_active", proxy_module.ProxySetting("http://u:pw@proxy.example:3128", "--proxy"))
    hint = explain(ProtonAPINotReachable("x")).hint
    assert "proxy.example:3128" in hint and "pw" not in hint


def api_error(http_code, body_code = None, text = ""):
    data = {}
    if (body_code is not None):
        data["Code"] = body_code
    if (text):
        data["Error"] = text
    return ProtonAPIError(http_code, {}, data) if (body_code is not None and text) else _bare(http_code, data)


def _bare(http_code, data):
    error = ProtonAPIError.__new__(ProtonAPIError)  # a reply that lacks Code or Error: Proton's own __init__ would raise
    error._http_code, error._http_headers, error._json_data = http_code, {}, data
    Exception.__init__(error, "api error")
    return error


def test_api_errors_use_status_and_code():
    assert "password" in explain(api_error(422, 8002, "bad")).message.lower()
    assert "human verification" in explain(api_error(422, 9001, "captcha")).message
    assert "too many requests" in explain(api_error(429)).message
    assert "problem" in explain(api_error(503)).message


def test_api_error_without_code_or_message_does_not_crash_the_explainer():
    assert "HTTP 422" in explain(api_error(422)).message


def test_filesystem_errors_are_explained():
    assert "permission" in explain(PermissionError(13, "denied", "/x/y.conf")).message.lower()
    assert "/x/y.conf" in explain(PermissionError(13, "denied", "/x/y.conf")).message


def test_unknown_errors_still_give_a_message():
    problem = explain(RuntimeError("boom"))
    assert "boom" in problem.message and "-v 2" in problem.hint


def test_user_errors_pass_through():
    original = UserError("x", "y")
    assert explain(original) is original
