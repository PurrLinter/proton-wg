import pytest

from proton_wg.net.proxy import configure_proxy, redact_proxy


def test_redact_proxy_hides_credentials():
    redacted = redact_proxy("http://user:secret@proxy.example:8080")
    assert "secret" not in redacted and "user" not in redacted
    assert redacted == "http://***@proxy.example:8080"


def test_redact_proxy_leaves_plain_urls_alone():
    assert redact_proxy("http://proxy.example:8080") == "http://proxy.example:8080"


@pytest.mark.parametrize("bad", ["proxy.example:8080", "socks5://host:1080", "http://", ""])
def test_configure_proxy_rejects_bad_urls(bad):
    with pytest.raises(ValueError):
        configure_proxy(bad)


# ---- system wide proxy, resolution order and the reachability check ----
import asyncio
import os

from proton_wg.errors import UserError
from proton_wg.net import proxy as proxy_module
from proton_wg.net.proxy import check_proxy_reachable, proxy_from_environment, resolve_proxy


def test_environment_proxy_is_used_when_declared():
    setting, warnings = proxy_from_environment({"HTTPS_PROXY": "http://proxy.example:3128"})
    assert setting.url == "http://proxy.example:3128"
    assert "HTTPS_PROXY" in setting.source and warnings == []


def test_environment_proxy_accepts_bare_host_port_and_lowercase():
    setting, _ = proxy_from_environment({"https_proxy": "proxy.example:3128"})
    assert setting.url == "http://proxy.example:3128"


def test_no_environment_proxy_means_none():
    assert proxy_from_environment({}) == (None, [])


def test_unsupported_environment_proxy_is_skipped_with_a_warning_not_an_error():
    setting, warnings = proxy_from_environment({"ALL_PROXY": "socks5://host:1080"})
    assert setting is None and "socks5" in warnings[0]


def test_resolution_order_flag_then_saved_then_environment():
    env = {"HTTPS_PROXY": "http://env:1"}
    assert resolve_proxy("http://flag:1", "http://saved:1", env)[0].source == "--proxy"
    assert resolve_proxy(None, "http://saved:1", env)[0].url == "http://saved:1"
    assert resolve_proxy(None, "", env)[0].url == "http://env:1"
    assert resolve_proxy(None, None, {})[0] is None


def test_invalid_saved_proxy_falls_back_to_environment_with_a_warning():
    setting, warnings = resolve_proxy(None, "nonsense", {"HTTPS_PROXY": "http://env:1"})
    assert setting.url == "http://env:1" and warnings


def test_proxy_is_never_read_from_a_dotenv_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("HTTPS_PROXY=http://from-dotenv:1\n")
    assert proxy_from_environment()[0] is None


def test_unreachable_proxy_gives_a_plain_message():
    import socket
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    # nothing listens on that port any more
    with pytest.raises(UserError) as exc:
        asyncio.run(check_proxy_reachable(f"http://127.0.0.1:{port}"))
    assert "proxy server" in exc.value.message and str(port) in exc.value.message


def test_silent_proxy_reports_no_response(monkeypatch):
    async def never(*args, **kwargs):
        await asyncio.sleep(10)
    monkeypatch.setattr(asyncio, "open_connection", never)
    with pytest.raises(UserError) as exc:
        asyncio.run(check_proxy_reachable("http://10.255.255.1:8080", timeout = 0.05))
    assert exc.value.message.startswith("No response from the proxy server 10.255.255.1:8080")


def test_reachable_proxy_passes():
    async def scenario():
        server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            await check_proxy_reachable(f"http://127.0.0.1:{port}")
    asyncio.run(scenario())


def test_server_tests_connect_directly_even_with_a_proxy_configured(monkeypatch):
    """Pings must never go through the proxy: tcp_ping opens a plain connection to the server itself."""
    from proton_wg.net.ping import tcp_ping
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
    seen = []

    async def fake_open_connection(host, port, *args, **kwargs):
        seen.append((host, port))
        raise ConnectionRefusedError

    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)
    asyncio.run(tcp_ping("9.9.9.9", 443, 0.5))
    assert seen == [("9.9.9.9", 443)]
