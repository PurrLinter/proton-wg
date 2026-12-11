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
