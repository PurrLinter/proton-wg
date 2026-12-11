import pytest

from proton_wg.servers.naming import make_device_name


@pytest.mark.parametrize("logical, free, expected", [
    ("NL-FREE#55", True, "NL-55-FREE"),
    ("us-free#7", True, "US-7-FREE"),
    ("NL#961", False, "NL-961"),
    ("SE-NL#1", False, "SE-NL-1"),
    ("CH-DE#12 ", False, "CH-DE-12"),
])
def test_make_device_name(logical, free, expected):
    assert make_device_name(logical, free = free) == expected


def test_prefix_is_prepended():
    assert make_device_name("NL#961", prefix = "vpn-", free = False) == "vpn-NL-961"
    assert make_device_name("NL-FREE#55", prefix = "vpn-") == "vpn-NL-55-FREE"


def test_names_without_a_number_still_produce_a_safe_name():
    assert make_device_name("Weird Name", free = False) == "WEIRD-NAME"
    assert make_device_name("Weird Name", free = True) == "WEIRD-NAME-FREE"
