import pytest
from proton.vpn.session.servers.types import ServerFeatureEnum

from proton_wg.servers.selection import parse_features, parse_threshold


def test_parse_features_is_case_insensitive():
    assert parse_features(["P2P", " tor "]) == {ServerFeatureEnum.P2P, ServerFeatureEnum.TOR}


def test_parse_features_none_is_empty():
    assert parse_features(None) == set()


def test_parse_features_unknown_raises():
    with pytest.raises(ValueError):
        parse_features(["bogus"])


def test_parse_threshold():
    assert parse_threshold("50") == 50
    with pytest.raises(ValueError):
        parse_threshold("101")
    with pytest.raises(TypeError):
        parse_threshold("abc")
