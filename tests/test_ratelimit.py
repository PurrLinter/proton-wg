import pytest

from proton_wg.ratelimit import (COOLDOWN_GIVE_UP_AFTER, COOLDOWN_RECOVER_AFTER, AdaptiveCooldown, parse_cooldown,
                                 retry_after_seconds)


def test_parse_cooldown_auto_and_minutes():
    assert parse_cooldown("auto") == 5.0
    assert parse_cooldown(" AUTO ") == 5.0
    assert parse_cooldown("0") == 0
    assert parse_cooldown("0.5") == 30
    assert parse_cooldown("2") == 120


@pytest.mark.parametrize("bad", ["-1", "soon", ""])
def test_parse_cooldown_rejects_bad_values(bad):
    with pytest.raises(ValueError):
        parse_cooldown(bad)


def test_cooldown_walks_up_the_levels():
    cooldown = AdaptiveCooldown(5)
    seen = [cooldown.seconds]
    while (cooldown.level < len(cooldown.steps) - 1):
        cooldown.rate_limited()
        seen.append(cooldown.seconds)
    assert seen == sorted(seen)
    assert seen[0] == 5 and seen[1] == 10


def test_cooldown_steps_below_base_are_dropped():
    assert AdaptiveCooldown(60).steps[0] == 60
    assert all(step > 60 for step in AdaptiveCooldown(60).steps[1:])


def test_cooldown_recovers_after_a_streak():
    cooldown = AdaptiveCooldown(5)
    cooldown.rate_limited()
    for _ in range(COOLDOWN_RECOVER_AFTER - 1):
        assert cooldown.succeeded() is False
    assert cooldown.succeeded() is True
    assert cooldown.seconds == 5


def test_cooldown_gives_up_at_the_top():
    cooldown = AdaptiveCooldown(5)
    while (cooldown.level < len(cooldown.steps) - 1):
        cooldown.rate_limited()
    results = [cooldown.rate_limited() for _ in range(COOLDOWN_GIVE_UP_AFTER)]
    assert results == [True] * (COOLDOWN_GIVE_UP_AFTER - 1) + [False]


def test_rate_limited_respects_retry_after():
    cooldown = AdaptiveCooldown(5)
    cooldown.rate_limited(retry_after = 100)
    assert cooldown.seconds >= 100


def test_raise_to_never_lowers_and_ignores_garbage():
    cooldown = AdaptiveCooldown(5)
    cooldown.raise_to(60)
    assert cooldown.seconds >= 60
    level = cooldown.level
    cooldown.raise_to(1)
    cooldown.raise_to("junk")
    cooldown.raise_to(None)
    assert cooldown.level == level


def test_retry_after_seconds_reads_header_case_insensitively():
    class Error(Exception):
        http_headers = {"Retry-After": "42"}
    assert retry_after_seconds(Error()) == 42


def test_retry_after_seconds_caps_and_defaults():
    class Big(Exception):
        headers = {"retry-after": "999999"}
    assert retry_after_seconds(Big()) == 3600
    assert retry_after_seconds(Exception()) == 0
