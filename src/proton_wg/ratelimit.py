"""Adaptive wait between certificate (and revoke) requests.

The wait starts small and only grows when Proton answers "too many requests" (HTTP 429):
5 s (3 s for revoking) -> 10 s -> 30 s -> 60 s -> 120 s -> 300 s -> 600 s. After a streak of requests without a
rate limit it steps back down one level, so one early 429 does not slow down the whole run."""

from __future__ import annotations

COOLDOWN_AUTO_START = 5.0                      # seconds, the first level of the certificate requests when --cooldown is "auto"


COOLDOWN_REVOKE_START = 3.0                    # seconds, the first level of the revoke requests


COOLDOWN_STEPS = (10, 30, 60, 120, 180, 300)   # seconds, the levels above the starting value


COOLDOWN_RECOVER_AFTER = 10                    # requests in a row without a 429 before stepping down one level


COOLDOWN_GIVE_UP_AFTER = 3                     # 429s in a row at the highest level before giving up (the job is saved)


class AdaptiveCooldown:
    def __init__(self, base: float):
        self.base = max(0.0, float(base))
        self.steps = [self.base] + [float(step) for step in COOLDOWN_STEPS if step > self.base]
        self.level = 0
        self.streak = 0    # requests in a row that were not rate limited
        self.top_hits = 0   # 429s in a row while already at the highest level

    @property
    def seconds(self) -> float:
        return self.steps[self.level]

    def rate_limited(self, retry_after = None) -> bool:
        """Call after an HTTP 429. Moves one level up. Returns False when it is time to give up instead of retrying."""
        self.streak = 0
        if (self.level < len(self.steps) - 1):
            self.level += 1
        else:
            self.top_hits += 1
            if (self.top_hits >= COOLDOWN_GIVE_UP_AFTER):
                return False
        if (retry_after):  # Proton said how long to wait: never wait less than that
            while (self.seconds < retry_after and self.level < len(self.steps) - 1):
                self.level += 1
        return True

    def succeeded(self) -> bool:
        """Call after a request that was not rate limited. Returns True when it stepped down one level."""
        self.top_hits = 0
        self.streak += 1
        if (self.level > 0 and self.streak >= COOLDOWN_RECOVER_AFTER):
            self.level -= 1
            self.streak = 0
            return True
        return False

    def raise_to(self, seconds) -> None:
        """Start at least at this many seconds (carried over from the revoke phase or an interrupted job)."""
        try:
            seconds = float(seconds or 0)
        except (TypeError, ValueError):
            return
        while (self.seconds < seconds and self.level < len(self.steps) - 1):
            self.level += 1


def parse_cooldown(text) -> float:
    """--cooldown: 'auto' or a number of MINUTES. Returns the starting wait in seconds."""
    text = str(text).strip().lower()
    if (text == "auto"):
        return COOLDOWN_AUTO_START
    try:
        minutes = float(text)
    except ValueError:
        raise ValueError("--cooldown must be 'auto' or a number of minutes, ie 0.5 or 2")
    if (minutes < 0):
        raise ValueError("--cooldown cannot be negative")
    return minutes * 60


def retry_after_seconds(error) -> float:
    """Seconds from a Retry-After header of the error, when the library exposes one (0 = unknown)."""
    try:
        headers = getattr(error, "http_headers", None) or getattr(error, "headers", None) or {}  # ProtonAPIError exposes http_headers
        for name, value in dict(headers).items():
            if (str(name).lower() == "retry-after"):
                return min(3600.0, max(0.0, float(value)))
    except Exception:
        pass
    return 0.0
