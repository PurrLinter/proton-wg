"""Config file / device names."""

from __future__ import annotations

import re


def make_device_name(logical_name: str, prefix: str = "", free: bool = True) -> str:
    """Free: 'NL-FREE#55' -> 'NL-55-F' (one letter, to keep file names short: wg-quick limits interface names to 15 characters). Paid: 'NL#961' -> 'NL-961', 'SE-NL#1' -> 'SE-NL-1'."""
    if (free):
        match = re.match(r"^([A-Za-z]+)\D*?(\d+)\s*$", logical_name.strip())
        if (match):
            return f"{prefix}{match.group(1).upper()}-{match.group(2)}-F"
        return f"{prefix}{re.sub(r'[^A-Za-z0-9]+', '-', logical_name).strip('-').upper()}-F"

    match = re.match(r"^(.+?)\s*#\s*(\d+)\s*$", logical_name.strip())
    if (match):
        return f"{prefix}{re.sub(r'[^A-Za-z0-9]+', '-', match.group(1)).strip('-').upper()}-{match.group(2)}"
    return f"{prefix}{re.sub(r'[^A-Za-z0-9]+', '-', logical_name).strip('-').upper()}"


OUT_OF_RANKING = "xx"  # in place of the rank for a config whose server is no longer in the scored list


def rank_label(rank: int) -> str:
    """The rank as written in file names: 01, 02 ... 99, 100 (at least two digits so names sort properly)."""
    return f"{rank:02d}"


def config_stem(server) -> str:
    """File name (without .conf): RANK-DEVICENAME, ie 03-NL-55. The rank is the place in the scored list."""
    return f"{rank_label(server.rank)}-{server.device_name}" if server.rank else server.device_name
