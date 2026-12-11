"""Config file / device names."""

from __future__ import annotations

import re


def make_device_name(logical_name: str, prefix: str = "", free: bool = True) -> str:
    """Free: 'NL-FREE#55' -> 'NL-55-FREE'. Paid: 'NL#961' -> 'NL-961', 'SE-NL#1' -> 'SE-NL-1'."""
    if (free):
        match = re.match(r"^([A-Za-z]+)\D*?(\d+)\s*$", logical_name.strip())
        if (match):
            return f"{prefix}{match.group(1).upper()}-{match.group(2)}-FREE"
        return f"{prefix}{re.sub(r'[^A-Za-z0-9]+', '-', logical_name).strip('-').upper()}-FREE"

    match = re.match(r"^(.+?)\s*#\s*(\d+)\s*$", logical_name.strip())
    if (match):
        return f"{prefix}{re.sub(r'[^A-Za-z0-9]+', '-', match.group(1)).strip('-').upper()}-{match.group(2)}"
    return f"{prefix}{re.sub(r'[^A-Za-z0-9]+', '-', logical_name).strip('-').upper()}"
