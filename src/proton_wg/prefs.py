"""Settings saved by `proton-wg --config`, kept in ~/.config/proton-wg/config.json.

Sign in tokens are NOT stored here: they stay in Proton's own store, next to the Proton VPN app's.
Order of precedence for every setting: command line flag, then this file, then the built-in default."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path

from proton_wg.ui import ui

DEFAULT_LIMIT = 15
PRUNE_CHOICES = ("ask", "always", "never")


@dataclass
class Prefs:
    # special server features (the commented lines in every config)
    netshield: int = 0          # 0 off, 1 block malware, 2 block malware, ads and trackers
    moderate_nat: bool = False
    port_forwarding: bool = False   # NAT-PMP
    safe_mode: bool = False         # non-standard ports
    accelerator: bool = True
    # which servers
    limit: int = DEFAULT_LIMIT      # how many servers get a config; -1 = all of them
    server_types: str = "normal"    # normal, secure-core, tor, p2p, streaming, ipv6, all (comma separated)
    countries: str = ""             # two letter codes, empty = every country
    threshold: int = 100            # only servers with a load below this
    ping: bool = True               # test reachability and score servers
    udp_ping: bool = True           # test WireGuard ports with a real handshake
    # files
    dir: str = "configs"
    prefix: str = ""
    port_files: bool = False
    # certificates
    renew_days: int = 7
    prune: str = "ask"              # what to do with configs that are not in the current list: ask, always, never
    replace_lost: bool = False      # revoke a certificate whose config is lost and issue a new one
    cert_limit: int = 0             # certificates the account may hold; 0 = assume from the plan
    # account and connection
    remember: bool = True           # keep the login in Proton's store
    proxy: str = ""


def prefs_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "proton-wg" / "config.json"


def _valid(name: str, value, default):
    """The value when it has the right type and range, else None."""
    if (isinstance(default, bool)):
        return value if isinstance(value, bool) else None
    if (isinstance(default, int)):
        if (isinstance(value, bool) or not isinstance(value, int)):
            return None
        ranges = {"netshield": (0, 2), "limit": (-1, 100000), "threshold": (1, 100), "renew_days": (0, 3650), "cert_limit": (0, 100000)}
        low, high = ranges.get(name, (0, 100000))
        return value if low <= value <= high else None
    if (isinstance(value, str)):
        value = value.strip()
        if (name == "prune" and value not in PRUNE_CHOICES):
            return None
        return value
    return None


def load_prefs() -> Prefs:
    path = prefs_path()
    try:
        data = json.loads(path.read_text(encoding = "utf-8"))
    except FileNotFoundError:
        return Prefs()
    except (OSError, ValueError) as e:
        ui.say(f"config: WARNING the saved settings {path} could not be read ({e}), using defaults")
        return Prefs()
    prefs = Prefs()
    if (not isinstance(data, dict)):
        return prefs
    for name, default in asdict(prefs).items():
        if (name in data):
            value = _valid(name, data[name], default)
            if (value is None):
                ui.say(f"config: WARNING the saved value of '{name}' is not valid and is ignored")
            else:
                setattr(prefs, name, value)
    return prefs


def save_prefs(prefs: Prefs) -> Path:
    path = prefs_path()
    path.parent.mkdir(parents = True, exist_ok = True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    temp = path.with_name(path.name + ".tmp")
    descriptor = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # the proxy may hold a password
    with os.fdopen(descriptor, "w", encoding = "utf-8") as file:
        json.dump(asdict(prefs), file, indent = 1)
    os.replace(temp, path)
    return path
