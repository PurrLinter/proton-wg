"""The saved login file (session token only, never the password).

It lives next to Proton's own keyring entry, so a login survives even when that entry is missing or unreadable."""

from __future__ import annotations

import json
import os
from pathlib import Path


def login_file_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "proton-wg" / "login.json"


def write_login_file(state: dict) -> None:
    path = login_file_path()
    path.parent.mkdir(parents = True, exist_ok = True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(state, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def read_login_file():
    try:
        data = json.loads(login_file_path().read_text())
    except (OSError, ValueError):
        return None
    if (isinstance(data, dict) and data.get("UID") and data.get("AccountName")):
        return data
    return None


def delete_login_file() -> None:
    try:
        login_file_path().unlink()
    except OSError:
        pass
