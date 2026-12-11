"""Identity the script presents to Proton's API (mimics the official Linux client)."""

from __future__ import annotations

import distro

PROTONVPN_VERSION = "6.1.2"


PROTONVPN_APP_VERSION = f"LinuxVPN_{PROTONVPN_VERSION}"


USER_AGENT = (f"ProtonVPN/{PROTONVPN_VERSION} (Linux; {distro.name()}/{distro.version()})")
