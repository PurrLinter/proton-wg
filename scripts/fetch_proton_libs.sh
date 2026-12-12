#!/usr/bin/env bash
# Downloads the Proton libraries this tool needs and unpacks them into vendor/proton.
# Run once from the project root:  ./scripts/fetch_proton_libs.sh
set -euo pipefail

CORE_VERSION="0.2.0"        # python-proton-core
API_CORE_VERSION="0.32.2"   # python-proton-vpn-api-core
LOGGER_VERSION="0.2.1"      # python-proton-vpn-logger

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$root/vendor"

fetch() {  # fetch <repo> <version>
    curl -fsSL "https://github.com/ProtonVPN/$1/archive/refs/tags/v$2.zip" -o "$work/$1.zip"
    unzip -q -o "$work/$1.zip" -d "$work"
    cp -a "$work/$1-$2/proton" "$root/vendor/"
}

fetch python-proton-core "$CORE_VERSION"
fetch python-proton-vpn-api-core "$API_CORE_VERSION"
fetch python-proton-vpn-logger "$LOGGER_VERSION"
# Upstream bug: dns.py uses "\d" in a non-raw string -> SyntaxWarning on Python 3.12+. Make it a raw string (idempotent).
dns_py="$root/vendor/proton/session/transports/utils/dns.py"
if [ -f "$dns_py" ]; then
    sed -i 's|re\.compile("(?!-)\[A-Z\\d-\]{1,63}(?<!-)\$"|re.compile(r"(?!-)[A-Z\\d-]{1,63}(?<!-)$"|' "$dns_py"
fi

echo "Proton libraries are in $root/vendor/proton"
