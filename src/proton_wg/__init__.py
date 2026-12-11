"""Download WireGuard configs for ProtonVPN servers."""

import sys
from pathlib import Path

__version__ = "1.0.0"

# The Proton libraries are not installed from PyPI: scripts/fetch_proton_libs.sh copies them into vendor/.
# Making that directory importable here keeps `pip install -e .` and `python -m proton_wg` working from a checkout.
_VENDOR_DIR = Path(__file__).resolve().parents[2] / "vendor"
if (_VENDOR_DIR.is_dir() and str(_VENDOR_DIR) not in sys.path):
    sys.path.insert(0, str(_VENDOR_DIR))
