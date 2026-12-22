"""Vercel entrypoint.

Vercel's Python runtime loads this file as a top-level module by path, so
the project root may not be on ``sys.path``. Insert it explicitly before
importing the application packages (``firewall`` and ``app``), which are
regular packages at the project root.
"""

import os
import sys

_ROOT = os.path.dirname(os.path.abspath(__file__))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from firewall.proxy import app  # noqa: E402,F401

__all__ = ["app"]
