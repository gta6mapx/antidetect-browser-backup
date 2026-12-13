"""Vendored-dependency shim.

Inserts the repository's ``vendor/`` directory at the front of ``sys.path``
so every module can ``import camoufox`` / ``import browserforge`` from the
vendored copies without installing anything from pip.

Usage (must be the FIRST import in any module that needs vendored code)::

    from src import _vendor  # noqa: F401  (or: import src._vendor)
    from camoufox.sync_api import Camoufox

Convention fragility (audit 2026-12-13): ``vendor/`` at ``sys.path[0]``
means vendored packages shadow any pip-installed same-name package —
intended for patchright/camoufox/fpgen, but it also means a stray
``vendor/requests`` would shadow the real requests. Never vendor a
package whose name collides with a pip dependency in requirements.txt.
Nothing enforces the "first import" rule (no lint config); a module
that imports a vendored name without this shim fails only at runtime
on a machine where the pip package is absent — i.e. the PC. When
adding a vendored import, add the shim import above it.
"""

import os
import sys

_VENDOR_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vendor")
_VENDOR_DIR = os.path.normpath(_VENDOR_DIR)

if _VENDOR_DIR not in sys.path:
    sys.path.insert(0, _VENDOR_DIR)
