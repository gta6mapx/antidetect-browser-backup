"""Build identification for the running dashboard.

The PC install is a git clone (see pc/update.bat), so the build is the
short SHA of HEAD in the repo root. Resolved once per process and
cached; any failure (no git, not a checkout, git error) falls back to
``"unknown"`` — the dashboard must never fail to start over this.
"""

import os
import re
import subprocess

_SHORT_SHA = re.compile(r"^[0-9a-f]{7,40}$")

_cached = None


def repo_root() -> str:
    """Absolute path of the repository root (parent of ``src/``)."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def resolve_build_commit(root=None) -> str:
    """Return the short git SHA of HEAD in *root* (default: repo root).

    Returns ``"unknown"`` when git is missing, *root* is not a git
    checkout, or git fails for any reason. Never raises.
    """
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=root or repo_root(),
            capture_output=True, text=True, timeout=5,
        )
    except Exception:
        return "unknown"
    if proc.returncode != 0:
        return "unknown"
    sha = (proc.stdout or "").strip()
    return sha if _SHORT_SHA.match(sha) else "unknown"


def get_build_commit() -> str:
    """Cached build commit for this process (see resolve_build_commit)."""
    global _cached
    if _cached is None:
        _cached = resolve_build_commit()
    return _cached
