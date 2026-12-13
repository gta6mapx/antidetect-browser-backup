"""Build identification for the running dashboard.

The PC install is a git clone (see pc/update.bat), so the build is the
short SHA of HEAD in the repo root. Phase 5 / E16: the line must not
lie — a dirty working tree (ZIP paste over a clone, local edits) is
labelled ``<sha>+dirty``, and a tree with no ``.git`` at all (pure ZIP
install) is labelled ``zip (no git)`` instead of a stale SHA or a bare
"unknown" that looks like a version. Resolved once per process and
cached; any failure falls back to ``"unknown"`` — the dashboard must
never fail to start over this.
"""

import os
import re
import subprocess

_SHORT_SHA = re.compile(r"^[0-9a-f]{7,40}$")

_cached = None


def repo_root() -> str:
    """Absolute path of the repository root (parent of ``src/``)."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _git(root, *args):
    proc = subprocess.run(
        ["git", *args], cwd=root,
        capture_output=True, text=True, timeout=5)
    return proc


def resolve_build_commit(root=None) -> str:
    """Return the honest build label for *root* (default: repo root).

    ``<short-sha>`` for a clean checkout, ``<short-sha>+dirty`` when
    tracked files differ from HEAD or untracked files exist (ZIP
    paste), ``zip (no git)`` when there is no ``.git``, ``unknown``
    when git itself fails. Never raises.
    """
    root = root or repo_root()
    if not os.path.exists(os.path.join(root, ".git")):
        return "zip (no git)"
    try:
        proc = _git(root, "rev-parse", "--short", "HEAD")
    except Exception:
        return "unknown"
    if proc.returncode != 0:
        return "unknown"
    sha = (proc.stdout or "").strip()
    if not _SHORT_SHA.match(sha):
        return "unknown"
    try:
        status = _git(root, "status", "--porcelain")
    except Exception:
        return sha + "+dirty?"  # cleanliness unverified, never "clean"
    if status.returncode != 0:
        return sha + "+dirty?"
    if (status.stdout or "").strip():
        return sha + "+dirty"
    return sha


def get_build_commit() -> str:
    """Cached build label for this process (see resolve_build_commit)."""
    global _cached
    if _cached is None:
        _cached = resolve_build_commit()
    return _cached
