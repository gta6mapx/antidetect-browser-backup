"""DB <-> disk storage diagnostic (round 2, Lane F; CPM cleanup pattern).

Read-only reconciliation: profile dirs on disk with no DB profile
(orphans — stranded by failed imports/deletes) and DB profiles with
no dir on disk (missing — never launched, or data lost). Nothing is
deleted here; cleanup stays an explicit operator decision.
"""

import os

from src import paths as _paths

#: Non-profile entries inside the profiles root.
_IGNORED_DIRS = frozenset({".locks"})


def _safe_name(name):
    return "".join(c if (c.isalnum() or c in "-_") else "_"
                   for c in str(name))


def _dir_size_mb(path):
    total = 0
    for root, _dirs, files in os.walk(path):
        _dirs[:] = [d for d in _dirs
                    if not os.path.islink(os.path.join(root, d))]
        for filename in files:
            if os.path.islink(os.path.join(root, filename)):
                continue
            try:
                total += os.path.getsize(os.path.join(root, filename))
            except OSError:
                pass
    return round(total / (1024 * 1024), 2)


def storage_diagnostic(profile_names, base_dir=None):
    """Reconcile ``profile_names`` (DB) against dirs under profiles root.

    Only the exact raw-name dir counts as present (L4: sanitized
    aliasing let "a b" claim dir "a_b" and vice versa, so two
    profiles could claim one dir and a missing dir read present).
    Returns
    ``{"orphan_dirs": [{name, size_mb}], "missing_dirs": [name],
    "profiles_total": n, "dirs_total": n}``.
    """
    root = base_dir or _paths.profiles_dir()
    expected = {str(name): str(name) for name in profile_names or []}
    try:
        entries = sorted(os.listdir(root))
    except OSError:
        entries = []
    dirs = [e for e in entries
            if e not in _IGNORED_DIRS
            and os.path.isdir(os.path.join(root, e))
            and not os.path.islink(os.path.join(root, e))]
    orphans = [{"name": d,
                "size_mb": _dir_size_mb(os.path.join(root, d))}
               for d in dirs if d not in expected]
    missing = [str(name) for name in (profile_names or [])
               if str(name) not in dirs]
    return {"orphan_dirs": orphans,
            "missing_dirs": missing,
            "profiles_total": len(list(profile_names or [])),
            "dirs_total": len(dirs)}
