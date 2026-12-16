"""Central home-directory resolution for all user data.

Every module that touches user data (databases, profile session dirs,
backups, cookie exports, templates, RPA state, sync state, the master
encryption key) resolves paths through this module so the
``ANTIDETECT_HOME`` environment variable is honored everywhere.

Resolution order for the data home:

1. ``ANTIDETECT_HOME`` when set and non-empty — wins unconditionally.
2. Legacy ``~/.antidetect-browser`` when that directory already exists,
   so data written by earlier versions (profiles, proxies, master key)
   keeps working without any migration step.
3. ``~/.antidetect`` otherwise (fresh installs follow the Phase 8 spec).

All helpers return ``str`` paths and resolve the environment on every
call, so changing ``ANTIDETECT_HOME`` between calls is honored (tests
rely on this; do NOT cache the result at module import time).
"""

import os
import re

#: Name of the environment variable overriding the data home.
ENV_VAR = "ANTIDETECT_HOME"

#: Data-home used for fresh installs when neither ANTIDETECT_HOME nor the
#: legacy directory applies.
_DEFAULT_DIRNAME = ".antidetect"

#: Data-home written by versions before Phase 8; kept working when present.
_LEGACY_DIRNAME = ".antidetect-browser"


def _home() -> str:
    """Return the user's home directory."""
    return os.path.expanduser("~")


def data_dir() -> str:
    """Return the root data directory for all user data.

    Honors ``ANTIDETECT_HOME``; falls back to the legacy
    ``~/.antidetect-browser`` when it already exists, else ``~/.antidetect``.
    Does not create anything.
    """
    override = (os.environ.get(ENV_VAR) or "").strip()
    if override:
        return os.path.abspath(os.path.expanduser(override))
    default = os.path.join(_home(), _DEFAULT_DIRNAME)
    legacy = os.path.join(_home(), _LEGACY_DIRNAME)
    # An established default home (has data) wins over a legacy dir
    # that appears later (old-version run / stray folder): flipping
    # would orphan the active DBs/keys (lane1). Legacy only wins
    # when the default home has no data yet.
    # Lane5: "has data" means RECOGNIZED data, not any entry — a
    # stray file (.DS_Store, a dropped download, an empty folder)
    # in ~/.antidetect used to flip resolution away from the
    # legacy home and hide every legacy profile.
    _DATA_FILES = ("profiles.db", "proxies.db", "users.db",
                   ".master.key", ".session.key", ".admin_seed")
    _DATA_DIRS = ("profiles", "backups", "cookie-exports",
                  "templates", "rpa", "sync", "logs")

    def _has_data(path):
        try:
            if not os.path.isdir(path):
                return False
            for name in _DATA_FILES:
                try:
                    if os.path.getsize(os.path.join(path, name)) > 0:
                        return True
                except OSError:
                    continue
            for name in _DATA_DIRS:
                sub = os.path.join(path, name)
                try:
                    if os.path.isdir(sub) and os.listdir(sub):
                        return True
                except OSError:
                    continue
            return False
        except OSError:
            return False
    if _has_data(default):
        return default
    if os.path.isdir(legacy):
        return legacy
    return default


def ensure_data_dir() -> str:
    """Create the data home owner-only (0700) and return it."""
    path = data_dir()
    os.makedirs(path, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def _under(*parts: str, create: bool = False) -> str:
    """Join ``parts`` under :func:`data_dir`, optionally creating it."""
    path = os.path.join(data_dir(), *parts)
    if create:
        os.makedirs(path, exist_ok=True)
    return path


# -- databases ------------------------------------------------------------

def profiles_db() -> str:
    """Path of the profiles SQLite database."""
    return _under("profiles.db")


def proxies_db() -> str:
    """Path of the proxies SQLite database (encrypted passwords live here)."""
    return _under("proxies.db")


def master_key_path() -> str:
    """Path of the Fernet master key file (mode 0o600)."""
    return _under(".master.key")


def users_db() -> str:
    """Path of the dashboard users SQLite database."""
    return _under("users.db")


def session_key_path() -> str:
    """Path of the dashboard session-signing secret (mode 0o600)."""
    return _under(".session.key")


def admin_seed_path() -> str:
    """Path of the first-boot admin seed marker file (mode 0o600)."""
    return _under(".admin_seed")


# -- directories ----------------------------------------------------------

def profiles_dir(create: bool = False) -> str:
    """Root dir of per-profile Camoufox user-data dirs (``profiles/<name>/``)."""
    return _under("profiles", create=create)


def profile_dir(name: str) -> str:
    """Session dir for one profile (does not create it).

    Deliberately does NOT validate: pre-existing (grandfathered)
    profiles with legacy names must stay reachable for launch/delete.
    New names are gated by :func:`validate_profile_name` at every
    creation/restore entry point (Phase 1 / C2).
    """
    return os.path.join(profiles_dir(), name)


#: Windows reserved device names (case-insensitive, with or without an
#: extension: "CON", "con.txt" and "COM1" all alias a device on NTFS).
_WINDOWS_DEVICE_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {"COM%d" % i for i in range(0, 10)}
    | {"LPT%d" % i for i in range(0, 10)})

#: Characters that can never appear in a profile name: path separators
#: (traversal), the Windows-forbidden set, and control characters.
_PROFILE_NAME_FORBIDDEN = re.compile(r'[/\\:*?"<>|\x00-\x1f\x7f]')

#: UI maxlength for the name field; keep the server contract identical.
PROFILE_NAME_MAX_LEN = 100


def validate_profile_name(name) -> str:
    """Validate a NEW profile name; return it unchanged or raise.

    A profile name is a path component (``profiles/<name>/`` session
    dir + extensions), so it must be safe on Windows/NTFS as well as
    POSIX (Phase 1 / C2). Rejected: non-strings, empty/whitespace-only,
    ``.``/``..``, path separators and ``..`` traversal, the Windows
    forbidden set ``\\ / : * ? " < > |``, control characters, leading
    or trailing spaces, trailing dots (NTFS strips them, aliasing
    another dir), Windows device names (CON/PRN/AUX/NUL/COM0-9/LPT0-9,
    with or without extension), and names over
    :data:`PROFILE_NAME_MAX_LEN` characters. Internal spaces and
    non-ASCII letters stay valid ("gta6 germany" is a real profile).
    Case-variant collisions with existing profiles are checked by the
    profile manager, which owns the existing-name set.
    """
    if not isinstance(name, str) or not name.strip():
        raise ValueError("profile name must be a non-empty string")
    if len(name) > PROFILE_NAME_MAX_LEN:
        raise ValueError(
            "profile name is too long (max %d characters)"
            % PROFILE_NAME_MAX_LEN)
    if name != name.strip():
        raise ValueError(
            "profile name must not start or end with a space")
    if name.endswith("."):
        raise ValueError("profile name must not end with a dot")
    if name in (".", "..") or ".." in name.replace("\\", "/").split("/"):
        raise ValueError("profile name must not contain '..'")
    if _PROFILE_NAME_FORBIDDEN.search(name):
        raise ValueError(
            "profile name must not contain path separators or any of "
            '\\ / : * ? " < > |')
    stem = name.split(".", 1)[0].strip().upper()
    if stem in _WINDOWS_DEVICE_NAMES:
        raise ValueError(
            "profile name %r is a reserved Windows device name" % name)
    return name


def backups_dir(create: bool = False) -> str:
    """Root dir for session backup zips (``backups/<name>/``)."""
    return _under("backups", create=create)


def cookie_exports_dir(create: bool = False) -> str:
    """Dir where ``cookies export`` writes files."""
    return _under("cookie-exports", create=create)


def templates_dir(create: bool = False) -> str:
    """Dir holding bulk-import JSON templates."""
    return _under("templates", create=create)


def rpa_dir(create: bool = False) -> str:
    """Root dir for RPA runtime state (recordings, run artifacts)."""
    return _under("rpa", create=create)


def sync_dir(create: bool = False) -> str:
    """Root dir for sync-session bookkeeping (CLI pidfiles)."""
    return _under("sync", create=create)
