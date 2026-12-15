"""Local user accounts with role-based access (Phase 8).

Stores users in a SQLite database at ``~/.antidetect-browser/users.db``
(the same data directory the rest of the app uses). Passwords are
hashed with PBKDF2-HMAC-SHA256 from the standard library — no new
dependencies.

Hash format: ``pbkdf2_sha256$<iterations>$<salt_hex>$<hash_hex>``

Roles: ``admin`` (everything), ``member`` (everything except user
management / key rotation), ``viewer`` (read-only).
"""

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import threading
import time

from src import paths as _paths


def _db_path() -> str:
    """Users DB path, honoring ANTIDETECT_HOME (see src.paths)."""
    return _paths.users_db()

_HASH_ALGO = "pbkdf2_sha256"
_HASH_ITERS = 600_000
_MAX_HASH_ITERS = 2_000_000
_MIN_PASSWORD_LEN = 8
_SALT_BYTES = 32

#: Roles the system understands, ordered by power.
ROLES = ("admin", "member", "viewer")


def hash_password(password: str) -> str:
    """Hash ``password`` for storage.

    Returns:
        ``"pbkdf2_sha256$<iters>$<salt_hex>$<hash_hex>"``.
    """
    if not isinstance(password, str) or not password:
        raise ValueError("password must be a non-empty string")
    salt = secrets.token_bytes(_SALT_BYTES)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, _HASH_ITERS
    )
    return "%s$%d$%s$%s" % (
        _HASH_ALGO, _HASH_ITERS, salt.hex(), digest.hex()
    )


def check_password(password: str, stored: str) -> bool:
    """Constant-time check of ``password`` against a stored hash string."""
    try:
        algo, iters, salt_hex, hash_hex = stored.split("$", 3)
    except (ValueError, AttributeError):
        return False
    if algo != _HASH_ALGO:
        return False
    try:
        iters = int(iters)
        if not (1 <= iters <= _MAX_HASH_ITERS):
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
    except ValueError:
        return False
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iters
    )
    return hmac.compare_digest(digest, expected)


class UserStore:
    """SQLite-backed user store.

    Args:
        db_path: Path to the SQLite file. Defaults to
            ``~/.antidetect-browser/users.db``.
    """

    def __init__(self, db_path: str | None = None):
        self.db_path = db_path or _db_path()
        self._lock = threading.RLock()
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._conn = sqlite3.connect(
            self.db_path, check_same_thread=False, timeout=30)
        self._conn.row_factory = sqlite3.Row
        try:
            # WAL + busy_timeout like the profile store: a previous
            # dashboard still holding the DB must not make startup
            # (or every auth check) fail/hang on "database is locked".
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA busy_timeout=30000")
        except sqlite3.Error:
            pass
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'member',
                created_at TEXT NOT NULL
            )
            """
        )
        # session_version: bumped on password change / revoke-all;
        # tokens carry the version they were minted under (D7).
        cols = {r["name"] for r in self._conn.execute(
            "PRAGMA table_info(users)")}
        if "session_version" not in cols:
            self._conn.execute(
                "ALTER TABLE users ADD COLUMN session_version "
                "INTEGER NOT NULL DEFAULT 0")
        # Case-insensitive uniqueness at the DB level too (lane1):
        # binary UNIQUE let Admin/admin coexist under concurrency.
        try:
            self._conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS "
                "users_username_nocase ON users "
                "(username COLLATE NOCASE)")
            self._conn.commit()
        except sqlite3.Error:
            # Pre-existing case-variant duplicates: index cannot
            # build; the store lock + NOCASE check still prevents
            # new ones. Operator must merge duplicates manually.
            self._conn.rollback()
        self._conn.commit()
        self._chmod_files()

    # -- helpers ------------------------------------------------------
    def _now(self) -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    def _chmod_files(self):
        # WAL/SHM carry the same password hashes as the DB (lane1).
        for suffix in ("", "-wal", "-shm"):
            try:
                os.chmod(self.db_path + suffix, 0o600)
            except OSError:
                pass
        parent = os.path.dirname(os.path.abspath(self.db_path))
        if parent == os.path.abspath(_paths.data_dir()):
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass

    @staticmethod
    def _row_to_public(row) -> dict:
        """User dict for API output (never includes the password hash)."""
        return {
            "username": row["username"],
            "role": row["role"],
            "created_at": row["created_at"],
        }

    # -- public API ---------------------------------------------------
    def _count_impl(self) -> int:
        """Number of users in the store."""
        cur = self._conn.execute("SELECT COUNT(*) AS n FROM users")
        return int(cur.fetchone()["n"])

    def _create_user_impl(self, username: str, password: str,
                    role: str = "member") -> dict:
        """Create a user. Raises ``ValueError`` on bad input, ``KeyError``
        when the username already exists.

        Returns the public user dict.
        """
        username = (username or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", username or ""):
            raise ValueError(
                "username must be 1-64 chars of letters, digits, "
                "underscore, dot or hyphen")
        if not password:
            raise ValueError("password must be non-empty")
        # NOTE: minimum length is enforced at the HTTP layer
        # (create-user endpoint) + change_password; the store is
        # also the first-boot seed path.
        # Username uniqueness is case-insensitive (Admin != a second
        # account distinct from admin); stored spelling is kept.
        try:
            self._get_user_impl(username)
        except KeyError:
            pass
        else:
            raise KeyError("user '%s' already exists" % username)
        if role not in ROLES:
            raise ValueError("role must be one of %s" % (list(ROLES),))
        try:
            cur = self._conn.execute(
                "INSERT INTO users (username, password_hash, role, created_at)"
                " VALUES (?, ?, ?, ?)",
                (username, hash_password(password), role, self._now()),
            )
        except sqlite3.IntegrityError:
            raise KeyError("user '%s' already exists" % username)
        self._conn.commit()
        return self._get_user_impl(username)

    def _get_user_impl(self, username: str) -> dict:
        """Public user dict; raises ``KeyError`` when unknown."""
        cur = self._conn.execute(
            "SELECT username, role, created_at FROM users WHERE username = ? COLLATE NOCASE",
            (username,),
        )
        row = cur.fetchone()
        if row is None:
            raise KeyError("unknown user '%s'" % username)
        return dict(row)

    # Precomputed-shape dummy hash: unknown users pay the same
    # PBKDF2 cost as known ones (timing enumeration oracle, D7).
    _DUMMY_HASH = None

    def _verify_login_impl(self, username: str, password: str) -> str | None:
        """Check credentials. Returns the user's role on success, ``None``
        on failure (unknown user or wrong password)."""
        cur = self._conn.execute(
            "SELECT password_hash, role FROM users WHERE username = ? COLLATE NOCASE",
            ((username or "").strip(),),
        )
        row = cur.fetchone()
        if row is None:
            if UserStore._DUMMY_HASH is None:
                UserStore._DUMMY_HASH = hash_password(
                    "dummy-" + secrets.token_hex(8))
            check_password(password or "", UserStore._DUMMY_HASH)
            return None
        if not check_password(password or "", row["password_hash"]):
            return None
        return row["role"]

    def _session_version_impl(self, username: str) -> int:
        cur = self._conn.execute(
            "SELECT session_version FROM users WHERE username = ? COLLATE NOCASE",
            ((username or "").strip(),))
        row = cur.fetchone()
        return int(row["session_version"]) if row else -1

    def _change_password_impl(self, username: str, current: str,
                        new: str) -> bool:
        """Change own password after verifying the current one.

        Bumps session_version: every existing session (including
        the caller's other browsers) is revoked; the caller gets a
        fresh token from the endpoint. Returns False on a wrong
        current password / unknown user.
        """
        if not new or len(new) < 8:
            raise ValueError(
                "new password must be at least 8 characters")
        cur = self._conn.execute(
            "SELECT password_hash FROM users WHERE username = ? COLLATE NOCASE",
            ((username or "").strip(),))
        row = cur.fetchone()
        if row is None:
            check_password(current or "", hash_password("dummy"))
            return False
        if not check_password(current or "", row["password_hash"]):
            return False
        if new == current:
            raise ValueError(
                "new password must differ from the current password")
        self._conn.execute(
            "UPDATE users SET password_hash = ?, "
            "session_version = session_version + 1 "
            "WHERE username = ? COLLATE NOCASE",
            (hash_password(new), (username or "").strip()))
        self._conn.commit()
        return True

    def _revoke_sessions_impl(self, username: str) -> bool:
        """Revoke all sessions for a user (logout-everywhere)."""
        cur = self._conn.execute(
            "UPDATE users SET session_version = session_version + 1 "
            "WHERE username = ? COLLATE NOCASE", ((username or "").strip(),))
        self._conn.commit()
        return cur.rowcount > 0

    def _list_users_impl(self) -> list[dict]:
        """All users as public dicts (no password hashes), sorted by name."""
        cur = self._conn.execute(
            "SELECT username, role, created_at FROM users ORDER BY username"
        )
        return [dict(r) for r in cur.fetchall()]

    def _delete_user_impl(self, username: str) -> bool:
        """Delete a user. Returns True when a row was removed."""
        cur = self._conn.execute(
            "DELETE FROM users WHERE username = ? COLLATE NOCASE", ((username or "").strip(),)
        )
        self._conn.commit()
        return cur.rowcount > 0

    def _set_role_impl(self, username: str, role: str) -> bool:
        """Change a user's role. Raises ``ValueError`` for an unknown role;
        returns False when the user does not exist."""
        if role not in ROLES:
            raise ValueError("role must be one of %s" % (list(ROLES),))
        cur = self._conn.execute(
            "UPDATE users SET role = ? WHERE username = ? COLLATE NOCASE",
            (role, (username or "").strip()),
        )
        self._conn.commit()
        return cur.rowcount > 0

    # -- locked public API (lane1: _lock was defined, never used;
    # concurrent case-variant creates made duplicate admins) ------
    def count(self, *args, **kwargs):
        with self._lock:
            result = self._count_impl(*args, **kwargs)
            self._chmod_files()
            return result
    def create_user(self, *args, **kwargs):
        with self._lock:
            result = self._create_user_impl(*args, **kwargs)
            self._chmod_files()
            return result
    def get_user(self, *args, **kwargs):
        with self._lock:
            result = self._get_user_impl(*args, **kwargs)
            self._chmod_files()
            return result
    def verify_login(self, *args, **kwargs):
        with self._lock:
            result = self._verify_login_impl(*args, **kwargs)
            self._chmod_files()
            return result
    def session_version(self, *args, **kwargs):
        with self._lock:
            result = self._session_version_impl(*args, **kwargs)
            self._chmod_files()
            return result
    def change_password(self, *args, **kwargs):
        with self._lock:
            result = self._change_password_impl(*args, **kwargs)
            self._chmod_files()
            return result
    def revoke_sessions(self, *args, **kwargs):
        with self._lock:
            result = self._revoke_sessions_impl(*args, **kwargs)
            self._chmod_files()
            return result
    def list_users(self, *args, **kwargs):
        with self._lock:
            result = self._list_users_impl(*args, **kwargs)
            self._chmod_files()
            return result
    def delete_user(self, *args, **kwargs):
        with self._lock:
            result = self._delete_user_impl(*args, **kwargs)
            self._chmod_files()
            return result
    def set_role(self, *args, **kwargs):
        with self._lock:
            result = self._set_role_impl(*args, **kwargs)
            self._chmod_files()
            return result

    def delete_user_guarded(self, username):
        """Atomically delete unless last admin. Returns
        'deleted'|'missing'|'last_admin' (lane1 check-then-act)."""
        with self._lock:
            try:
                target = self._get_user_impl(username)
            except KeyError:
                return "missing"
            if target["role"] == "admin" and sum(
                    1 for u in self._list_users_impl()
                    if u["role"] == "admin") <= 1:
                return "last_admin"
            self._delete_user_impl(username)
            self._chmod_files()
            return "deleted"

    def set_role_guarded(self, username, role):
        """Atomically set role unless demoting last admin.
        Returns 'ok'|'missing'|'last_admin'."""
        if role not in ROLES:
            raise ValueError("role must be one of %s" % (list(ROLES),))
        with self._lock:
            try:
                target = self._get_user_impl(username)
            except KeyError:
                return "missing"
            if target["role"] == "admin" and role != "admin" and sum(
                    1 for u in self._list_users_impl()
                    if u["role"] == "admin") <= 1:
                return "last_admin"
            self._set_role_impl(username, role)
            self._chmod_files()
            return "ok"
