"""HMAC-signed session tokens for the local GUI backend (Phase 8).

Cookie name: ``ad_session``. The token is
``base64url(payload) + "." + hex(HMAC-SHA256(secret, body))`` where the
payload is JSON ``{"u": username, "exp": epoch_seconds, "n": nonce}``.

The 32-byte signing secret lives at
``~/.antidetect-browser/.session.key``, created with mode ``0o600`` on
first use. Tokens default to a 12-hour lifetime. Standard library only
(``hmac`` + ``secrets``).
"""

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import base64
import hashlib
import hmac
import json
import os
import secrets
import tempfile
import threading
import time

from src import paths as _paths


def _secret_path() -> str:
    """Session secret path, honoring ANTIDETECT_HOME (see src.paths)."""
    return _paths.session_key_path()

#: Name of the session cookie issued by POST /api/login.
COOKIE_NAME = "ad_session"

#: Default session lifetime (hours).
SESSION_TTL_HOURS = 12


_secret_lock = threading.Lock()


def _read_secret(secret_path):
    try:
        with open(secret_path, "rb") as fh:
            data = fh.read().strip()
    except OSError:
        return None
    if not data:
        return None
    # Current format: 64 hex chars. Legacy format: raw 32 bytes
    # (whose leading/trailing whitespace bytes .strip() could eat —
    # one more reason the hex form replaced it).
    if len(data) == 64:
        try:
            return bytes.fromhex(data.decode("ascii"))
        except (ValueError, UnicodeDecodeError):
            pass
    # Legacy raw secret: only a full-strength (>=32 byte) value is
    # acceptable. A truncated/weak file must never sign tokens
    # (lane1: 1-byte secret forged admin); returning None makes
    # get_or_create_secret regenerate only when no valid secret
    # exists -- but a weak file present means tamper/corruption,
    # so refuse loudly instead of silently rotating (which would
    # just log everyone out with no explanation).
    if len(data) >= 32:
        return data
    raise RuntimeError(
        "session secret file is corrupt/weak (%d bytes); delete "
        ".session.key in the data folder and restart to mint a "
        "new one (all sessions will need to log in again)"
        % len(data))


def get_or_create_secret() -> bytes:
    """Return the session signing secret, creating it (0o600) on first use.

    First write is atomic (improvement #19): the secret is written to a
    temp file in the same directory, fsynced, then ``os.replace``d into
    place, all under a process lock with a re-read inside it. A
    concurrent first-boot caller therefore never observes a missing,
    empty or half-written secret (the old O_EXCL create-then-write
    left a window where a second reader saw an empty file and minted
    tokens signed with a different/empty secret -> spurious 401s).
    Cross-process first boots converge too: the loser of the replace
    race re-reads and returns the winner's secret.
    """
    secret_path = _secret_path()
    existing = _read_secret(secret_path)
    if existing is not None:
        return existing
    with _secret_lock:
        existing = _read_secret(secret_path)
        if existing is not None:
            return existing
        parent = os.path.dirname(secret_path) or "."
        os.makedirs(parent, exist_ok=True)
        secret = secrets.token_bytes(32)
        fd, tmp_path = tempfile.mkstemp(prefix=".session-", dir=parent)
        try:
            os.chmod(tmp_path, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(secret.hex().encode("ascii"))
                fh.flush()
                os.fsync(fh.fileno())
            # Another process may have won while we wrote: keep theirs
            # so every process signs with the same secret.
            existing = _read_secret(secret_path)
            if existing is not None:
                return existing
            os.replace(tmp_path, secret_path)
            tmp_path = None
            try:
                os.chmod(secret_path, 0o600)
            except OSError:
                pass
            # Return what is on disk (a racing replace may have
            # landed after ours).
            return _read_secret(secret_path) or secret
        finally:
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass


_revoked_nonces = {}
_revoked_lock = threading.Lock()
_revoked_loaded_for = None
_revoked_mtime = None
_revoked_unreadable = False


def _revoked_path():
    return os.path.join(os.path.dirname(_secret_path()),
                        ".revoked_sessions.json")


def _load_revoked():
    """Load persisted logout denylist (survives dashboard restart).

    Reloads on mtime change (a second instance's revocations are
    honoured), parses per-entry (one malformed row never voids
    the whole list), and fails CLOSED when the file exists but
    cannot be read/parsed at all (lane1).
    """
    global _revoked_loaded_for, _revoked_mtime, _revoked_unreadable
    path = _revoked_path()
    try:
        mtime = os.stat(path).st_mtime_ns
    except OSError:
        mtime = None
    if _revoked_loaded_for == path and _revoked_mtime == mtime:
        return
    _revoked_loaded_for = path
    _revoked_mtime = mtime
    if mtime is None:
        _revoked_unreadable = False
        return
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            raise ValueError("denylist is not an object")
    except Exception:
        _revoked_unreadable = True
        return
    _revoked_unreadable = False
    now = int(time.time())
    for key, value in data.items():
        try:
            exp = int(value)
        except (TypeError, ValueError):
            continue
        if exp > now:
            _revoked_nonces[str(key)] = exp


def _save_revoked():
    try:
        path = _revoked_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(_revoked_nonces, fh)
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    except OSError:
        pass


def revoke_token(token: str | None) -> None:
    """Denylist one token (logout actually revokes, D7)."""
    if not token:
        return
    payload = verify_session_token(token, _check_revoked=False)
    if payload and payload.get("n"):
        with _revoked_lock:
            _load_revoked()
            _revoked_nonces[payload["n"]] = payload.get("exp", 0)
            now = int(time.time())
            for nonce in [n for n, exp in _revoked_nonces.items()
                          if exp < now]:
                _revoked_nonces.pop(nonce, None)
            _save_revoked()


def create_session_token(username: str,
                         ttl_hours: float = SESSION_TTL_HOURS,
                         session_version: int = 0) -> str:
    """Create a signed session token for ``username``.

    Args:
        username: The authenticated username.
        ttl_hours: Token lifetime; defaults to 12 hours.

    Returns:
        The ``body.signature`` token string.
    """
    username = (username or "").strip()
    if not username:
        raise ValueError("username must be non-empty")
    payload = {
        "u": username,
        "exp": int(time.time()) + int(ttl_hours * 3600),
        "n": secrets.token_hex(8),
        "v": int(session_version or 0),
    }
    body = base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    sig = hmac.new(get_or_create_secret(), body.encode("ascii"),
                   hashlib.sha256).hexdigest()
    return body + "." + sig


def verify_session_token(token: str | None,
                         _check_revoked: bool = True) -> dict | None:
    """Verify a token.

    Returns:
        The payload dict (``u``, ``exp``, ``n``) when the signature is
        valid and the token has not expired; otherwise ``None``.
    """
    if not token or "." not in token:
        return None
    body, _, sig = token.rpartition(".")
    try:
        body_bytes = body.encode("ascii")
        sig_bytes = sig.encode("ascii")
    except (UnicodeEncodeError, AttributeError):
        return None
    expected = hmac.new(get_or_create_secret(), body_bytes,
                        hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected.encode("ascii"), sig_bytes):
        return None
    try:
        payload = json.loads(
            base64.urlsafe_b64decode(body.encode("ascii")).decode("utf-8")
        )
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    exp = payload.get("exp")
    if not isinstance(exp, int) or exp < int(time.time()):
        return None
    if not payload.get("u"):
        return None
    if _check_revoked:
        with _revoked_lock:
            _load_revoked()
            if _revoked_unreadable:
                return None
            if payload.get("n") in _revoked_nonces:
                return None
    return payload
