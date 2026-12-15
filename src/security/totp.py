"""Per-profile TOTP (2FA) secrets and code generation.

Pattern port (round-2 audit): AliasMode's per-profile TOTP (Apache-2.0,
pattern only) — the secret lives server-side, the dashboard only ever
receives the current 6-digit code, never the secret.

Storage mirrors the proxy store: the base32 secret is Fernet-encrypted
with the master key (``src.security.crypto``) in a ``profile_totp``
table in profiles.db. Secrets and codes are never logged; the only
place a code leaves this module is the return value of
:meth:`TotpStore.code_for` (the GUI copy-button endpoint).

Code generation is RFC 4226 HOTP / RFC 6238 TOTP with stdlib
``hmac``/``hashlib`` — no new dependency. Accepts a raw base32 secret
(spaces/hyphens tolerated) or an ``otpauth://totp/...`` URI.
"""

import base64
import hashlib
import hmac
import os
import sqlite3
import struct
import threading
import time
import urllib.parse

import src._vendor  # noqa: F401

from src import paths as _paths

_ALGORITHMS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256,
               "SHA512": hashlib.sha512}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS profile_totp (
    profile_name TEXT PRIMARY KEY,
    secret_enc   TEXT NOT NULL,
    digits       INTEGER NOT NULL DEFAULT 6,
    period       INTEGER NOT NULL DEFAULT 30,
    algorithm    TEXT NOT NULL DEFAULT 'SHA1',
    label        TEXT,
    updated_at   REAL NOT NULL
)
"""


def normalize_secret(secret):
    """Validate + canonicalize a base32 TOTP secret (or otpauth URI).

    Returns ``(canonical_base32, options)`` where options may carry
    digits/period/algorithm/label from an otpauth URI. Raises
    ValueError (without echoing the secret) on malformed input.
    """
    options = {}
    text = str(secret or "").strip()
    if text.lower().startswith("otpauth://"):
        parsed = urllib.parse.urlparse(text)
        if (parsed.netloc or "").lower() == "hotp":
            # Counter-based: treating it as TOTP yields wrong codes.
            raise ValueError(
                "otpauth://hotp (counter-based) secrets are not "
                "supported; only totp")
        if (parsed.netloc or "").lower() not in ("totp", ""):
            raise ValueError("unsupported otpauth type")
        query = urllib.parse.parse_qs(parsed.query)
        text = (query.get("secret") or [""])[0]
        for key in ("digits", "period"):
            if query.get(key):
                try:
                    options[key] = int(query[key][0])
                except ValueError:
                    raise ValueError(
                        "otpauth %s must be a number" % key)
        if query.get("algorithm"):
            options["algorithm"] = query["algorithm"][0].upper()
        label = urllib.parse.unquote(parsed.path.lstrip("/"))
        issuer = (query.get("issuer") or [""])[0]
        options["label"] = (issuer + ":" + label).strip(":") or None
    cleaned = "".join(text.split()).replace("-", "").upper().rstrip("=")
    if not cleaned:
        raise ValueError("TOTP secret is empty")
    padded = cleaned + "=" * (-len(cleaned) % 8)
    try:
        raw = base64.b32decode(padded)
    except Exception:
        raise ValueError("TOTP secret is not valid base32")
    if len(raw) < 10:
        raise ValueError("TOTP secret is too short (min 80 bits)")
    return cleaned, options


def hotp(secret_base32, counter, digits=6, algorithm="SHA1"):
    """RFC 4226 HOTP code for ``counter`` (zero-padded string)."""
    cleaned, _ = normalize_secret(secret_base32)
    key = base64.b32decode(cleaned + "=" * (-len(cleaned) % 8))
    digest = hmac.new(key, struct.pack(">Q", int(counter)),
                      _ALGORITHMS[algorithm.upper()]).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** int(digits))).zfill(int(digits))


def totp_code(secret_base32, at=None, digits=6, period=30,
              algorithm="SHA1"):
    """RFC 6238 TOTP code at epoch ``at`` (default: now)."""
    at = time.time() if at is None else float(at)
    return hotp(secret_base32, int(at // int(period)), digits, algorithm)


class TotpStore:
    """Fernet-encrypted per-profile TOTP secrets (profiles.db)."""

    def __init__(self, db_path=None, now_fn=None):
        self._db_path = db_path or _paths.profiles_db()
        self._now = now_fn or time.time
        self._lock = threading.Lock()
        parent = os.path.dirname(os.path.abspath(self._db_path))
        os.makedirs(parent, exist_ok=True)
        # L6-21: only tighten OUR data home; a foreign db_path in
        # a shared dir must not chmod that dir 0700.
        if parent == os.path.abspath(_paths.data_dir()):
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass
        with self._connect() as conn:
            conn.execute(_SCHEMA)
            conn.commit()

    def _connect(self):
        conn = sqlite3.connect(self._db_path, timeout=30)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=30000")
        except sqlite3.Error:
            pass
        return conn

    def set_secret(self, profile_name, secret, digits=None, period=None,
                   algorithm=None, label=None):
        """Store (replacing) a profile's TOTP secret, encrypted.

        Returns the public shape ``{profile, has_totp, digits, period,
        algorithm, label}`` — never the secret.
        """
        from src.security.crypto import encrypt_str
        canonical, options = normalize_secret(secret)
        if isinstance(digits, bool) or isinstance(period, bool):
            raise ValueError("digits/period must be numbers")
        try:
            digits = int(digits if digits is not None
                         else options.get("digits") or 6)
            period = int(period if period is not None
                         else options.get("period") or 30)
        except (TypeError, ValueError):
            raise ValueError("digits/period must be numbers")
        algorithm = str(algorithm or options.get("algorithm")
                        or "SHA1").upper()
        label = label if label is not None else options.get("label")
        if digits not in (6, 7, 8):
            raise ValueError("digits must be 6, 7 or 8")
        if not 10 <= period <= 300:
            raise ValueError("period must be 10..300 seconds")
        if algorithm not in _ALGORITHMS:
            raise ValueError("algorithm must be SHA1, SHA256 or SHA512")
        # Ghost-profile guard (C14/L3): existence + not-trashed is
        # checked in the SAME write transaction as the insert, so a
        # purge/recreate between check and insert cannot leave a
        # secret the new same-name profile inherits.
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT deleted_at FROM profiles WHERE name = ?",
                    (profile_name,)).fetchone()
            except sqlite3.OperationalError:
                row = None
            if row is None:
                conn.rollback()
                raise KeyError("no profile named '%s'" % profile_name)
            if row["deleted_at"] is not None:
                conn.rollback()
                raise ValueError(
                    "profile '%s' is in trash" % profile_name)
            conn.execute(
                "INSERT OR REPLACE INTO profile_totp"
                " (profile_name, secret_enc, digits, period, algorithm,"
                "  label, updated_at) VALUES (?,?,?,?,?,?,?)",
                (profile_name, "enc:" + encrypt_str(canonical), digits,
                 period, algorithm, label, self._now()))
            conn.commit()
        return {"profile": profile_name, "has_totp": True,
                "digits": digits, "period": period,
                "algorithm": algorithm, "label": label}

    def _row(self, profile_name):
        with self._lock, self._connect() as conn:
            return conn.execute(
                "SELECT * FROM profile_totp WHERE profile_name = ?",
                (profile_name,)).fetchone()

    def has_totp(self, profile_name):
        return self._row(profile_name) is not None

    def names_with_totp(self):
        with self._lock, self._connect() as conn:
            return {r["profile_name"] for r in conn.execute(
                "SELECT profile_name FROM profile_totp")}

    def public_info(self, profile_name, include_label=False):
        """Public TOTP shape. Label (often Issuer:account@email) is
        only included for admin callers (C14)."""
        row = self._row(profile_name)
        if row is None:
            return {"profile": profile_name, "has_totp": False}
        out = {"profile": profile_name, "has_totp": True,
               "digits": row["digits"], "period": row["period"],
               "algorithm": row["algorithm"]}
        if include_label:
            out["label"] = row["label"]
        return out

    def delete_secret(self, profile_name):
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM profile_totp WHERE profile_name = ?",
                (profile_name,))
            conn.commit()
        return cur.rowcount > 0

    def code_for(self, profile_name, at=None):
        """Current code for a profile: ``{code, seconds_remaining,...}``.

        Raises KeyError when the profile has no stored secret. The code
        is returned to the caller only — never logged here.
        """
        from src.security.crypto import decrypt_str, is_encrypted
        # L3: trashed profiles do not yield codes at module level
        # either (the GUI guard is not the only caller).
        with self._connect() as conn:
            try:
                prow = conn.execute(
                    "SELECT deleted_at FROM profiles WHERE name = ?",
                    (profile_name,)).fetchone()
            except sqlite3.OperationalError:
                prow = None
        if prow is None:
            # L6-21: ghost profile (row gone, secret remains)
            # must not yield codes; mirror set_secret's guard.
            raise KeyError(profile_name)
        if prow["deleted_at"] is not None:
            raise ValueError(
                "profile '%s' is in trash" % profile_name)
        row = self._row(profile_name)
        if row is None:
            raise KeyError(profile_name)
        stored = row["secret_enc"]
        if is_encrypted(stored):
            secret = decrypt_str(stored[len("enc:"):])
        else:
            # Legacy plaintext: use once, re-encrypt in place.
            secret = stored
            try:
                from src.security.crypto import encrypt_str
                with self._lock, self._connect() as conn:
                    conn.execute(
                        "UPDATE profile_totp SET secret_enc = ? "
                        "WHERE profile_name = ?",
                        ("enc:" + encrypt_str(secret), profile_name))
                    conn.commit()
            except Exception:
                pass
        at = self._now() if at is None else float(at)
        period = int(row["period"])
        return {"profile": profile_name,
                "code": totp_code(secret, at=at, digits=row["digits"],
                                  period=period,
                                  algorithm=row["algorithm"]),
                "digits": row["digits"], "period": period,
                "seconds_remaining": period - int(at % period)}
