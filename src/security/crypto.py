"""Symmetric encryption for sensitive strings at rest.

A single master Fernet key lives at the data home's ``.master.key`` file
(see :mod:`src.paths`, which honors ``ANTIDETECT_HOME``). The key file is
created with mode ``0o600`` (owner-only read/write) on first use. Callers
mark ciphertext with the ``"enc:"`` prefix via :func:`is_encrypted` before
decrypting; plaintext values without the prefix are treated as
legacy/unencrypted and returned untouched by the caller's decryption path.

Key rotation
------------
Rotating the master key is a two-step operation provided by this module:

1. :func:`rotate_key` re-encrypts every ``"enc:"`` value (proxy
   passwords, persona proxy secrets, cookie_json, settings secrets,
   TOTP and webhook secrets) from ``old_key`` to ``new_key``. This is
   the dangerous step:
   run it BEFORE replacing the key file, while both keys are known.
2. :func:`replace_master_key` writes ``new_key`` to the key file
   (mode ``0o600``). Back up the old key file first — if rotation is
   interrupted between the two steps, the old key file is your only way
   back.

See ``SECURITY.md`` (repo root) for the full key model and the rotation
procedure, and ``python -m src.cli key-rotate --help`` for the CLI.
"""

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import os
import sqlite3
from typing import Union

from cryptography.fernet import Fernet, InvalidToken

from src import paths as _paths

#: Prefix marking a stored value as encrypted by this module.
_ENC_PREFIX = "enc:"

#: Accepted key types for the rotation helpers (bytes or ASCII str).
_KeyLike = Union[bytes, str]


def _key_path() -> str:
    """Master key path, honoring ANTIDETECT_HOME (see src.paths)."""
    return _paths.master_key_path()


def _as_bytes(key: _KeyLike, what: str) -> bytes:
    """Coerce a Fernet key to bytes, validating its format."""
    raw = key.encode("ascii") if isinstance(key, str) else key
    if not isinstance(raw, (bytes, bytearray)):
        raise TypeError("%s must be bytes or ASCII str, got %s"
                        % (what, type(key).__name__))
    try:
        Fernet(bytes(raw))  # validates base64 + length
    except Exception as exc:
        raise ValueError("%s is not a valid Fernet key: %s" % (what, exc))
    return bytes(raw)


def _valid_key(data) -> bool:
    try:
        Fernet(bytes(data))
        return True
    except Exception:
        return False


def get_or_create_key() -> bytes:
    """Return the master Fernet key, creating it on first use.

    L6-10: an existing file is VALIDATED. A crash between the
    O_EXCL create and the write used to leave an empty key file
    that bricked every encrypt/decrypt with a raw Fernet
    ValueError forever. Now: empty/corrupt + no ciphertext ->
    regenerate (corrupt file preserved as ``.master.key.corrupt*``);
    empty/corrupt + ciphertext -> explicit restore error, never
    a silent replacement that orphans the data.
    """
    key_path = _key_path()
    if os.path.exists(key_path):
        # A first-boot winner may be mid-write: wait briefly for
        # a valid key before declaring the file corrupt.
        import time as _time
        data = b""
        for _ in range(50):
            try:
                with open(key_path, "rb") as fh:
                    data = fh.read().strip()
            except OSError:
                data = b""
            if _valid_key(data):
                try:
                    os.chmod(key_path, 0o600)
                except OSError:
                    pass
                return data
            _time.sleep(0.02)
        if _ciphertext_present():
            raise RuntimeError(
                "master key file is empty/corrupt but encrypted "
                "data exists; refusing to generate a new key that "
                "would orphan it — restore .master.key from backup")
        # No ciphertext: safe to regenerate. Rename the corrupt
        # file aside first so only one process owns recovery.
        aside = key_path + ".corrupt"
        if os.path.exists(aside):
            aside = "%s.corrupt-%d" % (key_path, os.getpid())
        try:
            os.rename(key_path, aside)
        except OSError:
            # Another process is recovering/creating; re-read.
            try:
                with open(key_path, "rb") as fh:
                    data = fh.read().strip()
            except OSError:
                data = b""
            if _valid_key(data):
                return data
            raise RuntimeError(
                "master key file is empty/corrupt and could not "
                "be regenerated; restore .master.key from backup")
    # M6: a deleted key must not silently mint a replacement that
    # orphans every existing ciphertext.
    if _ciphertext_present():
        raise RuntimeError(
            "master key file is missing but encrypted data exists; "
            "refusing to generate a new key that would orphan it — "
            "restore .master.key from backup")
    os.makedirs(os.path.dirname(key_path), exist_ok=True)
    key = Fernet.generate_key()
    try:
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        # Lost the first-boot race: the winner's key is the key.
        # It may still be mid-write; wait briefly for valid content.
        import time as _time
        for _ in range(50):
            try:
                with open(key_path, "rb") as fh:
                    data = fh.read().strip()
            except OSError:
                data = b""
            if _valid_key(data):
                return data
            _time.sleep(0.02)
        raise RuntimeError(
            "master key file exists but is empty/corrupt; "
            "restore .master.key from backup")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(key)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    os.chmod(key_path, 0o600)
    return key

def _store_db_paths():
    paths = [_paths.profiles_db(), _proxies_db_path()]
    try:
        from src.api.keys import _api_db_path
        paths.append(_api_db_path())
    except Exception:
        pass
    return [p for p in dict.fromkeys(paths) if p and os.path.exists(p)]


def _ciphertext_present():
    for db_path in _store_db_paths():
        for candidate in (db_path, db_path + "-wal"):
            try:
                with open(candidate, "rb") as fh:
                    if b"enc:" in fh.read():
                        return True
            except OSError:
                continue
    return False


def _fernet() -> Fernet:
    """Build a Fernet instance from the master key."""
    return Fernet(get_or_create_key())


def encrypt_str(plaintext: "str | None") -> "str | None":
    """Encrypt a string with the master key.

    Args:
        plaintext: The string to encrypt. ``None`` passes through.

    Returns:
        ``None`` if ``plaintext`` is ``None``; otherwise the Fernet
        token as a ``str`` (the caller is responsible for adding the
        ``"enc:"`` marker prefix when persisting).
    """
    if plaintext is None:
        return None
    return _fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_str(token: "str | None") -> "str | None":
    """Decrypt a Fernet token produced by :func:`encrypt_str`.

    Args:
        token: The token string. ``None`` passes through.

    Returns:
        The decrypted plaintext, or ``None`` if ``token`` is ``None``.

    Raises:
        cryptography.fernet.InvalidToken: If the token cannot be
            decrypted with the current master key (wrong key, tampered
            or corrupt token).
    """
    if token is None:
        return None
    return _fernet().decrypt(token.encode("ascii")).decode("utf-8")


def _looks_like_fernet_token(text):
    """Structural Fernet check (version byte + framing), no decrypt.

    A genuine plaintext that merely begins ``enc:`` (M6) is not a
    token and must be encrypted as plaintext, not stored verbatim
    to fail decryption later. A structurally valid token is treated
    as ciphertext (idempotence / old-key ciphertext preservation).
    """
    import base64
    try:
        raw = base64.urlsafe_b64decode(text.encode("ascii"))
    except Exception:
        return False
    return len(raw) >= 73 and raw[0] == 0x80 and (len(raw) - 57) % 16 == 0


def encrypt_value(plaintext):
    """Encrypt with the ``enc:`` marker (idempotent; None/'' pass)."""
    if plaintext is None or plaintext == "":
        return plaintext
    if is_encrypted(plaintext) and _looks_like_fernet_token(
            plaintext[len(_ENC_PREFIX):]):
        return plaintext
    return _ENC_PREFIX + encrypt_str(str(plaintext))


def decrypt_value(value):
    """Decrypt an ``enc:`` value; legacy plaintext passes through.

    Raises InvalidToken for an enc: value that does not decrypt —
    callers that must fail closed (backup password) rely on that;
    callers reading persona secrets treat it as unreadable, never
    as plaintext.
    """
    if value is None or value == "":
        return value
    if is_encrypted(value):
        return decrypt_str(value[len(_ENC_PREFIX):])
    return value


def is_encrypted(value) -> bool:
    """Return True if ``value`` carries the ``"enc:"`` encryption marker.

    Args:
        value: Any value; non-strings return False.
    """
    return isinstance(value, str) and value.startswith(_ENC_PREFIX)


def _proxies_db_path() -> str:
    """Proxies DB path, honoring ANTIDETECT_HOME (see src.paths)."""
    return _paths.proxies_db()


def _scan_enc_values(db_path):
    """List (table, column, where_sql, params, value) for enc: strings.

    Generic over all tables/columns (M6). L6-09: WITHOUT ROWID
    tables have no rowid — the old scan silently skipped them, so
    rotation orphaned their values and replace_master_key's
    leftover check missed them too. Address rows by primary key
    when rowid is unavailable, and FAIL LOUD on a table that
    contains enc: values but cannot be addressed — never
    ``continue`` past ciphertext.
    """
    out = []
    conn = sqlite3.connect(db_path)
    try:
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%'")]
        for table in tables:
            info = conn.execute(
                'PRAGMA table_info("%s")'
                % table.replace('"', '""')).fetchall()
            cols = [r[1] for r in info]
            pk_cols = [r[1] for r in sorted(
                (r for r in info if r[5]), key=lambda r: r[5])]
            qtable = '"%s"' % table.replace('"', '""')
            for col in cols:
                qcol = '"%s"' % col.replace('"', '""')
                try:
                    rows = conn.execute(
                        "SELECT rowid, %s FROM %s"
                        % (qcol, qtable)).fetchall()
                    addressed = [("rowid = ?", (rowid,), value)
                                 for rowid, value in rows]
                except sqlite3.Error:
                    if pk_cols:
                        qpk = ", ".join(
                            '"%s"' % c.replace('"', '""')
                            for c in pk_cols)
                        rows = conn.execute(
                            "SELECT %s, %s FROM %s"
                            % (qpk, qcol, qtable)).fetchall()
                        where = " AND ".join(
                            '"%s" IS ?' % c.replace('"', '""')
                            for c in pk_cols)
                        addressed = [(where, tuple(r[:-1]), r[-1])
                                     for r in rows]
                    else:
                        rows = conn.execute(
                            "SELECT %s FROM %s"
                            % (qcol, qtable)).fetchall()
                        if any(isinstance(r[0], str)
                               and "enc:" in r[0] for r in rows):
                            raise RuntimeError(
                                "table %r column %r holds encrypted "
                                "values but has no rowid/primary "
                                "key to address them; refusing to "
                                "skip it during key rotation"
                                % (table, col))
                        continue
                for where, params, value in addressed:
                    if isinstance(value, str) and "enc:" in value:
                        out.append((table, col, where, params, value))
    finally:
        conn.close()
    return out

def rotate_key(old_key: _KeyLike, new_key: _KeyLike) -> int:
    """Re-encrypt every ``enc:`` secret from ``old_key`` to ``new_key``.

    Generic scan of every text column in the profiles/proxies/api
    stores (proxy passwords + change-IP URLs wherever they live,
    persona blob secrets, cookie_json, settings, TOTP, webhooks) —
    including enc: tokens embedded inside JSON blobs. Each DB is
    one transaction (rollback on failure); across DBs a crash can
    leave a partial rotation, which is safe to re-run (values under
    the new key are detected) and :func:`replace_master_key` refuses
    to install the new key while old-key-only values remain.
    Does NOT touch the key file.
    """
    import re as _re
    old_raw = _as_bytes(old_key, "old_key")
    new_raw = _as_bytes(new_key, "new_key")
    old_fernet, new_fernet = Fernet(old_raw), Fernet(new_raw)
    rotated = 0
    token_re = _re.compile(r"enc:[A-Za-z0-9_\-+/=]+")

    def rot_token(match):
        nonlocal rotated
        token = match.group(0)
        body = token[len(_ENC_PREFIX):]
        if not _looks_like_fernet_token(body):
            return token
        try:
            plain = old_fernet.decrypt(body.encode("ascii"))
        except Exception:
            # Already rotated in an earlier partial run? Raises
            # InvalidToken when neither key reads it (fail loud).
            new_fernet.decrypt(body.encode("ascii"))
            return token
        rotated += 1
        return _ENC_PREFIX + new_fernet.encrypt(plain).decode("ascii")

    for db_path in _store_db_paths():
        conn = sqlite3.connect(db_path)
        try:
            for table, col, where, params, value in \
                    _scan_enc_values(db_path):
                new_value = token_re.sub(rot_token, value)
                if new_value != value:
                    conn.execute(
                        'UPDATE "%s" SET "%s" = ? WHERE %s'
                        % (table.replace('"', '""'),
                           col.replace('"', '""'), where),
                        (new_value,) + tuple(params))
            conn.commit()
        except BaseException:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        finally:
            conn.close()
    return rotated


def _old_key_only_values(old_raw, new_raw):
    """Count enc: tokens readable by old but not new (rotation leftovers)."""
    import re as _re
    old_fernet, new_fernet = Fernet(old_raw), Fernet(new_raw)
    token_re = _re.compile(r"enc:([A-Za-z0-9_\-+/=]+)")
    leftovers = 0
    for db_path in _store_db_paths():
        for _table, _col, _where, _params, value in \
                _scan_enc_values(db_path):
            for body in token_re.findall(value):
                if not _looks_like_fernet_token(body):
                    continue
                try:
                    new_fernet.decrypt(body.encode("ascii"))
                    continue
                except Exception:
                    pass
                try:
                    old_fernet.decrypt(body.encode("ascii"))
                    leftovers += 1
                except Exception:
                    pass
    return leftovers


def replace_master_key(new_key: _KeyLike) -> str:
    """Write ``new_key`` to the master key file (mode ``0o600``).

    Back up the existing key file yourself BEFORE calling this (the
    ``key-rotate`` CLI does that automatically). After this call,
    :func:`encrypt_str` / :func:`decrypt_str` use the new key.

    Args:
        new_key: The replacement master key (bytes or ASCII str).

    Returns:
        The key file path written.

    Raises:
        ValueError: If ``new_key`` is not a valid Fernet key.
    """
    raw = _as_bytes(new_key, "new_key")
    key_path = _key_path()
    if os.path.exists(key_path):
        with open(key_path, "rb") as fh:
            current = fh.read().strip()
        if current != raw and not _valid_key(current) \
                and _ciphertext_present():
            raise RuntimeError(
                "refusing to replace a corrupt/empty master key "
                "while encrypted data exists; restore .master.key "
                "from backup first")
        if current and current != raw and _valid_key(current):
            # L6-09: a failed leftover scan must refuse, not
            # install the new key over unrotated values. (An
            # invalid current key cannot read anything anyway;
            # replacing it is the recovery path.)
            leftovers = _old_key_only_values(current, raw)
            if leftovers:
                raise RuntimeError(
                    "refusing to replace the master key: %d value(s) "
                    "are still encrypted under the current key; run "
                    "rotate_key first" % leftovers)
    os.makedirs(os.path.dirname(key_path), exist_ok=True)
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    os.chmod(key_path, 0o600)
    return key_path


__all__ = [
    "encrypt_str",
    "decrypt_str",
    "encrypt_value",
    "decrypt_value",
    "is_encrypted",
    "get_or_create_key",
    "rotate_key",
    "replace_master_key",
    "InvalidToken",
]
