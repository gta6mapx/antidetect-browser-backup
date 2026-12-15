"""Scheduled per-profile backups: hardened archive + restore-as-new.

Pattern port (round-2 audit): Camoufox Profile Manager's scheduled
backups (MIT, pattern reimplemented) — 24h due check, retention of
7 routine + 2 before-update checkpoints, atomic publish
(.partial -> replace, 0600), restore always creates a NEW profile —
plus CloutFox's encrypted-backup slice (MIT design): AES-256-GCM with
an Argon2id-derived key, chunked stream with anti-reorder/truncation
AAD, via the already-pinned ``cryptography`` dependency.

Archive format (``.zip``, or ``.zip.enc`` when encrypted)::

    manifest.json   format/version/profile/kind/created_at, the flat
                    persona, the pinned identity (fingerprint.json
                    content), and which secrets were stripped
    data/...        the profile user-data dir, minus disposable
                    caches and root lock files

Secrets: a PLAIN archive never carries the proxy password or the TOTP
secret (stripped, and the manifest says so) — but it does carry the
browser session (cookies/logins), so files are 0600 and labelled.
An ENCRYPTED archive (password set in settings, stored only
Fernet-encrypted) may carry the proxy password so a restore is
faithful; the TOTP secret is still never included.

Restore guards (all validated BEFORE anything is extracted):
zip-slip / absolute / drive paths, Windows device names + ADS colon
+ trailing dot/space components, symlink members, duplicate members,
member-count and metadata ceilings, and a 2 GiB extracted-size budget
enforced with bounded chunk copy (a lying header or duplicate-member
zip bomb cannot exceed it). Extraction goes to a fresh directory with
exclusive mkdir and full rollback on failure; the profile row is
created only for a name that does not exist — restore NEVER
overwrites an existing profile or session dir.

Running guard: backup/restore take the per-profile on-disk lock
(owner ``backup``/``restore``); a live browser (GUI/drive/sync) makes
the operation refuse/skip instead of copying a moving session.
"""

import base64
import hashlib
import json
import os
import re
import shutil
import struct
import time
import zipfile
from datetime import datetime, timezone

import src._vendor  # noqa: F401

from src import paths as _paths

FORMAT = "antidetect-profile-backup"
VERSION = 1
DUE_AFTER_S = 24 * 3600
KEEP_ROUTINE = 7
KEEP_CHECKPOINTS = 2
MAX_EXTRACTED_BYTES = 2 * 1024 ** 3
MAX_METADATA_BYTES = 4 * 1024 ** 2
MAX_MEMBERS = 200_000

#: Disposable cache dirs excluded from archives (both engines).
_CACHE_DIRS = {
    "cache2", "startupcache", "thumbnails", "crashes", "minidumps",
    "shader-cache", "jumpListCache".lower(), "offlinecache",
    "cache", "code cache", "gpucache", "dawncache", "grshadercache",
    "shadercache", "cachestorage", "scriptcache",
}
#: Root lock/singleton files excluded (they belong to a live process).
_LOCK_FILES = {"parent.lock", "lock", ".parentlock", "singletonlock",
               "singletoncookie", "singletonsocket"}

_WINDOWS_DEVICES = {"con", "prn", "aux", "nul"} | {
    "%s%d" % (p, i) for p in ("com", "lpt") for i in range(1, 10)}
_BAD_COMPONENT_CHARS = set('<>:"|?*')

_NAME_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_BACKUP_FILE_RE = re.compile(
    r"^(\d{8}T\d{6}Z)(?:-\d+)?-(routine|checkpoint|manual)\.zip(\.enc)?$")

#: Settings keys for the backup password (Fernet-encrypted value only).
PASSWORD_SETTING = "backup_password_enc"


class BackupError(RuntimeError):
    pass


# ----------------------------------------------------------------------
# Archive member validation (shared by restore + guard tests)
# ----------------------------------------------------------------------

def validate_member_name(member):
    """Raise BackupError unless ``member`` is a safe archive path.

    Rejects absolute/drive paths, ``..`` traversal, backslashes, ADS
    colons, Windows device names, trailing dots/spaces and control or
    Windows-illegal characters in any component.
    """
    if not isinstance(member, str) or not member:
        raise BackupError("empty archive member name")
    if "\\" in member:
        raise BackupError("backslash in archive member: %r" % member)
    if member.startswith("/") or re.match(r"^[A-Za-z]:", member):
        raise BackupError("absolute archive member: %r" % member)
    parts = member.rstrip("/").split("/")
    for part in parts:
        if part in ("", ".", ".."):
            raise BackupError("unsafe archive member: %r" % member)
        if part != part.rstrip(". "):
            raise BackupError(
                "trailing dot/space in archive member: %r" % member)
        if any(c in _BAD_COMPONENT_CHARS or ord(c) < 32 for c in part):
            raise BackupError(
                "illegal character in archive member: %r" % member)
        if part.split(".")[0].lower() in _WINDOWS_DEVICES:
            raise BackupError(
                "Windows device name in archive member: %r" % member)
    return member


def _validate_archive(zf):
    """Validate every member before extraction; return the manifest."""
    infos = zf.infolist()
    if len(infos) > MAX_MEMBERS:
        raise BackupError("archive has too many members (%d)" % len(infos))
    seen, total = set(), 0
    seen_folded = set()
    for info in infos:
        validate_member_name(info.filename)
        if info.filename in seen or \
                info.filename.casefold() in seen_folded:
            raise BackupError(
                "duplicate/case-colliding archive member: %r"
                % info.filename)
        seen.add(info.filename)
        seen_folded.add(info.filename.casefold())
        # Symlink members (unix file type in external attrs) refuse.
        if (info.external_attr >> 16) & 0o170000 == 0o120000:
            raise BackupError(
                "symlink archive member refused: %r" % info.filename)
        if info.filename == "manifest.json":
            if info.file_size > MAX_METADATA_BYTES:
                raise BackupError("manifest exceeds metadata ceiling")
        elif not info.filename.startswith("data/"):
            raise BackupError(
                "unexpected archive member: %r" % info.filename)
        total += max(0, info.file_size)
        if total > MAX_EXTRACTED_BYTES:
            raise BackupError("archive exceeds extracted-size budget")
    if "manifest.json" not in seen:
        raise BackupError("archive has no manifest.json")
    try:
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
    except Exception:
        raise BackupError("archive manifest is not valid JSON")
    try:
        _version = int(manifest.get("version") or 0) \
            if isinstance(manifest, dict) else 0
    except (TypeError, ValueError):
        _version = -1
    if not isinstance(manifest, dict) \
            or manifest.get("format") != FORMAT \
            or _version != VERSION \
            or not isinstance(manifest.get("persona"), dict):
        raise BackupError("not a %s v%d archive" % (FORMAT, VERSION))
    return manifest


# ----------------------------------------------------------------------
# Encrypted container: AES-256-GCM + Argon2id, chunked stream.
# Layout: MAGIC | header_len(4 BE) | header JSON | frames
# Frame:  frame_len(4 BE) | AESGCM(nonce=prefix|counter, AAD=header|
#         counter|final_flag) ciphertext+tag. Final chunk is flagged;
# a missing final chunk (truncation) or any trailing bytes refuse.
# ----------------------------------------------------------------------

_MAGIC = b"ADBK1\n"
_CHUNK = 1024 * 1024
_ARGON2 = {"iterations": 3, "memory_cost": 64 * 1024, "lanes": 4}


def _derive_key(password, salt, params):
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    return Argon2id(salt=salt, length=32, **params).derive(
        str(password).encode("utf-8"))


def encrypt_bytes(plaintext, password):
    """Encrypt bytes into the ADBK1 container (see module docstring)."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt = os.urandom(16)
    prefix = os.urandom(8)
    header = json.dumps({
        "kdf": "argon2id", "salt": base64.b64encode(salt).decode(),
        "nonce_prefix": base64.b64encode(prefix).decode(),
        **_ARGON2}).encode("utf-8")
    aes = AESGCM(_derive_key(password, salt, _ARGON2))
    chunks = [plaintext[i:i + _CHUNK]
              for i in range(0, len(plaintext), _CHUNK)] or [b""]
    out = [_MAGIC, struct.pack(">I", len(header)), header]
    for i, chunk in enumerate(chunks):
        final = 1 if i == len(chunks) - 1 else 0
        nonce = prefix + struct.pack(">I", i)
        aad = header + struct.pack(">I", i) + bytes([final])
        sealed = aes.encrypt(nonce, chunk, aad)
        out.append(struct.pack(">I", len(sealed)))
        out.append(sealed)
    return b"".join(out)


def _encrypt_file(src_path, out_fh, password):
    """Stream-encrypt a file into the ADBK1 container (see above)."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt = os.urandom(16)
    prefix = os.urandom(8)
    header = json.dumps({
        "kdf": "argon2id", "salt": base64.b64encode(salt).decode(),
        "nonce_prefix": base64.b64encode(prefix).decode(),
        **_ARGON2}).encode("utf-8")
    aes = AESGCM(_derive_key(password, salt, _ARGON2))
    out_fh.write(_MAGIC + struct.pack(">I", len(header)) + header)
    size = os.path.getsize(src_path)
    n_chunks = max(1, (size + _CHUNK - 1) // _CHUNK)
    with open(src_path, "rb") as fh:
        for i in range(n_chunks):
            chunk = fh.read(_CHUNK)
            final = 1 if i == n_chunks - 1 else 0
            nonce = prefix + struct.pack(">I", i)
            aad = header + struct.pack(">I", i) + bytes([final])
            sealed = aes.encrypt(nonce, chunk, aad)
            out_fh.write(struct.pack(">I", len(sealed)) + sealed)


def decrypt_bytes(blob, password):
    """Decrypt an ADBK1 container; BackupError on any tampering."""
    if len(blob) > MAX_EXTRACTED_BYTES + 16 * 1024 ** 2:
        raise BackupError("encrypted backup exceeds size budget")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidTag
    if not blob.startswith(_MAGIC):
        raise BackupError("not an encrypted backup file")
    pos = len(_MAGIC)
    if len(blob) < pos + 4:
        raise BackupError("truncated encrypted backup")
    (hlen,) = struct.unpack(">I", blob[pos:pos + 4])
    pos += 4
    if hlen > MAX_METADATA_BYTES or len(blob) < pos + hlen:
        raise BackupError("bad encrypted-backup header")
    header = blob[pos:pos + hlen]
    pos += hlen
    try:
        meta = json.loads(header.decode("utf-8"))
        salt = base64.b64decode(meta["salt"])
        prefix = base64.b64decode(meta["nonce_prefix"])
        params = {k: int(meta[k]) for k in _ARGON2}
    except Exception:
        raise BackupError("bad encrypted-backup header")
    if meta.get("kdf") != "argon2id" or len(prefix) != 8 \
            or not (1 <= params["iterations"] <= _ARGON2["iterations"]
                    and 8 * 1024 <= params["memory_cost"]
                    <= _ARGON2["memory_cost"]
                    and 1 <= params["lanes"] <= _ARGON2["lanes"]):
        raise BackupError("unsupported encrypted-backup parameters")
    aes = AESGCM(_derive_key(password, salt, params))
    out, counter, saw_final = [], 0, False
    while pos < len(blob):
        if saw_final:
            raise BackupError("trailing data after final chunk")
        if len(blob) < pos + 4:
            raise BackupError("truncated encrypted backup")
        (flen,) = struct.unpack(">I", blob[pos:pos + 4])
        pos += 4
        if flen > _CHUNK + 16 or len(blob) < pos + flen:
            raise BackupError("truncated encrypted backup")
        sealed = blob[pos:pos + flen]
        pos += flen
        nonce = prefix + struct.pack(">I", counter)
        plain = None
        for final in (0, 1):
            try:
                plain = aes.decrypt(
                    nonce, sealed,
                    header + struct.pack(">I", counter) + bytes([final]))
                saw_final = bool(final)
                break
            except InvalidTag:
                continue
        if plain is None:
            raise BackupError(
                "encrypted backup failed authentication "
                "(wrong password or corrupt file)")
        out.append(plain)
        counter += 1
    if not saw_final:
        raise BackupError("truncated encrypted backup (no final chunk)")
    return b"".join(out)


def _decrypt_file(src_path, password):
    """Stream-decrypt an encrypted backup to a temp file (M10).

    Returns the temp path (0600, caller unlinks). Whole ciphertext +
    plaintext are never both held in RAM, and an oversized file is
    refused before any read.
    """
    if os.path.getsize(src_path) > MAX_EXTRACTED_BYTES + 16 * 1024 ** 2:
        raise BackupError("encrypted backup exceeds size budget")
    import tempfile
    fd, tmp_path = tempfile.mkstemp(prefix=".restore-")
    try:
        with open(src_path, "rb") as fh, os.fdopen(fd, "wb") as out:
            blob_head = fh.read(len(_MAGIC) + 4)
            if not blob_head.startswith(_MAGIC) or len(blob_head) < len(_MAGIC) + 4:
                raise BackupError("not an encrypted backup file")
            (hlen,) = struct.unpack(">I", blob_head[len(_MAGIC):])
            if hlen > MAX_METADATA_BYTES:
                raise BackupError("bad encrypted-backup header")
            header = fh.read(hlen)
            if len(header) != hlen:
                raise BackupError("bad encrypted-backup header")
            # Reuse the byte-wise verifier on a bounded basis: read
            # frame by frame, decrypt each with decrypt_bytes-style
            # AAD checks via a one-frame container is wasteful; do
            # it directly.
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            from cryptography.exceptions import InvalidTag
            try:
                meta = json.loads(header.decode("utf-8"))
                salt = base64.b64decode(meta["salt"])
                prefix = base64.b64decode(meta["nonce_prefix"])
                params = {k: int(meta[k]) for k in _ARGON2}
            except Exception:
                raise BackupError("bad encrypted-backup header")
            if meta.get("kdf") != "argon2id" or len(prefix) != 8 or not (
                    1 <= params["iterations"] <= _ARGON2["iterations"]
                    and 8 * 1024 <= params["memory_cost"]
                    <= _ARGON2["memory_cost"]
                    and 1 <= params["lanes"] <= _ARGON2["lanes"]):
                raise BackupError("unsupported encrypted-backup parameters")
            aes = AESGCM(_derive_key(password, salt, params))
            counter, saw_final, total = 0, False, 0
            while True:
                raw_len = fh.read(4)
                if not raw_len:
                    break
                if saw_final or len(raw_len) != 4:
                    raise BackupError("truncated/trailing encrypted backup")
                (flen,) = struct.unpack(">I", raw_len)
                if flen > _CHUNK + 16:
                    raise BackupError("truncated encrypted backup")
                sealed = fh.read(flen)
                if len(sealed) != flen:
                    raise BackupError("truncated encrypted backup")
                nonce = prefix + struct.pack(">I", counter)
                plain = None
                for final in (0, 1):
                    try:
                        plain = aes.decrypt(
                            nonce, sealed,
                            header + struct.pack(">I", counter)
                            + bytes([final]))
                        saw_final = bool(final)
                        break
                    except InvalidTag:
                        continue
                if plain is None:
                    raise BackupError(
                        "encrypted backup failed authentication "
                        "(wrong password or corrupt file)")
                total += len(plain)
                if total > MAX_EXTRACTED_BYTES + 16 * 1024 ** 2:
                    raise BackupError("archive exceeds extracted-size budget")
                out.write(plain)
                counter += 1
            if not saw_final:
                raise BackupError(
                    "truncated encrypted backup (no final chunk)")
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return tmp_path


def is_encrypted_backup(path):
    try:
        with open(path, "rb") as fh:
            return fh.read(len(_MAGIC)) == _MAGIC
    except OSError:
        return False


# ----------------------------------------------------------------------
# Backup password setting (never stored plaintext)
# ----------------------------------------------------------------------

def set_backup_password(profile_manager, password):
    """Store the backup password Fernet-encrypted ('' clears it)."""
    if not password:
        profile_manager.set_setting(PASSWORD_SETTING, "")
        return {"encrypted_backups": False}
    from src.security.crypto import encrypt_str
    profile_manager.set_setting(PASSWORD_SETTING,
                                "enc:" + encrypt_str(str(password)))
    return {"encrypted_backups": True}


class BackupPasswordError(BackupError):
    """A backup password is SET but cannot be decrypted (C4).

    Distinct from "no password set": callers must fail closed
    (skip + surface), never silently write a plaintext archive.
    """


def backup_password_state(profile_manager):
    """'unset' | 'set' | 'undecryptable' — for status surfaces."""
    stored = profile_manager.get_setting(PASSWORD_SETTING)
    if not stored:
        return "unset"
    from src.security.crypto import decrypt_str, is_encrypted
    if not is_encrypted(stored):
        return "undecryptable"
    try:
        return "set" if decrypt_str(stored[len("enc:"):]) else "unset"
    except Exception:
        return "undecryptable"


def get_backup_password(profile_manager):
    """Decrypted backup password, or None when none is set.

    Raises BackupPasswordError when a password IS set but cannot
    be decrypted (master-key rotation/loss, corrupt settings) —
    Phase 4 / C4: the old return-None silently downgraded every
    scheduled backup to a plaintext session archive.
    """
    stored = profile_manager.get_setting(PASSWORD_SETTING)
    if not stored:
        return None
    from src.security.crypto import decrypt_str, is_encrypted
    if not is_encrypted(stored):
        raise BackupPasswordError(
            "backup password is set but stored in an unreadable "
            "form; refusing to write plaintext backups — re-set "
            "the backup password in Settings")
    try:
        return decrypt_str(stored[len("enc:"):]) or None
    except Exception:
        raise BackupPasswordError(
            "backup password is set but cannot be decrypted "
            "(master key changed?); refusing to write plaintext "
            "backups — re-set the backup password in Settings")


# ----------------------------------------------------------------------
# Create / list / retention / due
# ----------------------------------------------------------------------

def _backup_dir(name):
    if not _NAME_RE.match(str(name or "")):
        # Profile names with other characters still back up: slug the
        # directory with a hash suffix (same trick as profile locks).
        slug = re.sub(r"[^A-Za-z0-9_-]+", "-", str(name)).strip("-") \
            or "profile"
        digest = hashlib.sha256(str(name).encode()).hexdigest()[:8]
        return os.path.join(_paths.backups_dir(create=True),
                            "%s-%s" % (slug, digest))
    return os.path.join(_paths.backups_dir(create=True), name)


def _iter_profile_files(src, excluded=None):
    """Yield (full_path, arcname) minus caches/locks/symlinks.

    Cache-dir exclusion applies only at known roots (profile root
    and Chromium's Default/ root) — a ``cache`` dir deep inside an
    extension used to vanish silently (C13). Everything excluded
    is appended to ``excluded`` (relative paths) when given, so the
    backup info/manifest reports it instead of losing it quietly.
    Empty dirs are yielded as (None, arc_dir) so they round-trip.
    """
    def _is_cache_root(rel):
        return rel in (".", "Default")
    for dirpath, dirnames, filenames in os.walk(src):
        rel = os.path.relpath(dirpath, src)
        kept = []
        for d in dirnames:
            full_d = os.path.join(dirpath, d)
            if os.path.islink(full_d):
                if excluded is not None:
                    excluded.append(os.path.relpath(full_d, src))
                continue
            if _is_cache_root(rel) and d.lower() in _CACHE_DIRS:
                if excluded is not None:
                    excluded.append(os.path.relpath(full_d, src) + "/")
                continue
            kept.append(d)
        dirnames[:] = kept
        if not filenames and not dirnames and rel != ".":
            yield None, "data/" + rel.replace(os.sep, "/") + "/"
        for fn in filenames:
            if rel == "." and fn.lower() in _LOCK_FILES:
                if excluded is not None:
                    excluded.append(fn)
                continue
            full = os.path.join(dirpath, fn)
            if os.path.islink(full) or not os.path.isfile(full):
                if excluded is not None:
                    excluded.append(os.path.relpath(full, src))
                continue
            arc = os.path.relpath(full, src).replace(os.sep, "/")
            yield full, "data/" + arc


def create_backup(name, profile_manager, kind="manual", password=None,
                  running_fn=None, now=None):
    """Create one hardened backup archive for a profile.

    Refuses (BackupError) while the profile is running/locked. The
    publish is atomic (.partial -> os.replace, 0600) and retention is
    applied afterwards. Returns the backup info dict.
    """
    if kind not in ("routine", "checkpoint", "manual"):
        raise BackupError("kind must be routine, checkpoint or manual")
    persona = profile_manager.get(name)  # KeyError: unknown profile
    if persona.get("deleted_at") is not None:
        raise BackupError(
            "profile '%s' is in trash; restore it before backup" % name)
    if running_fn is not None and running_fn(name):
        raise BackupError("profile '%s' is running; stop it first" % name)
    from src.profiles.locks import ProfileLockedError, acquire_profile_lock
    try:
        lock = acquire_profile_lock(name, owner="backup")
    except ProfileLockedError as exc:
        raise BackupError(str(exc))
    try:
        return _create_backup_locked(name, persona, kind, password, now)
    finally:
        lock.release()


def _create_backup_locked(name, persona, kind, password, now):
    src = _paths.profile_dir(name)
    stamp_dt = datetime.fromtimestamp(now or time.time(), timezone.utc)
    stamp = stamp_dt.strftime("%Y%m%dT%H%M%SZ")
    root = _backup_dir(name)
    os.makedirs(root, exist_ok=True)
    try:
        os.chmod(root, 0o700)
    except OSError:
        pass
    encrypted = bool(password)
    suffix = ".zip.enc" if encrypted else ".zip"
    filename = "%s-%s%s" % (stamp, kind, suffix)
    counter = 1
    while os.path.exists(os.path.join(root, filename)):
        counter += 1
        filename = "%s-%d-%s%s" % (stamp, counter, kind, suffix)
    final_path = os.path.join(root, filename)

    # H2: pending cookie_json IS the session for a never-launched
    # profile — carry it (plain archive already carries the live
    # session dir; same sensitivity, 0600 + labelled). When it is
    # unreadable, list it in secrets_stripped instead of dropping
    # it silently.
    clean_persona = {k: v for k, v in persona.items()
                     if k not in ("cookies", "totp",
                                  "totp_secret", "fakey",
                                  "proxy_secret_unreadable",
                                  "cookie_json_unreadable",
                                  "fingerprint_unreadable",
                                  "deleted_at")}
    stripped = ["totp_secret"]
    if persona.get("cookie_json_unreadable"):
        clean_persona.pop("cookie_json", None)
        stripped.append("cookie_json_unreadable")
    elif not clean_persona.get("cookie_json"):
        clean_persona.pop("cookie_json", None)
    if persona.get("proxy_secret_unreadable"):
        stripped.append("proxy_secret_unreadable")
    if persona.get("fingerprint_unreadable"):
        # L6-06: the identity blob could not be read; the archive
        # carries the session dir but NOT a faithful identity.
        # List it (like proxy_secret_unreadable) and flag the
        # manifest so restore warns instead of silently
        # fabricating a fresh windows identity.
        stripped.append("fingerprint_unreadable")
    if not encrypted:
        # M5: strip arbitrary secret-shaped persona keys from a
        # plain archive (fixed denylist missed tokens stashed in
        # fingerprint_json by importers/callers), and list them.
        def _strip_secrets(obj, path=""):
            if isinstance(obj, dict):
                for key in list(obj):
                    lk = str(key).lower()
                    if any(m in lk for m in (
                            "password", "passwd", "secret", "token",
                            "api_key", "apikey", "credential",
                            "change_ip", "fakey", "totp")):
                        if obj.pop(key, None):
                            stripped.append(path + str(key))
                    else:
                        _strip_secrets(obj[key], path + str(key) + ".")
            elif isinstance(obj, list):
                for item in obj:
                    _strip_secrets(item, path)
        _strip_secrets(clean_persona)
        # cookie_json deliberately kept (see above); restore if the
        # generic stripper removed it via a nested name match.
        if persona.get("cookie_json") and \
                not persona.get("cookie_json_unreadable"):
            clean_persona["cookie_json"] = persona["cookie_json"]
    proxy = clean_persona.get("proxy")
    if isinstance(proxy, dict) and not encrypted:
        # Plain archive: strip every credential-shaped proxy field,
        # incl. change_ip_url (a bearer-token URL in practice, C4)
        # and ip_checker; list them in secrets_stripped.
        proxy = dict(proxy)
        for field in ("password", "change_ip_url", "ip_checker"):
            if proxy.pop(field, None):
                stripped.append("proxy_" + field)
        clean_persona["proxy"] = proxy
    pin = None
    pin_path = os.path.join(src, "fingerprint.json")
    if os.path.isfile(pin_path):
        try:
            with open(pin_path, encoding="utf-8") as fh:
                pin = json.load(fh)
        except (OSError, ValueError):
            pin = None
    excluded = []
    _files = list(_iter_profile_files(src, excluded)) \
        if os.path.isdir(src) else []
    manifest = {
        "format": FORMAT, "version": VERSION, "profile_name": name,
        "kind": kind, "created_at": stamp_dt.isoformat(),
        "encrypted": encrypted, "secrets_stripped": stripped,
        # Truthful (H2): fingerprint.json alone is not a session;
        # pending cookie_json is.
        "contains_session": bool(
            clean_persona.get("cookie_json")
            or any(f is not None and not _a.endswith(
                "fingerprint.json") for f, _a in _files)),
        "contains_pending_cookies": bool(
            clean_persona.get("cookie_json")),
        "excluded_files": excluded[:2000],
        "excluded_truncated": max(0, len(excluded) - 2000),
        "excluded_count": len(excluded),
        "persona": clean_persona, "pin": pin,
        "fingerprint_unreadable": bool(
            persona.get("fingerprint_unreadable")),
    }
    import tempfile as _tempfile
    _fd_partial, partial = _tempfile.mkstemp(
        prefix=".partial-", dir=root)
    os.close(_fd_partial)
    try:
        if encrypted:
            # Streamed (C13): zip to a temp file, encrypt chunk-wise
            # — a large profile no longer needs zip+ciphertext in RAM.
            import tempfile
            fd_tmp, tmp_zip = tempfile.mkstemp(
                prefix=".backup-", dir=root)
            try:
                with os.fdopen(fd_tmp, "wb") as fh, zipfile.ZipFile(
                        fh, "w", zipfile.ZIP_DEFLATED) as zf:
                    _write_archive(zf, manifest, src, _files)
                fd = os.open(partial,
                             os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as out:
                    _encrypt_file(tmp_zip, out, password)
            finally:
                try:
                    os.unlink(tmp_zip)
                except OSError:
                    pass
        else:
            fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                         0o600)
            with os.fdopen(fd, "wb") as fh, zipfile.ZipFile(
                    fh, "w", zipfile.ZIP_DEFLATED) as zf:
                _write_archive(zf, manifest, src, _files)
        with open(partial, "rb") as _fh:
            os.fsync(_fh.fileno())
        os.replace(partial, final_path)
        try:
            os.chmod(final_path, 0o600)
        except OSError:
            pass
    except BaseException:
        try:
            os.unlink(partial)
        except OSError:
            pass
        raise
    info = {"profile": name, "path": os.path.abspath(final_path),
            "filename": filename, "kind": kind,
            "created_at": manifest["created_at"],
            "encrypted": encrypted,
            "contains_session": manifest["contains_session"],
            "contains_pending_cookies":
                manifest["contains_pending_cookies"],
            "excluded_count": manifest["excluded_count"],
            "secrets_stripped": stripped,
            "fingerprint_unreadable": bool(
                persona.get("fingerprint_unreadable")),
            "totp_carried": False,
            "size_bytes": os.path.getsize(final_path)}
    _write_sidecar(final_path, info)
    apply_retention(name)
    return info


def _write_archive(zf, manifest, src, files=None):
    zf.writestr("manifest.json", json.dumps(manifest))
    if files is None:
        files = list(_iter_profile_files(src)) \
            if os.path.isdir(src) else []
    for full, arc in files:
        validate_member_name(arc)
        if full is None:
            zf.writestr(arc, "")
        else:
            zf.write(full, arc)


def _write_sidecar(backup_path, info):
    """Secret-free metadata sidecar, published atomically after payload."""
    sidecar = backup_path + ".json"
    import tempfile as _tempfile
    fd, partial = _tempfile.mkstemp(
        prefix=".sidecar-", dir=os.path.dirname(backup_path))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({k: info[k] for k in
                       ("profile", "filename", "kind", "created_at",
                        "encrypted", "size_bytes")}, fh)
        os.replace(partial, sidecar)
    except OSError:
        try:
            os.unlink(partial)
        except OSError:
            pass


def list_backups(name):
    """Backup infos for a profile, newest first (sidecar or filename)."""
    root = _backup_dir(name)
    if not os.path.isdir(root):
        return []
    out = []
    for fn in sorted(os.listdir(root), reverse=True):
        match = _BACKUP_FILE_RE.match(fn)
        if not match:
            continue
        path = os.path.join(root, fn)
        if not os.path.isfile(path):
            continue
        info = {"profile": name, "path": os.path.abspath(path),
                "filename": fn, "kind": match.group(2),
                "encrypted": bool(match.group(3)),
                "created_at": None,
                "size_bytes": os.path.getsize(path)}
        # M11: filename timestamp is authoritative for sort /
        # retention / due; a tampered or clock-skewed sidecar must
        # not make retention delete the newest archive.
        info["created_at"] = datetime.strptime(
            match.group(1), "%Y%m%dT%H%M%SZ").replace(
            tzinfo=timezone.utc).isoformat()
        out.append(info)
    out.sort(key=_backup_sort_key, reverse=True)
    return out


def _backup_sort_key(info):
    """Newest-first key: created_at, then same-second counter.

    Filename order sorted -2 after -10 (C13), so pruning could
    delete the newest same-second backup.
    """
    match = _BACKUP_FILE_RE.match(info["filename"])
    counter = 1
    if match:
        m = re.match(r"^\d{8}T\d{6}Z-(\d+)-", info["filename"])
        counter = int(m.group(1)) if m else 1
    return (info.get("created_at") or "", counter)


def apply_retention(name, keep_routine=KEEP_ROUTINE,
                    keep_checkpoints=KEEP_CHECKPOINTS,
                    keep_manual=None):
    """Keep newest routine/checkpoint sets; manual never auto-pruned.

    M11: a deliberate manual backup was auto-deleted by the 8th
    create. Manual retention only applies when keep_manual is
    explicitly passed. Sorted by filename time + counter.
    """
    backups = sorted(list_backups(name), key=_backup_sort_key,
                     reverse=True)
    routine = [b for b in backups if b["kind"] == "routine"]
    manual = [b for b in backups if b["kind"] == "manual"]
    checkpoints = [b for b in backups if b["kind"] == "checkpoint"]
    pruned = []
    manual_extra = manual[keep_manual:] if keep_manual is not None \
        else []
    for extra in (routine[keep_routine:] + manual_extra
                  + checkpoints[keep_checkpoints:]):
        for path in (extra["path"], extra["path"] + ".json"):
            try:
                os.unlink(path)
            except OSError:
                pass
        pruned.append(extra["filename"])
    return pruned


def backup_due(name, now=None):
    """True when the newest ROUTINE backup is missing or >= 24h old.

    A manual/checkpoint backup does not suppress the routine one.
    """
    backups = [b for b in list_backups(name) if b["kind"] == "routine"]
    if not backups:
        return True
    try:
        last = datetime.fromisoformat(backups[0]["created_at"]).timestamp()
    except (TypeError, ValueError):
        return True
    return (now or time.time()) - last >= DUE_AFTER_S


def run_due_backups(profile_manager, running_fn=None, password=None,
                    now=None, kind="routine"):
    """Back up every profile whose 24h due time has passed.

    Running profiles are skipped (reported), never copied live. One
    profile's failure never stops the batch.
    """
    results = []
    for persona in profile_manager.list():
        name = persona["name"]
        if not backup_due(name, now=now):
            results.append({"profile": name, "action": "not_due"})
            continue
        try:
            info = create_backup(name, profile_manager, kind=kind,
                                 password=password,
                                 running_fn=running_fn, now=now)
            results.append({"profile": name, "action": "created",
                            **{k: info[k] for k in
                               ("filename", "kind", "encrypted",
                                "size_bytes")}})
        except Exception as exc:
            results.append({"profile": name, "action": "skipped",
                            "reason": str(exc)[:200]})
    return {"results": results,
            "created": sum(1 for r in results
                           if r["action"] == "created"),
            "skipped": sum(1 for r in results
                           if r["action"] == "skipped"),
            "not_due": sum(1 for r in results
                           if r["action"] == "not_due")}


# ----------------------------------------------------------------------
# Restore as NEW profile (never overwrite)
# ----------------------------------------------------------------------

def _fresh_name(profile_manager, base):
    # L6-23: a 100-char profile name + "-restored" overflowed the
    # name limit and auto-restore always failed. Truncate base.
    max_len = getattr(_paths, "PROFILE_NAME_MAX_LEN", 100)
    counter = 1
    while True:
        suffix = "-restored" if counter == 1 else \
            "-restored-%d" % counter
        candidate = base[:max_len - len(suffix)].rstrip(" .-") + suffix
        try:
            profile_manager.get(candidate)
        except KeyError:
            return candidate
        counter += 1


def restore_backup(backup_path, profile_manager, proxy_manager=None,
                   new_name=None, password=None):
    """Restore a backup as a brand-new profile; never overwrites.

    Holds the per-profile lock for the target name from the
    existence check through creation (H3); rollback removes only
    the dir/profile/proxy THIS call created — a concurrent
    restore's dir is never deleted. Encrypted archives decrypt
    streaming to a temp file. Returns the restore summary.
    """
    if not os.path.isfile(backup_path or ""):
        raise BackupError("backup file not found")
    root = os.path.realpath(_paths.backups_dir())
    if not os.path.realpath(backup_path).startswith(root + os.sep):
        raise BackupError("backup must live inside the backups folder")
    encrypted = is_encrypted_backup(backup_path)
    tmp_plain = None
    if encrypted:
        if not password:
            raise BackupError("this backup is encrypted; password needed")
        tmp_plain = _decrypt_file(backup_path, password)
        zf = zipfile.ZipFile(tmp_plain)
    else:
        if not zipfile.is_zipfile(backup_path):
            raise BackupError("not a valid backup archive")
        zf = zipfile.ZipFile(backup_path)
    try:
        with zf:
            manifest = _validate_archive(zf)
            persona = manifest["persona"]
            original = manifest.get("profile_name") or persona.get(
                "name") or "profile"
            from src.profiles.locks import (
                ProfileLockedError, acquire_profile_lock)
            # Auto-name: retry under each candidate's lock.
            for _attempt in range(100):
                name = new_name or _fresh_name(profile_manager, original)
                try:
                    _paths.validate_profile_name(name)
                except ValueError as exc:
                    raise BackupError(
                        "invalid profile name for restore: %s "
                        "(pass an explicit new_name)" % exc)
                try:
                    lock = acquire_profile_lock(name, owner="restore")
                except ProfileLockedError as exc:
                    raise BackupError(str(exc))
                try:
                    exists = True
                    try:
                        profile_manager.get(name)
                    except KeyError:
                        exists = False
                    if exists:
                        if new_name:
                            raise BackupError(
                                "profile '%s' already exists; restore "
                                "never overwrites" % name)
                        continue  # auto-name raced; pick next
                    target_dir = _paths.profile_dir(name)
                    if os.path.exists(target_dir):
                        raise BackupError(
                            "session dir for '%s' already exists; "
                            "refusing" % name)
                    return _restore_locked(
                        zf, manifest, persona, original, name,
                        target_dir, profile_manager, proxy_manager,
                        encrypted)
                finally:
                    lock.release()
            raise BackupError("could not find a free restored name")
    finally:
        if tmp_plain:
            try:
                os.unlink(tmp_plain)
            except OSError:
                pass


def _restore_locked(zf, manifest, persona, original, name, target_dir,
                    profile_manager, proxy_manager, encrypted):
    proxy = persona.get("proxy") if isinstance(
        persona.get("proxy"), dict) else None
    skip = {"name", "os", "proxy", "client_tag", "template",
            "engine", "tags", "generator", "deleted_at",
            "fingerprint", "platform_acct", "remark", "group_name",
            "cookie_json", "startup_urls"}
    overrides = {k: v for k, v in persona.items() if k not in skip}
    made_profile = False
    created_dir = False
    stored_proxy = None
    proxy_created = False
    try:
        os.makedirs(os.path.dirname(target_dir), exist_ok=True)
        os.mkdir(target_dir)  # exclusive: never reuse a live dir
        created_dir = True
        _extract_data(zf, target_dir)
        if manifest.get("pin") is not None and not os.path.isfile(
                os.path.join(target_dir, "fingerprint.json")):
            with open(os.path.join(target_dir, "fingerprint.json"),
                      "w", encoding="utf-8") as fh:
                json.dump(manifest["pin"], fh)
        # Register proxy only after extraction succeeds; roll it
        # back if a later step fails (H3 orphan proxy).
        stored_proxy, proxy_created = _register_proxy_ex(
            proxy, proxy_manager, name)
        profile_manager.create(
            name, os=persona.get("os") or "windows",
            proxy=stored_proxy,
            client_tag=persona.get("client_tag"),
            template=persona.get("template"),
            engine=persona.get("engine") or "camoufox",
            tags=persona.get("tags") or None,
            _allow_existing_dir=True, **overrides)
        made_profile = True
        _apply_columns(profile_manager, name, persona)
    except BaseException:
        if made_profile:
            try:
                profile_manager.delete(name, permanent=True)
            except Exception:
                pass
        if created_dir:
            shutil.rmtree(target_dir, ignore_errors=True)
        if proxy_created and proxy_manager is not None \
                and stored_proxy and stored_proxy.get("name"):
            try:
                proxy_manager.delete(stored_proxy["name"])
            except Exception:
                pass
        raise
    _fp_unreadable = bool(
        manifest.get("fingerprint_unreadable")
        or "fingerprint_unreadable" in (
            manifest.get("secrets_stripped") or []))
    return {"profile": name, "restored_from": original,
            "encrypted": encrypted,
            "fingerprint_unreadable": _fp_unreadable,
            "identity_warning": (
                "the source profile's fingerprint data was "
                "unreadable at backup time; the restored profile "
                "has a regenerated identity, NOT the original"
                if _fp_unreadable else None),
            "secrets_stripped": manifest.get("secrets_stripped") or [],
            "contains_pending_cookies": bool(
                persona.get("cookie_json")),
            "totp_carried": False,
            "identity_note": "restore-as-new keeps the original "
                             "canvas seed/pin/platform account "
                             "(same identity, new profile); use "
                             "clone for a fresh identity",
            "proxy_registered_as": (stored_proxy or {}).get("name")}


def _extract_data(zf, target_dir):
    """Bounded extraction of data/* (budget enforced on actual bytes)."""
    total = 0
    for info in zf.infolist():
        if not info.filename.startswith("data/"):
            continue
        rel = info.filename[len("data/"):]
        if not rel:
            continue
        dest = os.path.join(target_dir, *rel.rstrip("/").split("/"))
        if info.is_dir():
            # Empty dirs round-trip (M10).
            os.makedirs(dest, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with zf.open(info) as src_fh, os.fdopen(fd, "wb") as dst_fh:
            while True:
                chunk = src_fh.read(256 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_EXTRACTED_BYTES:
                    raise BackupError(
                        "archive exceeds extracted-size budget")
                dst_fh.write(chunk)
        try:
            _dt = datetime(*info.date_time, tzinfo=timezone.utc)
            os.utime(dest, (_dt.timestamp(), _dt.timestamp()))
        except (OSError, ValueError, OverflowError):
            pass


def _register_proxy_ex(proxy, proxy_manager, profile_name):
    """Register a restored proxy; name collisions never substitute.

    Phase 4 / C8: an existing same-name proxy with a DIFFERENT
    endpoint/credentials used to be silently attached (wrong exit
    IP, someone else's password). Now it registers under a
    suffixed name; the restore result reports the name used.
    """
    if not proxy or not proxy.get("host"):
        return None, False
    try:
        port = int(proxy.get("port") or 0)
    except (TypeError, ValueError):
        return None, False
    if not 1 <= port <= 65535:
        return None, False
    if proxy_manager is None:
        return dict(proxy), False
    pname = (proxy.get("name") or "").strip() \
        or ("restore-%s" % profile_name)
    candidate = {"name": pname, "type": proxy.get("type") or "http",
                 "host": proxy["host"], "port": port,
                 "username": proxy.get("username") or None,
                 "password": proxy.get("password") or None}
    from src.proxy.bulk_tools import identity_hash
    for attempt_name in (pname, "%s-restore-%s" % (
            pname, (identity_hash(candidate) or "")[:8])):
        try:
            existing = proxy_manager.get(attempt_name)
        except KeyError:
            existing = None
        if existing is not None:
            if identity_hash(existing) == identity_hash(candidate):
                return existing, False
            if candidate["password"] is None \
                    and existing.get("host") == candidate["host"] \
                    and int(existing.get("port") or 0) == port \
                    and (existing.get("type") or "http") == candidate["type"] \
                    and (existing.get("username") or None) \
                    == candidate["username"]:
                return existing, False
            continue
        try:
            return proxy_manager.add(
                attempt_name, candidate["host"], port,
                username=candidate["username"],
                password=candidate["password"],
                ptype=candidate["type"]), True
        except ValueError:
            continue
    raise BackupError(
        "could not register restored proxy '%s' without "
        "colliding with a different existing proxy" % pname)


def _apply_columns(profile_manager, name, persona):
    cols = {}
    for key in ("platform_acct", "remark", "group_name"):
        if persona.get(key) is not None:
            cols[key] = persona[key]
    if persona.get("startup_urls"):
        cols["startup_urls"] = json.dumps(list(persona["startup_urls"]))
    if persona.get("cookie_json"):
        cols["cookie_json"] = persona["cookie_json"]
    if cols.get("group_name"):
        try:
            profile_manager.create_group(cols["group_name"])
        except ValueError:
            pass
    if not cols:
        return
    # Through the manager (C6): column writes + cookie encryption.
    if "startup_urls" in cols:
        cols["startup_urls"] = json.loads(cols["startup_urls"])
    profile_manager.update(name, **cols)
