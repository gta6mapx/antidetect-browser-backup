"""Backup and restore of browser profile session directories.

A profile's session state (cookies, storage, logins) lives in its persistent
user-data dir ``~/.antidetect-browser/profiles/<name>/`` (see
:mod:`src.browser.launcher`). Gmail logins persist there — backups are
safety copies of that dir. This module NEVER deletes or wipes profile
directories: :func:`restore_profile` refuses to touch a non-empty live
session dir (raises :class:`FileExistsError` instead of overwriting), and
:func:`session_health` is strictly read-only.

SECURITY: legacy zips are a PLAINTEXT live session (0600);
anyone with the file has the logins. Prefer the encrypted
profile backup for transport.

Profile names must pass :func:`src.paths.validate_profile_name`
(Phase 1 / C2 — the same rule as profile creation, so a real profile
named e.g. "gta6 germany" can be backed up); anything else raises
:class:`ValueError`.
"""

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import os
import shutil
import zipfile
from datetime import datetime, timezone

from src import paths as _paths

# Session fingerprints used by session_health(): presence of any one of
# these means the profile dir holds real browser state.
_SESSION_MARKERS = ("Cookies", "Default", ".sqlite", ".ldb")


def _sanitize(name: str) -> str:
    """Validate a profile name for safe use as a directory name.

    Raises:
        ValueError: If ``name`` fails the shared profile-name rule
            (:func:`src.paths.validate_profile_name`).
    """
    return _paths.validate_profile_name(name)


def _profile_dir(name: str) -> str:
    """Return the live session dir for a profile (does not create it)."""
    return _paths.profile_dir(_sanitize(name))


def _backup_root(name: str) -> str:
    """Return the backups dir for a profile (created on demand)."""
    _sanitize(name)
    path = os.path.join(_paths.backups_dir(create=True), name)
    os.makedirs(path, exist_ok=True)
    return path


def backup_profile(name: str) -> str:
    """Zip a profile's session dir into its backups tree.

    Args:
        name: Profile name (shared profile-name rule).

    Returns:
        Absolute path of the created ``<UTC timestamp>.zip`` under
        ``~/.antidetect-browser/backups/<name>/``. The zip contains the
        profile dir's contents; an empty profile dir backs up gracefully
        to a valid (empty) zip.

    Raises:
        ValueError: On an unsafe profile name.
        FileNotFoundError: If the profile dir does not exist.
    """
    src = _profile_dir(name)
    if not os.path.isdir(src):
        raise FileNotFoundError(f"no profile dir for {name!r}: {src}")
    # Phase 4 / C13: legacy CLI backup takes the profile lock like
    # the hardened lane (never copy a live session dir).
    from src.profiles.locks import ProfileLockedError, acquire_profile_lock
    try:
        _lock = acquire_profile_lock(name, owner="backup-legacy")
    except ProfileLockedError as exc:
        raise RuntimeError(str(exc))
    try:
        return _backup_profile_locked(name, src)
    finally:
        _lock.release()


def _backup_profile_locked(name, src):
    root = _backup_root(name)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    # L6-07: write to a .partial temp and publish only on success;
    # writing straight to the final name left a valid-looking
    # PARTIAL zip (central directory for completed members) that
    # list_backups/restore treated as whole.
    import tempfile
    fd_partial, partial = tempfile.mkstemp(
        prefix=".partial-", suffix=".zip.partial", dir=root)
    os.close(fd_partial)
    try:
        fd = os.open(partial, os.O_WRONLY | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh, zipfile.ZipFile(
                fh, "w", zipfile.ZIP_DEFLATED) as zf:
            for dirpath, _dirnames, filenames in os.walk(src):
                _dirnames[:] = [d for d in _dirnames
                                if not os.path.islink(
                                    os.path.join(dirpath, d))]
                for fn in filenames:
                    full = os.path.join(dirpath, fn)
                    if os.path.islink(full) or not os.path.isfile(full):
                        continue  # never follow symlinks out
                    arc = os.path.relpath(full, src)
                    zf.write(full, arc)
                if not filenames and not _dirnames:
                    arc = os.path.relpath(dirpath, src)
                    if arc != ".":
                        zf.writestr(arc + "/", "")
        # Publish under the first free timestamped name (link is
        # exclusive; same dir, so no cross-device issue).
        counter = 1
        while True:
            suffix = "" if counter == 1 else "-%d" % counter
            zip_path = os.path.join(root, "%s%s.zip" % (stamp, suffix))
            try:
                os.link(partial, zip_path)
                break
            except FileExistsError:
                counter += 1
        os.unlink(partial)
    except BaseException:
        try:
            os.unlink(partial)
        except OSError:
            pass
        raise
    try:
        os.chmod(zip_path, 0o600)
    except OSError:
        pass
    return os.path.abspath(zip_path)

def _is_inside_backups(path: str) -> bool:
    """True iff ``path`` resolves inside the backups tree."""
    root = os.path.realpath(_paths.backups_dir())
    return os.path.realpath(path).startswith(root + os.sep)


def restore_profile(name: str, backup_path: str) -> str:
    """Restore a profile's session dir from a backup zip.

    The live session dir is NEVER silently overwritten: if the target dir
    already exists AND is non-empty, :class:`FileExistsError` is raised.

    Args:
        name: Profile name (shared profile-name rule).
        backup_path: Path to a ``.zip`` inside the backups tree
            (``~/.antidetect-browser/backups/``). Path traversal is
            rejected.

    Returns:
        Absolute path of the restored profile dir.

    Raises:
        ValueError: On an unsafe profile name, a ``backup_path`` outside
            the backups tree, or a missing / non-zip file.
        FileExistsError: If the target profile dir exists and is
            non-empty.
    """
    _sanitize(name)
    if not isinstance(backup_path, str) or not os.path.isfile(backup_path):
        raise ValueError(f"backup not found: {backup_path!r}")
    if not backup_path.lower().endswith(".zip"):
        raise ValueError(f"backup must be a .zip file: {backup_path!r}")
    if not _is_inside_backups(backup_path):
        raise ValueError(
            f"backup must live inside {_paths.backups_dir()!r}: "
            f"{backup_path!r}"
        )
    if not zipfile.is_zipfile(backup_path):
        raise ValueError(f"not a valid zip file: {backup_path!r}")

    # New-format archives belong to profile_backup.restore_backup;
    # extracting one here produced a wrong-shaped profile (C13).
    with zipfile.ZipFile(backup_path, "r") as _zf:
        _names = _zf.namelist()
        if "manifest.json" in _names and any(
                n.startswith("data/") for n in _names):
            raise ValueError(
                "this is a new-format profile backup; restore it "
                "from the dashboard Backups panel, not the legacy "
                "session restore")
        if len(_names) != len(set(_names)) or len(_names) != len(
                {n.casefold() for n in _names}):
            raise ValueError(
                "backup archive has duplicate/case-colliding members")
        _total = sum(i.file_size for i in _zf.infolist())
        if _total > 2 * 1024 ** 3 or len(_names) > 200_000:
            raise ValueError("backup archive exceeds size/member limits")
        for _info in _zf.infolist():
            if (_info.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError("backup archive contains a symlink")
        # Windows-alias/path-traversal members refuse up front,
        # before the lock or any target dir is created (Lane5).
        _validate_legacy_members(_names)
    from src.profiles.locks import ProfileLockedError, acquire_profile_lock
    try:
        _lock = acquire_profile_lock(name, owner="restore-legacy")
    except ProfileLockedError as exc:
        raise RuntimeError(str(exc))
    try:
        return _restore_profile_locked(name, backup_path)
    finally:
        _lock.release()


def _restore_profile_locked(name, backup_path):
    target = _profile_dir(name)
    if os.path.isdir(target) and os.listdir(target):
        raise FileExistsError(
            f"profile dir {target!r} is a non-empty live session; "
            "refusing to overwrite. Delete or move it first if you really "
            "mean to replace it."
        )
    _target_existed = os.path.isdir(target)
    # Non-empty was refused above, so an existing target is empty.
    _target_was_empty = _target_existed and not os.listdir(target)
    os.makedirs(target, exist_ok=True)

    try:
        return _extract_legacy(target, backup_path)
    except BaseException:
        # Roll back a partial extraction so retry is possible (C13:
        # a half-extracted dir used to refuse every retry). Only
        # when the dir was new/empty before — never delete a
        # pre-existing session. L6-08: a pre-existing EMPTY dir
        # kept the partial extraction and every retry refused.
        if not _target_existed:
            shutil.rmtree(target, ignore_errors=True)
        elif _target_was_empty:
            for entry in os.listdir(target):
                child = os.path.join(target, entry)
                if os.path.isdir(child) and not os.path.islink(child):
                    shutil.rmtree(child, ignore_errors=True)
                else:
                    try:
                        os.unlink(child)
                    except OSError:
                        pass
        raise


def _validate_legacy_members(names):
    """Reject Windows-alias / traversal members before extraction.

    Lane5: the legacy extractor only realpath-checked members, so
    on POSIX ``..\\escape``, ``CON``, ``a:ads`` (NTFS alternate
    data stream) and ``cookies.sqlite.`` / ``cookies.sqlite ``
    (trailing dot/space aliases of a real session file on NTFS)
    extracted happily — and on Windows they escape or overwrite.
    Reuse the hardened backup member validator, plus an
    alias-folded duplicate check (``a/b`` vs ``a//b`` vs
    ``A/B`` vs ``a/b.`` are one file on NTFS). Raises ValueError.
    """
    from src.sessions.profile_backup import (
        BackupError, validate_member_name)
    seen = set()
    for member in names:
        try:
            validate_member_name(member)
        except BackupError as exc:
            raise ValueError(str(exc))
        folded = "/".join(
            part.rstrip(". ").casefold()
            for part in member.rstrip("/").split("/"))
        if folded in seen:
            raise ValueError(
                "backup archive has duplicate/aliasing members: %r"
                % member)
        seen.add(folded)


def _extract_legacy(target, backup_path):
    with zipfile.ZipFile(backup_path, "r") as zf:
        # Validate EVERY member before writing any of them.
        _validate_legacy_members(zf.namelist())
        for member in zf.namelist():
            # Zip-slip guard: every member must stay inside the target dir.
            dest = os.path.realpath(os.path.join(target, member))
            if dest != os.path.realpath(target) and not dest.startswith(
                os.path.realpath(target) + os.sep
            ):
                raise ValueError(
                    f"zip member escapes target dir: {member!r}"
                )
            if os.path.islink(dest):
                raise ValueError(
                    f"restore target is a symlink: {member!r}")
            if member.endswith("/"):
                os.makedirs(dest, exist_ok=True)
            else:
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                if os.path.islink(dest):
                    raise ValueError(
                        f"restore target is a symlink: {member!r}")
                with zf.open(member, "r") as src_fh, open(dest, "wb") as dst_fh:
                    shutil.copyfileobj(src_fh, dst_fh)
    return os.path.abspath(target)


def list_backups(name: str) -> "list[str]":
    """List backup zips for a profile, sorted oldest-first.

    Returns an empty list when the profile has no backups (or no backup
    dir at all yet). Never raises for missing dirs.

    Args:
        name: Profile name (shared profile-name rule).
    """
    _sanitize(name)
    root = os.path.join(_paths.backups_dir(), name)
    if not os.path.isdir(root):
        return []
    zips = [
        os.path.abspath(os.path.join(root, fn))
        for fn in os.listdir(root)
        if fn.lower().endswith(".zip")
        and os.path.isfile(os.path.join(root, fn))
    ]
    return sorted(zips)


def session_health(name: str) -> dict:
    """Check a profile's session dir for signs of a live session.

    Strictly read-only: never deletes, modifies, or repairs anything.

    Args:
        name: Profile name (shared profile-name rule).

    Returns:
        ``{'ok': bool, 'size_mb': float, 'detail': str}`` where ``ok`` is
        True only if the profile dir exists AND contains at least one
        session marker: a ``Cookies`` file, a ``Default`` subdir, or any
        ``*.sqlite`` / ``*.ldb`` file. ``size_mb`` is the recursive
        directory size in MiB (0.0 when missing). ``detail`` is a
        human-readable summary.
    """
    target = _profile_dir(name)
    if not os.path.isdir(target):
        return {
            "ok": False,
            "size_mb": 0.0,
            "detail": f"profile dir missing: {target}",
        }

    total = 0
    markers = set()
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = [d for d in dirnames
                       if not os.path.islink(os.path.join(dirpath, d))]
        rel = os.path.relpath(dirpath, target)
        if "Cookies" in filenames:
            markers.add("Cookies")
        if "Default" in dirnames or rel.split(os.sep)[0] == "Default":
            markers.add("Default")
        for fn in filenames:
            if fn.endswith(".sqlite") or fn.endswith(".ldb"):
                markers.add(fn.rsplit(".", 1)[1])
        for fn in filenames:
            fp = os.path.join(dirpath, fn)
            try:
                total += os.path.getsize(fp)
            except OSError:
                pass

    size_mb = round(total / (1024 * 1024), 2)
    if markers:
        return {
            "ok": True,
            "size_mb": size_mb,
            "detail": (
                f"session state present ({', '.join(sorted(markers))}); "
                f"dir size {size_mb} MiB"
            ),
        }
    return {
        "ok": False,
        "size_mb": size_mb,
        "detail": (
            f"profile dir exists ({size_mb} MiB) but no session markers "
            "(Cookies / Default / *.sqlite / *.ldb) found"
        ),
    }
