"""SHA-256 verification of the browser executable (improvement #22).

The vendored Camoufox pkgman verifies its download, but nothing
re-checks the installed executable afterwards (and Patchright has no
equivalent), so a corrupted/replaced binary would launch silently.
This module keeps a small hash manifest
(``<data_dir>/binary-manifest.json``):

* :func:`record_binary` — hash the executable and store
  ``{path, size, mtime_ns, sha256, recorded_at}``. Called after
  ``ensure_binary`` succeeds (the download just completed / was
  verified by the installer, so this is the trust anchor).
* :func:`verify_binary` — before launch: the executable is ALWAYS
  re-hashed (Phase 5 / D13: the size+mtime fast path let a same-size,
  mtime-restored swap pass), and sibling payload libraries
  (.dll/.so/.dylib beside the exe) are hashed too. A mismatch is a
  loud failure (``ok=False``, ``status="mismatch"``) whose remedy is
  re-downloading the browser. No manifest entry yet -> the current
  binary is recorded (trust-on-first-use, ``status="recorded"`` +
  a visible warning, never silent) so existing installs are not
  bricked; a missing executable is ``status="missing"``.
  Residual, documented: the manifest itself is unsigned and lives
  in the data dir — an attacker who can rewrite both binary and
  manifest wins; this catches corruption and casual replacement,
  not a determined local attacker.

Wired surface (this lane): the GUI launch worker in
``src/gui/server.py`` records after ``ensure_binary`` and verifies
before ``launch_profile``, failing the launch loudly on mismatch.
The launcher/engine lane should call the same two functions inside
``launch_profile``/``ensure_binary`` so drive/sync/cookie launches
get the same guarantee.
"""

import hashlib
import json
import os
import tempfile
import threading
import time

from src import paths as _paths

_lock = threading.Lock()


def manifest_path():
    return os.path.join(_paths.data_dir(), "binary-manifest.json")


def resolve_executable(engine):
    """Path of the executable ``engine`` would launch, or None.

    Read-only resolution through each engine's own locator; never
    downloads, never raises.
    """
    try:
        if engine == "patchright":
            from src.engines.patchright_engine import chromium_executable
            return chromium_executable()
        # camoufox (default)
        from camoufox.pkgman import launch_path
        return launch_path()
    except Exception:
        return None


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_manifest(path=None):
    try:
        with open(path or manifest_path(), "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_manifest(data, path=None):
    target = path or manifest_path()
    parent = os.path.dirname(target) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".binary-manifest-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


_SIBLING_SUFFIXES = (".dll", ".so", ".dylib")


def _siblings(exe):
    """Payload libraries beside the executable: {name: {size, sha256}}."""
    out = {}
    try:
        folder = os.path.dirname(os.path.abspath(exe))
        for name in sorted(os.listdir(folder)):
            if not name.lower().endswith(_SIBLING_SUFFIXES):
                continue
            full = os.path.join(folder, name)
            if os.path.isfile(full):
                out[name] = {"size": os.path.getsize(full),
                             "sha256": _sha256(full)}
    except OSError:
        pass
    return out


def record_binary(engine, path=None, manifest=None):
    """Hash ``path`` (default: the engine's executable) into the manifest.

    Returns the recorded entry, or None when no executable exists.
    """
    exe = path or resolve_executable(engine)
    if not exe or not os.path.isfile(exe):
        return None
    stat = os.stat(exe)
    entry = {
        "path": os.path.abspath(exe),
        "size": stat.st_size,
        "mtime_ns": stat.st_mtime_ns,
        "sha256": _sha256(exe),
        "siblings": _siblings(exe),
        "recorded_at": time.time(),
    }
    with _lock:
        data = _load_manifest(manifest)
        data[engine] = entry
        _save_manifest(data, manifest)
    return entry


def verify_binary(engine, path=None, manifest=None) -> dict:
    """Verify the engine executable against the hash manifest.

    Returns ``{"ok", "status", "engine", "path", ...}`` where status
    is ``verified`` / ``recorded`` (first sight, now trusted) /
    ``mismatch`` (hash changed — do NOT launch) / ``missing`` /
    ``unknown`` (no executable resolvable; caller decides).
    """
    exe = path or resolve_executable(engine)
    if not exe:
        return {"ok": False, "status": "unknown", "engine": engine,
                "path": None}
    if not os.path.isfile(exe):
        return {"ok": False, "status": "missing", "engine": engine,
                "path": exe}
    with _lock:
        entry = _load_manifest(manifest).get(engine)
    if entry is not None and not isinstance(entry, dict):
        return {"ok": False, "status": "verify_error",
                "engine": engine, "path": exe,
                "remedy": "binary manifest entry is malformed; "
                          "re-download the browser (Browsers -> "
                          "download) to re-record it"}
    if not entry or entry.get("path") != os.path.abspath(exe):
        recorded = record_binary(engine, exe, manifest)
        warning = ("first sight of this %s binary: its hash was "
                   "recorded now (trust-on-first-use); if you did "
                   "not just install/update it, re-download it"
                   % engine)
        print("[INTEGRITY] %s" % warning, flush=True)
        return {"ok": recorded is not None, "status": "recorded",
                "engine": engine, "path": exe,
                "sha256": (recorded or {}).get("sha256"),
                "warning": warning}
    # D13: always re-hash the executable (no size+mtime fast path).
    actual = _sha256(exe)
    if actual != entry.get("sha256"):
        return {"ok": False, "status": "mismatch", "engine": engine,
                "path": exe, "sha256": actual,
                "expected_sha256": entry.get("sha256"),
                "remedy": "browser executable changed since it was "
                          "installed; re-download it (Browsers -> "
                          "download) before launching"}
    # Sibling payload libraries. A legacy manifest without
    # siblings must NOT verify as clean (lane1: a new DLL beside
    # the exe passed): re-record with a loud warning instead.
    recorded_siblings = entry.get("siblings")
    if recorded_siblings is None:
        recorded = record_binary(engine, exe, manifest)
        warning = ("legacy %s manifest had no sibling hashes; "
                   "re-recorded now including payload libraries "
                   "(trust-on-first-use for siblings); if you did "
                   "not just install/update it, re-download it"
                   % engine)
        print("[INTEGRITY] %s" % warning, flush=True)
        return {"ok": recorded is not None, "status": "recorded",
                "engine": engine, "path": exe,
                "sha256": (recorded or {}).get("sha256"),
                "warning": warning}
    if not isinstance(recorded_siblings, dict):
        return {"ok": False, "status": "verify_error",
                "engine": engine, "path": exe,
                "remedy": "binary manifest siblings are malformed; "
                          "re-download the browser to re-record"}
    if True:
        current = _siblings(exe)
        changed = sorted(
            name for name in set(recorded_siblings) | set(current)
            if recorded_siblings.get(name) != current.get(name))
        if changed:
            return {"ok": False, "status": "mismatch",
                    "engine": engine, "path": exe,
                    "changed_siblings": changed,
                    "remedy": "browser payload libraries changed "
                              "since install (%s); re-download the "
                              "browser before launching"
                              % ", ".join(changed[:5])}
    return {"ok": True, "status": "verified", "engine": engine,
            "path": exe, "sha256": actual, "fast_path": False}
