"""Per-profile browser extension management (improvement #8).

Extensions are EXTRACTED AT UPLOAD into a directory under the
profile's extensions folder
(``<profiles_dir>/<name>/extensions/<slug>/`` with ``manifest.json``
at its root) and tracked in a small JSON manifest. That extracted-dir
shape is the one both engines actually load:

* Patchright/Chromium: ``--load-extension=<dir>[,<dir>...]``
  (directory-only — a ``.zip``/``.crx`` file path there is silently
  ignored by Chromium, which is why uploads used to be half-fake).
* Camoufox/Firefox: the vendored Camoufox ``addons=[<dir>, ...]``
  parameter, whose ``confirm_paths`` requires a directory containing
  ``manifest.json`` (verified in ``vendor/camoufox/addons.py``).

Accepted uploads: ``.zip``, ``.xpi`` (Firefox zip) and ``.crx``
(Chromium package; the CRX header is stripped and the embedded zip
extracted). Extraction is zip-slip guarded: absolute paths, ``..``
escapes, symlinks, encrypted members and oversized archives are
rejected, and nothing is written outside the staging directory.
``manifest.json`` is parsed at upload (name/version/manifest_version)
and the extension is tagged with its engine family: ``"both"``
unless the manifest proves Chromium-only
(``minimum_chrome_version`` without a gecko block) — a gecko id
alone does not prove Firefox-only (dual-target manifests load on
Chromium too; C12).

Legacy manifest entries (pre-#8: a stored ``.zip``/``.crx`` file with
no extracted dir) are migrated lazily the first time their paths are
resolved, so old uploads start loading without a re-upload.

Engine integration (owned by the engines/launcher lane):
``enabled_extension_paths(name)`` already returns directory paths, so
the existing Patchright ``--load-extension`` call site works as-is;
the Camoufox launcher should pass ``addons=camoufox_addons(name)``
into its Camoufox launch kwargs.
"""

import io
import json
import os
import re
import shutil
import struct
import tempfile
import threading
import zipfile

#: Serializes load-modify-save of the per-profile manifest (L8):
#: concurrent add/remove/toggle/launch-migration used to lose updates.
_MANIFEST_LOCK = threading.RLock()

from src import paths as _paths

#: Upload formats accepted by :func:`add_extension`.
SUPPORTED_EXTS = (".crx", ".zip", ".xpi")

_MAX_MEMBERS = 10000
_MAX_TOTAL_BYTES = 200 * 1024 * 1024
_MAX_MEMBER_BYTES = 100 * 1024 * 1024

#: Engine-family tag -> profile engine names it can load on.
_ENGINE_FAMILIES = {
    "chromium": ("patchright", "chromium"),
    "firefox": ("camoufox", "firefox"),
    "both": ("patchright", "chromium", "camoufox", "firefox"),
}


def _ext_dir(profile_name):
    """Return (creating) the extensions directory for a profile.

    L8: a crafted profile_name must never escape the profiles root.
    """
    name = str(profile_name or "")
    if not name or name in (".", "..") or "/" in name or "\\" in name \
            or os.path.isabs(name):
        raise ValueError("invalid profile name for extensions: %r"
                         % (profile_name,))
    d = os.path.join(_paths.profiles_dir(), name, "extensions")
    os.makedirs(d, exist_ok=True)
    return d


def _manifest_path(profile_name):
    return os.path.join(_ext_dir(profile_name), "manifest.json")


class ExtensionManifestError(ValueError):
    """The extensions manifest is corrupt; refusing to overwrite it.

    Phase 4 / C12: a corrupt manifest used to read as [] and the
    next add overwrote it, orphaning every installed extension dir.
    Now it is quarantined (renamed aside, never deleted) and the
    operation fails loudly until the operator looks.
    """


def _load_manifest(profile_name):
    path = _manifest_path(profile_name)
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as exc:
        quarantine = path + ".corrupt"
        n = 1
        while os.path.exists(quarantine):
            n += 1
            quarantine = "%s.corrupt-%d" % (path, n)
        try:
            os.replace(path, quarantine)
        except OSError:
            pass
        raise ExtensionManifestError(
            "extensions manifest for '%s' is corrupt (%s); it was "
            "quarantined as %s and no extension was changed"
            % (profile_name, exc, os.path.basename(quarantine)))
    if not isinstance(data, list) or not all(
            isinstance(i, dict) and i.get("name") for i in data):
        raise ExtensionManifestError(
            "extensions manifest for '%s' has an unexpected shape; "
            "refusing to overwrite it" % profile_name)
    return data


def _save_manifest(profile_name, items):
    # Atomic-ish: write temp in same dir, then replace.
    path = _manifest_path(profile_name)
    fd, tmp = tempfile.mkstemp(prefix=".manifest-", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(items, f, indent=2)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _slug(name):
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", str(name)).strip("-._")
    return slug or "extension"


def _zip_bytes(src_path):
    """Return the zip payload bytes of a .zip/.xpi/.crx file.

    CRX v2/v3: ``Cr24`` magic + version + header length, then the zip.
    Raises ValueError on anything that is not a readable package.
    """
    if os.path.getsize(src_path) > _MAX_TOTAL_BYTES:
        raise ValueError("extension package file is too large")
    with open(src_path, "rb") as fh:
        data = fh.read()
    if data[:4] == b"Cr24":
        if len(data) < 12:
            raise ValueError("corrupt .crx file (truncated header)")
        _magic, _version, header_len = struct.unpack("<4sII", data[:12])
        offset = 12 + header_len
        if offset >= len(data):
            raise ValueError("corrupt .crx file (bad header length)")
        return data[offset:]
    return data


def _extract_package(src_path, staging_dir):
    """Extract a package into ``staging_dir`` (zip-slip guarded).

    Returns the directory (inside staging) that contains
    ``manifest.json`` at its root. Raises ValueError with a
    user-facing message on any unsafe/invalid package; on failure the
    caller removes the staging dir, so nothing partial survives.
    """
    payload = _zip_bytes(src_path)
    try:
        archive = zipfile.ZipFile(io.BytesIO(payload))
    except zipfile.BadZipFile:
        raise ValueError(
            "not a valid extension package (expected .zip/.xpi/.crx)")
    infos = archive.infolist()
    if len(infos) > _MAX_MEMBERS:
        raise ValueError("extension package has too many files")
    total = 0
    staging_real = os.path.realpath(staging_dir)
    manifest_candidates = []
    for info in infos:
        name = info.filename
        if not name or name.endswith("/"):
            continue
        if info.flag_bits & 0x1:
            raise ValueError("encrypted extension packages are not supported")
        # Symlink members (unix file type in external_attr).
        if (info.external_attr >> 16) & 0o170000 == 0o120000:
            raise ValueError(
                "extension package contains a symlink; refusing to extract")
        if info.file_size > _MAX_MEMBER_BYTES:
            raise ValueError("extension package contains an oversized file")
        total += info.file_size
        if total > _MAX_TOTAL_BYTES:
            raise ValueError("extension package is too large when extracted")
        # Zip-slip guard: the resolved destination must stay inside
        # the staging directory. Backslashes are treated as separators
        # too (a Windows-crafted archive must not escape on Windows).
        rel = name.replace("\\", "/")
        if rel.startswith("/") or re.match(r"^[A-Za-z]:", rel):
            raise ValueError(
                "extension package contains an absolute path; refusing")
        dest = os.path.realpath(os.path.join(staging_real, rel))
        if dest != staging_real and not dest.startswith(staging_real + os.sep):
            raise ValueError(
                "extension package contains a path escaping its folder "
                "(zip-slip); refusing to extract")
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        # L8: count ACTUAL bytes written — declared file_size can lie.
        written = 0
        with archive.open(info) as src, open(dest, "wb") as out:
            while True:
                chunk = src.read(1024 * 256)
                if not chunk:
                    break
                written += len(chunk)
                if written > _MAX_MEMBER_BYTES \
                        or total - info.file_size + written \
                        > _MAX_TOTAL_BYTES:
                    raise ValueError(
                        "extension package is too large when extracted")
                out.write(chunk)
        if os.path.basename(rel) == "manifest.json":
            manifest_candidates.append(os.path.dirname(dest))
    if not manifest_candidates:
        raise ValueError(
            "extension package has no manifest.json; not a browser "
            "extension")
    # Shallowest manifest wins (root beats a nested copy).
    manifest_candidates.sort(key=lambda p: (p.count(os.sep), len(p)))
    return manifest_candidates[0]


def _parse_manifest(ext_root):
    """Parse manifest.json; return (info dict, engine family tag)."""
    path = os.path.join(ext_root, "manifest.json")
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            manifest = json.load(fh)
    except (OSError, ValueError) as exc:
        raise ValueError("extension manifest.json is not valid JSON: %s"
                         % exc)
    if not isinstance(manifest, dict):
        raise ValueError("extension manifest.json must be a JSON object")
    if manifest.get("manifest_version") not in (2, 3):
        raise ValueError(
            "extension manifest_version must be 2 or 3 (got %r)"
            % (manifest.get("manifest_version"),))
    if not manifest.get("name") or not manifest.get("version"):
        raise ValueError(
            "extension manifest.json needs name and version")
    gecko = ((manifest.get("browser_specific_settings") or {})
             .get("gecko"))
    # Family = both unless the manifest proves otherwise (C12): many
    # Firefox addons have no gecko block, and dual-target manifests
    # load on Chromium too. Gecko id alone does not prove
    # Firefox-only; a Chromium-only signal is a service-worker
    # background (MV3) with no gecko block... still loadable as an
    # MV3 Firefox addon in modern Firefox, so only an explicit
    # minimum_chrome_version without gecko tags chromium.
    if gecko:
        family = "both"
    elif manifest.get("minimum_chrome_version"):
        family = "chromium"
    else:
        family = "both"
    info = {
        "manifest_name": manifest.get("name"),
        "version": manifest.get("version"),
        "manifest_version": manifest.get("manifest_version"),
        "engine": family,
    }
    return info, family


def list_extensions(profile_name):
    """Return the extension manifest for a profile.

    Each item: ``{"name", "filename", "enabled", "dir", "engine",
    "version", "manifest_version", "manifest_name"}`` (legacy items
    may lack the newer keys until migrated).
    """
    return _load_manifest(profile_name)


def _add_extension_locked(profile_name, src_path, name=None):
    """Extract an extension package into the profile's extension dir.

    :param src_path: path to a ``.crx``, ``.zip`` or ``.xpi`` file.
    :param name: display name; defaults to the manifest name, then
        the file's base name.
    :raises ValueError: on unsupported format, unsafe/invalid
        package, or duplicate name.
    :return: the manifest item dict.
    """
    if not os.path.isfile(src_path):
        raise ValueError("file not found: %s" % src_path)
    ext = os.path.splitext(src_path)[1].lower()
    if ext not in SUPPORTED_EXTS:
        raise ValueError(
            "unsupported extension format '%s' (use .crx, .zip or .xpi)"
            % ext)
    items = _load_manifest(profile_name)
    ext_dir = _ext_dir(profile_name)
    staging = tempfile.mkdtemp(prefix=".staging-", dir=ext_dir)
    try:
        root = _extract_package(src_path, staging)
        info, family = _parse_manifest(root)
        disp = (name or "").strip()
        if not disp:
            manifest_name = info.get("manifest_name")
            # __MSG_...__ i18n placeholders are not display names.
            if manifest_name and not str(manifest_name).startswith("__MSG_"):
                disp = str(manifest_name).strip()
        if not disp:
            disp = os.path.splitext(os.path.basename(src_path))[0].strip()
        if not disp:
            raise ValueError("extension name must be non-empty")
        if any(i["name"] == disp for i in items):
            raise ValueError("extension '%s' already exists" % disp)
        slug = _slug(disp)
        dest = os.path.join(ext_dir, slug)
        n = 1
        while os.path.exists(dest):
            dest = os.path.join(ext_dir, "%s-%d" % (slug, n))
            n += 1
        if os.path.realpath(root) == os.path.realpath(staging):
            os.rename(staging, dest)
            staging = None
        else:
            # Nested manifest: sibling files outside the manifest
            # root used to be discarded (C12). Move the WHOLE
            # package; loaders resolve dest/<manifest_dir>.
            info["manifest_dir"] = os.path.relpath(root, staging)
            shutil.move(staging, dest)
            staging = None
        # Keep the original package alongside for provenance/reinstall.
        pkg_name = os.path.basename(dest) + ext
        try:
            shutil.copy2(src_path, os.path.join(ext_dir, pkg_name))
            item = {"name": disp,
                    "filename": pkg_name,
                    "dir": os.path.basename(dest),
                    "enabled": True,
                    **info}
            items.append(item)
            _save_manifest(profile_name, items)
        except BaseException:
            # L8: a failure after the move must not orphan dir+package.
            shutil.rmtree(dest, ignore_errors=True)
            try:
                os.remove(os.path.join(ext_dir, pkg_name))
            except OSError:
                pass
            raise
        return dict(item)
    finally:
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)


def _migrate_legacy_item(profile_name, item):
    """Extract a pre-#8 stored package file in place; True on success."""
    filename = item.get("filename") or ""
    src = _confined_ext_path(profile_name, filename)
    if src is None or not os.path.isfile(src):
        return False
    ext_dir = _ext_dir(profile_name)
    staging = tempfile.mkdtemp(prefix=".staging-", dir=ext_dir)
    try:
        root = _extract_package(src, staging)
        info, _family = _parse_manifest(root)
        slug = _slug(item.get("name") or os.path.splitext(filename)[0])
        dest = os.path.join(ext_dir, slug)
        n = 1
        while os.path.exists(dest):
            dest = os.path.join(ext_dir, "%s-%d" % (slug, n))
            n += 1
        if os.path.realpath(root) == os.path.realpath(staging):
            os.rename(staging, dest)
            staging = None
        else:
            shutil.move(root, dest)
        item["dir"] = os.path.basename(dest)
        item.update(info)
        return True
    except (ValueError, OSError):
        return False
    finally:
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)


def _confined_ext_path(profile_name, rel):
    """Resolve ``rel`` inside the ext dir, or None if it escapes.

    Phase 4 / C12: remove_extension trusted manifest dir/filename;
    a crafted ``../../../../victim`` entry (reachable via a restored
    backup's manifest) deleted a directory outside the profile.
    """
    if not rel or not isinstance(rel, str):
        return None
    root = os.path.realpath(_ext_dir(profile_name))
    target = os.path.realpath(os.path.join(root, rel))
    if target == root or not target.startswith(root + os.sep):
        return None
    return target


def _remove_extension_locked(profile_name, name):
    """Remove an extension (extracted dir + package + manifest entry)."""
    items = _load_manifest(profile_name)
    kept = [i for i in items if i["name"] != name]
    if len(kept) == len(items):
        raise ValueError("extension '%s' not found" % name)
    removed = [i for i in items if i["name"] == name][0]
    failures = []
    if removed.get("dir"):
        target = _confined_ext_path(profile_name, removed["dir"])
        if target is not None and os.path.isdir(target):
            shutil.rmtree(target, ignore_errors=True)
            if os.path.exists(target):
                failures.append("directory %s could not be deleted "
                                "(locked files?)" % removed["dir"])
    if removed.get("filename"):
        target = _confined_ext_path(profile_name, removed["filename"])
        if target is not None and os.path.exists(target):
            try:
                os.remove(target)
            except OSError as exc:
                failures.append("package %s could not be deleted: %s"
                                % (removed["filename"], exc))
    if failures:
        # L8: never report removed while files remain (manifest kept
        # so the operator can retry after closing the browser).
        raise ValueError("extension '%s' not removed: %s"
                         % (name, "; ".join(failures)))
    _save_manifest(profile_name, kept)
    return True


def _set_enabled_locked(profile_name, name, enabled):
    """Enable or disable an extension."""
    items = _load_manifest(profile_name)
    found = False
    for i in items:
        if i["name"] == name:
            i["enabled"] = bool(enabled)
            found = True
    if not found:
        raise ValueError("extension '%s' not found" % name)
    _save_manifest(profile_name, items)
    return True


def enabled_extension_resolution(profile_name, engine=None):
    """Resolve enabled extensions: ``(dirs, errors)`` (M5).

    Every enabled extension that will NOT load — missing dir,
    missing/invalid manifest.json, confined-path escape, failed
    legacy migration, engine-family mismatch — produces an error
    entry ``{"name", "reason"}`` instead of a silent skip, so
    launch surfaces can show "enabled != loaded".
    """
    with _MANIFEST_LOCK:
        items = _load_manifest(profile_name)
        changed = False
        out, errors = [], []
        for item in items:
            if not item.get("enabled"):
                continue
            name = item.get("name") or "?"
            if engine is not None:
                family = item.get("engine")
                if family and engine not in _ENGINE_FAMILIES.get(
                        family, ()):
                    errors.append({
                        "name": name,
                        "reason": "engine family %r does not load on %s"
                                  % (family, engine)})
                    continue
            if not item.get("dir"):
                if _migrate_legacy_item(profile_name, item):
                    changed = True
                else:
                    errors.append({
                        "name": name,
                        "reason": "legacy package could not be "
                                  "extracted (missing or invalid)"})
                    continue
            path = _confined_ext_path(profile_name, item.get("dir"))
            if path is None:
                errors.append({
                    "name": name,
                    "reason": "extension dir escapes the profile "
                              "extensions folder"})
                continue
            if item.get("manifest_dir"):
                sub = _confined_ext_path(
                    profile_name,
                    os.path.join(item["dir"], item["manifest_dir"]))
                if sub is None:
                    errors.append({
                        "name": name,
                        "reason": "manifest dir escapes the profile "
                                  "extensions folder"})
                    continue
                path = sub
            if not os.path.isdir(path):
                errors.append({"name": name,
                               "reason": "extension directory missing"})
                continue
            if not os.path.isfile(os.path.join(path, "manifest.json")):
                errors.append({"name": name,
                               "reason": "manifest.json missing"})
                continue
            try:
                _parse_manifest(path)
            except ValueError as exc:
                errors.append({"name": name,
                               "reason": "invalid manifest: %s" % exc})
                continue
            out.append(path)
        if changed:
            _save_manifest(profile_name, items)
        for err in errors:
            print("[EXT] profile '%s': enabled extension '%s' will "
                  "NOT load: %s" % (profile_name, err["name"],
                                    err["reason"]), flush=True)
        return out, errors


def enabled_extension_dirs(profile_name, engine=None):
    """Absolute paths of enabled extracted extension DIRECTORIES.

    Back-compat wrapper over :func:`enabled_extension_resolution`;
    skips are logged there. Launch paths should use the resolution
    form so errors reach identity health (M5).
    """
    return enabled_extension_resolution(profile_name, engine=engine)[0]


def apply_extension_health(health, persona):
    """Merge extension resolution errors into identity health (M5).

    ``persona["_extension_errors"]`` (list) / legacy
    ``persona["_extension_error"]`` (str) were write-only; now they
    land in ``health["errors"]`` + ``health["extensions"]`` and
    downgrade an otherwise-ok status to drift. Returns health.
    """
    if not isinstance(health, dict):
        health = {"status": "drift", "drift": {}, "errors": []}
    errors = []
    if isinstance(persona, dict):
        raw = persona.get("_extension_errors") or []
        for err in raw:
            if isinstance(err, dict):
                errors.append("extension '%s' not loaded: %s"
                              % (err.get("name"), err.get("reason")))
            elif err:
                errors.append(str(err))
        if persona.get("_extension_error"):
            errors.append("extension resolution failed: %s"
                          % persona["_extension_error"])
    health["extensions"] = {
        "errors": errors,
        # Browser-side load of content-script-only extensions is
        # not observable from the driver; never claim verified.
        "load_verified": False,
    }
    if errors:
        health.setdefault("errors", []).extend(errors)
        if health.get("status") == "ok":
            health["status"] = "drift"
    return health


def enabled_extension_paths(profile_name, engine=None):
    """Directory paths for ``--load-extension`` (back-compat name).

    Pre-#8 this returned stored ``.crx``/``.zip`` FILE paths, which
    Chromium silently ignores; it now returns extracted directories
    only. The existing Patchright call site needs no change.
    """
    return enabled_extension_dirs(profile_name, engine=engine)


def patchright_load_extension_arg(profile_name):
    """``--load-extension=<dir>[,<dir>...]`` for Patchright, or None.

    Directory-only by construction (see :func:`enabled_extension_dirs`).
    """
    dirs = enabled_extension_dirs(profile_name, engine="patchright")
    if not dirs:
        return None
    return "--load-extension=" + ",".join(dirs)


def camoufox_addons(profile_name):
    """Extracted addon dirs for Camoufox's ``addons=[...]`` parameter.

    Only Firefox-family extensions; every path is a directory with
    ``manifest.json`` at its root, satisfying the vendored
    ``confirm_paths`` contract.
    """
    return enabled_extension_dirs(profile_name, engine="camoufox")


def add_extension(profile_name, src_path, name=None):
    """Locked wrapper: see _add_extension_locked."""
    with _MANIFEST_LOCK:
        return _add_extension_locked(profile_name, src_path, name=name)


def remove_extension(profile_name, name):
    """Locked wrapper: see _remove_extension_locked."""
    with _MANIFEST_LOCK:
        return _remove_extension_locked(profile_name, name)


def set_enabled(profile_name, name, enabled):
    """Locked wrapper: see _set_enabled_locked."""
    with _MANIFEST_LOCK:
        return _set_enabled_locked(profile_name, name, enabled)
