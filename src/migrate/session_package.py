"""Versioned migration package for FULL session imports.

A *session package* is the portable form of one live browser profile:
its identity hints, its open tabs, and its Playwright *storage state*
(cookies + per-origin localStorage). It is what
:mod:`src.migrate.session_extract` produces from a running Chromium and
what :mod:`src.migrate.session_import` consumes to recreate the session
inside one of our own profiles.

Format (version 2; version 1 packages are still accepted)::

    {
      "version": 2,
      "source": "adspower",
      "profile": {"name": "...", "os": "windows",
                  "proxy": {"host": ..., "port": ..., "type": ...}},
      "tabs": [{"url": "https://...", "title": "..."}],
      "storage_state": {
        "cookies": [ {name, value, domain, path, expires, httpOnly,
                      secure, sameSite}, ... ],
        "origins": [ {"origin": "https://...",
                      "localStorage": [{"name": ..., "value": ...}],
                      "indexedDB": [{"name": ..., "version": ...,
                                     "stores": [...]}]} ]
      }
    }

Version 2 (improvement #7) adds the per-origin ``indexedDB`` payload
that Playwright's ``storage_state(indexed_db=True)`` produces and
``set_storage_state()`` consumes — both verified on this VM against
real Patchright and Camoufox builds, including IndexedDB readback
after a relaunch. Version 1 origins (localStorage only) validate
unchanged; new packages are always built as version 2.

SECURITY: cookie values inside a package are live session secrets.
This module NEVER logs or prints them. When a package is written to
disk it goes under the antidetect data home (``ANTIDETECT_HOME``) with
0600 permissions. Callers must treat the returned dict the same way.

IndexedDB caveat: extraction from a *running* Chromium over CDP
(AdsPower live import) returns no origins at all — localStorage is
harvested from open pages instead, and IndexedDB cannot be harvested
that way (verified experimentally; see
:mod:`src.migrate.session_extract`). A package therefore carries
IndexedDB only when its storage state came from a direct persistent
context (e.g. this app's own cookie-lane export). Applying a package
that carries IndexedDB restores it via ``set_storage_state()``.
"""

import src._vendor  # noqa: F401  (must stay first: keeps vendored deps importable)

import copy
import json
import os
import re

from src import paths as _paths

#: Current package format version (new packages are built as this).
PACKAGE_VERSION = 2  # v3 fields are optional; keep v2 wire compat

#: Package versions :func:`validate_package` accepts.
SUPPORTED_PACKAGE_VERSIONS = (1, 2, 3)

_VALID_OS = ("windows", "macos", "linux")
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")


def _require(cond, msg):
    if not cond:
        raise ValueError("invalid session package: %s" % msg)


def _validate_cookie(c, idx):
    _require(isinstance(c, dict), "cookies[%d] must be an object" % idx)
    _require(isinstance(c.get("name"), str) and c["name"],
             "cookies[%d].name must be a non-empty string" % idx)
    _require(isinstance(c.get("value"), str),
             "cookies[%d].value must be a string" % idx)
    _require(isinstance(c.get("domain"), str) or isinstance(c.get("url"), str),
             "cookies[%d] needs a domain or a url" % idx)
    return {k: c[k] for k in (
        "name", "value", "domain", "url", "path", "expires",
        "httpOnly", "secure", "sameSite", "partitionKey",
        "hostOnly", "storeId") if k in c}


def _validate_origin(o, idx):
    _require(isinstance(o, dict), "origins[%d] must be an object" % idx)
    _require(isinstance(o.get("origin"), str)
             and (o["origin"].startswith("http://")
                  or o["origin"].startswith("https://")),
             "origins[%d].origin must be an http(s) origin" % idx)
    items = o.get("localStorage") or []
    _require(isinstance(items, list),
             "origins[%d].localStorage must be a list" % idx)
    clean_items = []
    for j, item in enumerate(items):
        _require(isinstance(item, dict)
                 and isinstance(item.get("name"), str)
                 and isinstance(item.get("value"), str),
                 "origins[%d].localStorage[%d] needs string name/value"
                 % (idx, j))
        clean_items.append({"name": item["name"], "value": item["value"]})
    clean = {"origin": o["origin"], "localStorage": clean_items}
    # Version 2: per-origin IndexedDB (Playwright storage-state shape).
    # Validated structurally and passed through deep — Playwright owns
    # the exact record encoding. Unknown origin keys are still dropped.
    indexed_db = o.get("indexedDB")
    if indexed_db is not None:
        _require(isinstance(indexed_db, list),
                 "origins[%d].indexedDB must be a list" % idx)
        clean_dbs = []
        for j, db in enumerate(indexed_db):
            _require(isinstance(db, dict)
                     and isinstance(db.get("name"), str) and db["name"],
                     "origins[%d].indexedDB[%d] needs a name" % (idx, j))
            _require(isinstance(db.get("stores", []), list),
                     "origins[%d].indexedDB[%d].stores must be a list"
                     % (idx, j))
            try:
                json.dumps(db)
            except (TypeError, ValueError):
                raise ValueError(
                    "invalid session package: origins[%d].indexedDB[%d] "
                    "is not JSON-serializable" % (idx, j))
            clean_dbs.append(copy.deepcopy(db))
        if clean_dbs:
            clean["indexedDB"] = clean_dbs
    return clean


def validate_package(pkg) -> dict:
    """Validate ``pkg`` against the package shape; return a clean copy.

    Accepts versions 1 and 2 (the copy preserves the input version;
    :func:`build_package` always creates version 2). The copy keeps
    only the documented fields (cookie dicts are passed through
    untouched apart from the required-field checks, because Playwright
    owns their exact key set). Raises :class:`ValueError` describing
    the first problem found. Never logs cookie values.
    """
    _require(isinstance(pkg, dict), "top level must be an object")
    _require(isinstance(pkg.get("version"), int)
             and not isinstance(pkg.get("version"), bool)
             and pkg.get("version") in SUPPORTED_PACKAGE_VERSIONS,
             "version must be one of %s, got %r"
             % (SUPPORTED_PACKAGE_VERSIONS, pkg.get("version")))
    source = pkg.get("source")
    _require(isinstance(source, str) and source,
             "source must be a non-empty string")

    profile = pkg.get("profile")
    _require(isinstance(profile, dict), "profile must be an object")
    name = profile.get("name")
    _require(isinstance(name, str) and name.strip(),
             "profile.name must be a non-empty string")
    clean_profile = {"name": name}
    # v3: remark/group/tags/engine/platform carry through (C16:
    # parsed txt fields used to be dropped by the package).
    for key in ("remark", "group_name", "platform_acct", "engine",
                "client_tag"):
        if profile.get(key) is not None:
            _require(isinstance(profile[key], str),
                     "profile.%s must be a string" % key)
            clean_profile[key] = profile[key]
    if profile.get("tags") is not None:
        _require(isinstance(profile["tags"], list) and all(
            isinstance(t, str) for t in profile["tags"]),
            "profile.tags must be a list of strings")
        clean_profile["tags"] = list(profile["tags"])
    if isinstance(profile.get("fingerprint"), dict):
        clean_profile["fingerprint"] = {
            k: v for k, v in profile["fingerprint"].items()
            if k in ("user_agent", "timezone", "locale", "screen",
                     "viewport", "platform", "hardware_concurrency",
                     "device_memory", "webgl_vendor", "webgl_renderer")}
    if profile.get("os") is not None:
        _require(profile["os"] in _VALID_OS,
                 "profile.os must be one of %s" % (_VALID_OS,))
        clean_profile["os"] = profile["os"]
    if profile.get("proxy") is not None:
        proxy = profile["proxy"]
        _require(isinstance(proxy, dict) and proxy.get("host")
                 and proxy.get("port"),
                 "profile.proxy needs at least host and port")
        # Only documented proxy fields; arbitrary extra keys
        # (incl. stray credentials) do not ride through (L9).
        try:
            _port = int(float(proxy["port"]))
        except (TypeError, ValueError):
            _port = 0
        _require(1 <= _port <= 65535, "profile.proxy.port invalid")
        _ptype = str(proxy.get("type") or "http").lower()
        _require(_ptype in ("http", "https", "socks5", "socks4"),
                 "profile.proxy.type invalid")
        clean_profile["proxy"] = {
            "host": str(proxy["host"]), "port": _port, "type": _ptype,
            "username": proxy.get("username"),
            "password": proxy.get("password")}

    tabs = pkg.get("tabs") or []
    _require(isinstance(tabs, list), "tabs must be a list")
    clean_tabs = []
    for i, tab in enumerate(tabs):
        _require(isinstance(tab, dict), "tabs[%d] must be an object" % i)
        url = tab.get("url")
        _require(isinstance(url, str)
                 and (url.startswith("http://") or url.startswith("https://")),
                 "tabs[%d].url must be an http(s) URL" % i)
        clean_tabs.append({"url": url, "title": str(tab.get("title") or "")})

    state = pkg.get("storage_state")
    _require(isinstance(state, dict), "storage_state must be an object")
    cookies = state.get("cookies") or []
    _require(isinstance(cookies, list), "storage_state.cookies must be a list")
    origins = state.get("origins") or []
    _require(isinstance(origins, list), "storage_state.origins must be a list")
    _require(len(cookies) <= 100000, "too many cookies")
    _require(len(origins) <= 10000, "too many origins")
    _require(len(tabs) <= 1000, "too many tabs")
    clean_state = {
        "cookies": [_validate_cookie(c, i) for i, c in enumerate(cookies)],
        "origins": [_validate_origin(o, i) for i, o in enumerate(origins)],
    }
    return {"version": pkg["version"], "source": source,
            "profile": clean_profile, "tabs": clean_tabs,
            "storage_state": clean_state}


def build_package(source, profile, tabs, storage_state) -> dict:
    """Assemble + validate a package from extractor-produced parts."""
    return validate_package({
        "version": PACKAGE_VERSION,
        "source": source,
        "profile": profile,
        "tabs": tabs,
        "storage_state": storage_state,
    })


def serialize_package(pkg) -> str:
    """Serialize a package to JSON text (validates first)."""
    return json.dumps(validate_package(pkg), indent=2, sort_keys=True)


def parse_package(text) -> dict:
    """Parse JSON text into a validated package dict."""
    try:
        data = json.loads(text)
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid session package: not JSON (%s)" % exc)
    return validate_package(data)


def default_package_path(profile_name) -> str:
    """Default on-disk location: ``<data home>/migrations/<name>.json``.

    Hash-suffixed (M5): "a/b" and "a_b" used to collide on one file.
    """
    import hashlib
    safe = _SAFE_NAME_RE.sub("_", str(profile_name)).strip("._") or "profile"
    digest = hashlib.sha256(
        str(profile_name).encode("utf-8")).hexdigest()[:8]
    return os.path.join(_paths.data_dir(), "migrations",
                        "%s-%s.json" % (safe, digest))


def save_package(pkg, path=None) -> str:
    """Write ``pkg`` to ``path`` (default: :func:`default_package_path`).

    The file is created with 0600 permissions — it contains live
    session cookies. Returns the path written.
    """
    clean = validate_package(pkg)
    if path is None:
        path = default_package_path(clean["profile"]["name"])
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    # Atomic publish via unique temp + replace (M5): never follows
    # a pre-planted symlink at the target, never truncates in place.
    import tempfile
    fd, tmp = tempfile.mkstemp(prefix=".package-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(clean, indent=2, sort_keys=True))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def load_package(path) -> dict:
    """Read + validate a package previously written by :func:`save_package`."""
    if os.path.getsize(path) > 64 * 1024 * 1024:
        raise ValueError("session package exceeds 64 MiB")
    with open(path, encoding="utf-8") as fh:
        return parse_package(fh.read())
