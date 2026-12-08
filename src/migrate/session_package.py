"""Versioned migration package for FULL session imports.

A *session package* is the portable form of one live browser profile:
its identity hints, its open tabs, and its Playwright *storage state*
(cookies + per-origin localStorage). It is what
:mod:`src.migrate.session_extract` produces from a running Chromium and
what :mod:`src.migrate.session_import` consumes to recreate the session
inside one of our own profiles.

Format (version 1)::

    {
      "version": 1,
      "source": "adspower",
      "profile": {"name": "...", "os": "windows",
                  "proxy": {"host": ..., "port": ..., "type": ...}},
      "tabs": [{"url": "https://...", "title": "..."}],
      "storage_state": {
        "cookies": [ {name, value, domain, path, expires, httpOnly,
                      secure, sameSite}, ... ],
        "origins": [ {"origin": "https://...",
                      "localStorage": [{"name": ..., "value": ...}]} ]
      }
    }

SECURITY: cookie values inside a package are live session secrets.
This module NEVER logs or prints them. When a package is written to
disk it goes under the antidetect data home (``ANTIDETECT_HOME``) with
0600 permissions. Callers must treat the returned dict the same way.

IndexedDB is intentionally absent: Playwright's ``storage_state()``
does not carry it, so a restored session may still lose site data that
lived only in IndexedDB (documented limitation of the whole feature).
"""

import src._vendor  # noqa: F401  (must stay first: keeps vendored deps importable)

import json
import os
import re

from src import paths as _paths

#: Current (and only) package format version.
PACKAGE_VERSION = 1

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
    return dict(c)


def _validate_origin(o, idx):
    _require(isinstance(o, dict), "origins[%d] must be an object" % idx)
    _require(isinstance(o.get("origin"), str) and o["origin"],
             "origins[%d].origin must be a non-empty string" % idx)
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
    return {"origin": o["origin"], "localStorage": clean_items}


def validate_package(pkg) -> dict:
    """Validate ``pkg`` against the version-1 shape; return a clean copy.

    The copy keeps only the documented fields (cookie dicts are passed
    through untouched apart from the required-field checks, because
    Playwright owns their exact key set). Raises :class:`ValueError`
    describing the first problem found. Never logs cookie values.
    """
    _require(isinstance(pkg, dict), "top level must be an object")
    _require(pkg.get("version") == PACKAGE_VERSION,
             "version must be %d, got %r" % (PACKAGE_VERSION,
                                             pkg.get("version")))
    source = pkg.get("source")
    _require(isinstance(source, str) and source,
             "source must be a non-empty string")

    profile = pkg.get("profile")
    _require(isinstance(profile, dict), "profile must be an object")
    name = profile.get("name")
    _require(isinstance(name, str) and name.strip(),
             "profile.name must be a non-empty string")
    clean_profile = {"name": name}
    if profile.get("os") is not None:
        _require(profile["os"] in _VALID_OS,
                 "profile.os must be one of %s" % (_VALID_OS,))
        clean_profile["os"] = profile["os"]
    if profile.get("proxy") is not None:
        proxy = profile["proxy"]
        _require(isinstance(proxy, dict) and proxy.get("host")
                 and proxy.get("port"),
                 "profile.proxy needs at least host and port")
        clean_profile["proxy"] = dict(proxy)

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
    clean_state = {
        "cookies": [_validate_cookie(c, i) for i, c in enumerate(cookies)],
        "origins": [_validate_origin(o, i) for i, o in enumerate(origins)],
    }
    return {"version": PACKAGE_VERSION, "source": source,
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
    """Default on-disk location: ``<data home>/migrations/<name>.json``."""
    safe = _SAFE_NAME_RE.sub("_", str(profile_name)).strip("._") or "profile"
    return os.path.join(_paths.data_dir(), "migrations", safe + ".json")


def save_package(pkg, path=None) -> str:
    """Write ``pkg`` to ``path`` (default: :func:`default_package_path`).

    The file is created with 0600 permissions — it contains live
    session cookies. Returns the path written.
    """
    clean = validate_package(pkg)
    if path is None:
        path = default_package_path(clean["profile"]["name"])
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(clean, indent=2, sort_keys=True))
    except Exception:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    try:  # tighten perms even if the file pre-existed with wider ones
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def load_package(path) -> dict:
    """Read + validate a package previously written by :func:`save_package`."""
    with open(path, encoding="utf-8") as fh:
        return parse_package(fh.read())
