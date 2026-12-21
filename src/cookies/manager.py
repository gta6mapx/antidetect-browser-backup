"""Cookie import / export, with full storage-state round-trip.

Moving an account between machines (or seeding a fresh profile with a session
you already own) is the single most-requested job of a profile manager, so
this module speaks the formats people actually have on disk:

  * **Playwright storage state** — ``{"cookies": [...], "origins": [...]}``
    (origins carry per-origin ``localStorage`` and, when captured with
    ``storage_state(indexed_db=True)``, ``indexedDB``)
  * **Browser-extension JSON** — the flat list produced by EditThisCookie,
    Cookie-Editor, and friends (``expirationDate``, ``sameSite: "no_restriction"``…)
  * **Netscape ``cookies.txt``** — what curl/wget/yt-dlp read and write

Vendored VERBATIM from persona-studio
(https://github.com/anhnnp/persona-studio, MIT License,
Copyright (c) 2025 Ahsan, commit d46e984cfbdcd7278063e793e6ab1ad95b8cdc78):
``normalize``, ``parse_netscape``, ``to_netscape``, ``read_file``.
See ``vendor/persona-import/ATTRIBUTION.md``.

ADAPTED from upstream (documented deviations, improvement-plan items
#2/#16/#7): ``parse`` still returns cookies only (its historic contract),
but :func:`parse_storage_state` keeps ``origins``; ``dumps`` accepts
``origins=`` so a Playwright export carries the real origins instead of a
hard-coded ``[]``.

Browser round-trip: the profile is launched headless **through its own
engine** (:func:`src.engines.get_engine` on the persona's ``engine``
field), so a Patchright profile's cookies land in the Chromium store it
actually reads and a Camoufox profile's in the Firefox store. (Before
this, every cookie operation launched Camoufox regardless — Patchright
imports silently went to a store the profile never reads.)

Per-engine cookie conversion on write:

  * **Camoufox/Firefox** — url-form ``add_cookies`` entries, ~400-day
    expiry cap (see :func:`_to_playwright_add`).
  * **Patchright/Chromium** — domain-form entries.
  * **Both** — session cookies are made persistent with a 30-day
    expiry: neither engine persists them across a profile close
    (verified experimentally on both; same rule as the migration
    lane), so an imported login would otherwise die on first close.
    The count is reported in the apply/session summaries.

Origins (localStorage / IndexedDB) are applied with
``context.set_storage_state()`` — verified on this VM against real
Patchright *and* Camoufox builds, including IndexedDB readback after a
relaunch. ``set_storage_state`` REPLACES the whole state (an empty
``cookies`` list wipes the jar; empty ``origins`` wipes storage —
verified), so the incoming state is first merged over the profile's
current state unless ``clear=True``. If ``set_storage_state`` is
unavailable/fails, localStorage falls back to the migration lane's
origin-replay (visit origin, ``localStorage.setItem``) — but ONLY when
the launch kept the profile's proxy: replaying origins over a
proxy-stripped launch would visit them from the real IP. IndexedDB has
no replay fallback; it is counted as skipped in that case.

Running-profile guard: cookie I/O must never start a second browser on
a live profile directory. The GUI server owns the running registry, so
it registers a check via :func:`set_running_check` (see
:func:`make_running_check` for the exact wiring); callers may also pass
``running_check=`` per call. A busy profile yields
``{'error': ..., 'status': 409, 'conflict': True}`` and no launch.

When the profile engine's browser binary is missing (checked via
``engine.binary_present()`` first — no download is ever triggered), the
functions return ``{'error': ...}`` instead of crashing.
"""

import src._vendor  # noqa: F401  (must stay first: keeps vendored deps importable)

import copy
import json
import os
import re
import time
from pathlib import Path
from typing import Optional

from src import paths as _paths

# ---------------------------------------------------------------------------
# Vendored VERBATIM from persona-studio engine/persona/cookies.py
# (MIT, Copyright (c) 2025 Ahsan).
# ---------------------------------------------------------------------------

# Extension exports spell sameSite in their own way; Playwright wants these.
_SAME_SITE = {
    "no_restriction": "None", "none": "None",
    "lax": "Lax", "strict": "Strict",
    # "unspecified"/"" stay None (L1): rewriting them to Lax changed
    # semantics; add-cookie conversion applies the browser default
    # only at write time.
}

_MAX_COOKIE_FILE_BYTES = 32 * 1024 * 1024


def _as_bool(value):
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes")
    return bool(value)


def _cookie_identity(cookie):
    """Merge/dedupe identity (L6-14): partitioned/host-only/store
    cookies sharing name+domain+path are DISTINCT cookies."""
    partition = cookie.get("partitionKey")
    if not isinstance(partition, (str, int, float, bool, type(None))):
        partition = json.dumps(partition, sort_keys=True, default=str)
    return (cookie.get("name"),
            cookie.get("domain") or cookie.get("url"),
            cookie.get("path") or "/",
            partition,
            cookie.get("hostOnly"),
            cookie.get("storeId"))


def _parse_expires(raw):
    expires = raw.get("expires", raw.get("expirationDate"))
    if isinstance(expires, str) and expires:
        try:
            from datetime import datetime
            expires = datetime.fromisoformat(
                expires.replace("Z", "+00:00")).timestamp()
        except ValueError:
            try:
                expires = float(expires)
            except ValueError:
                expires = -1
    if raw.get("session") or expires in (None, "", 0):
        expires = -1
    try:
        return float(expires)
    except (TypeError, ValueError):
        return -1


def normalize(raw: dict) -> Optional[dict]:
    """Map one cookie from any supported dialect to Playwright's shape.

    Returns ``None`` for entries too incomplete to be usable (no name, or no
    domain to attach them to).
    """
    if not isinstance(raw, dict):
        return None
    name = raw.get("name")
    domain = raw.get("domain") or raw.get("host")
    if not name or not domain:
        return None

    expires = _parse_expires(raw)
    _value = raw.get("value", "")
    cookie = {
        "name": str(name),
        "value": "" if _value is None else str(_value),
        "domain": str(domain),
        "path": str(raw.get("path") or "/"),
        "expires": expires,
        "httpOnly": _as_bool(raw.get("httpOnly", False)),
        "secure": _as_bool(raw.get("secure", False)),
        "sameSite": _SAME_SITE.get(
            str(raw.get("sameSite") or "").lower()),
    }
    # Preserve partitioning/host scope (C9): dropping partitionKey
    # silently re-scopes a partitioned cookie.
    if raw.get("partitionKey") is not None:
        cookie["partitionKey"] = raw["partitionKey"]
    if raw.get("hostOnly") is not None:
        cookie["hostOnly"] = _as_bool(raw["hostOnly"])
    if raw.get("storeId") is not None:
        cookie["storeId"] = raw["storeId"]
    # Chromium rejects SameSite=None unless the cookie is also Secure.
    if cookie["sameSite"] == "None" and not cookie["secure"]:
        cookie["sameSite"] = "Lax"
    return cookie


def _parse_netscape_report(text: str):
    """(cookies, skipped_lines) — L6-15/16 accounting."""
    out, skipped = [], 0
    for line in text.splitlines():
        # Do NOT strip(): a trailing tab is an empty VALUE field
        # (L6-15), and strip() silently dropped such cookies.
        raw = line.rstrip("\r")
        probe = raw.strip()
        http_only = probe.startswith("#HttpOnly_")
        if http_only:
            raw = probe[len("#HttpOnly_"):]
        elif not probe or probe.startswith("#"):
            continue
        parts = raw.split("\t") if "\t" in raw else probe.split()
        if len(parts) < 7:
            skipped += 1
            continue
        domain, flag, path, secure, expiry, name = (
            part.strip() for part in parts[:6])
        value = "\t".join(parts[6:])
        # L6-15: the include-subdomains flag is authoritative for
        # host scope; the leading dot alone used to widen
        # '.example.com FALSE' and narrow 'sub.example.com TRUE'.
        include_sub = flag.upper() == "TRUE"
        host = domain.lstrip(".")
        domain = ("." + host) if include_sub else host
        c = normalize({
            "name": name, "value": value, "domain": domain,
            "path": path, "hostOnly": not include_sub,
            "expires": float(expiry) if expiry.replace(".", "", 1).replace("-", "", 1).isdigit() else -1,
            "secure": secure.upper() == "TRUE", "httpOnly": http_only,
        })
        if c:
            out.append(c)
        else:
            skipped += 1
    return out, skipped


def parse_netscape(text: str) -> list:
    """Parse a Netscape ``cookies.txt`` file (the curl/wget/yt-dlp format)."""
    return _parse_netscape_report(text)[0]

def parse(text: str) -> list:
    """Parse cookies from any supported format and return Playwright cookies.

    Content-sniffed: JSON first (Playwright storage state
    ``{"cookies": [...], "origins": [...]}``, a flat extension JSON list, or
    a single cookie object), Netscape ``cookies.txt`` as fallback.

    Cookies only — use :func:`parse_storage_state` when the file may
    carry ``origins`` (localStorage / IndexedDB) that must survive.
    """
    return parse_storage_state(text)["cookies"]


def to_netscape(cookies: list) -> str:
    """Serialise cookies as a Netscape ``cookies.txt`` file."""
    lines = [
        "# Netscape HTTP Cookie File",
        "# Exported by Persona — https://github.com/TechQaiser/persona-studio",
        "",
    ]
    for c in cookies:
        # Netscape is tab/newline-delimited: a value carrying either
        # would forge extra cookie lines (C9). Refuse loudly.
        for field in ("name", "value", "domain", "path"):
            v = str(c.get(field) or "")
            if "\t" in v or "\n" in v or "\r" in v:
                raise ValueError(
                    "cookie %s contains a tab/newline and cannot be "
                    "written in Netscape format; use JSON export" % field)
        domain = str(c["domain"])
        # L6-15: hostOnly is authoritative when present; the
        # written domain/flag pair must round-trip host scope.
        if c.get("hostOnly") is not None:
            include_sub = "FALSE" if c["hostOnly"] else "TRUE"
        else:
            include_sub = "TRUE" if domain.startswith(".") else "FALSE"
        host = domain.lstrip(".")
        domain = ("." + host) if include_sub == "TRUE" else host
        prefix = "#HttpOnly_" if c.get("httpOnly") else ""
        lines.append("\t".join([
            prefix + domain,
            include_sub,
            c.get("path", "/"),
            "TRUE" if c.get("secure") else "FALSE",
            str(int(c["expires"]) if (c.get("expires") or 0) > 0 else 0),
            c["name"],
            c.get("value", ""),
        ]))
    return "\n".join(lines) + "\n"


def to_cookie_editor(cookies: list) -> list:
    """Cookie-Editor extension dialect (C9).

    The export named "cookie-editor" used to emit Playwright shape
    (``expires``, capitalised ``sameSite``) that the real extension
    does not produce. This emits its actual fields:
    ``expirationDate``/``session``, ``sameSite: no_restriction`` etc.
    Our own importer reads both dialects.
    """
    same_site = {"None": "no_restriction", "Lax": "lax",
                 "Strict": "strict"}
    out = []
    for c in cookies:
        expires = c.get("expires") or -1
        entry = {
            "name": c["name"], "value": c.get("value", ""),
            "domain": c.get("domain") or "",
            "path": c.get("path", "/"),
            "httpOnly": bool(c.get("httpOnly")),
            "secure": bool(c.get("secure")),
            "sameSite": same_site.get(c.get("sameSite"), "lax"),
            "session": not (isinstance(expires, (int, float))
                            and expires > 0),
            "hostOnly": bool(c.get("hostOnly",
                                   not str(c.get("domain") or "")
                                   .startswith("."))),
        }
        if not entry["session"]:
            entry["expirationDate"] = float(expires)
        if c.get("storeId") is not None:
            entry["storeId"] = c["storeId"]
        if c.get("partitionKey") is not None:
            entry["partitionKey"] = c["partitionKey"]
        out.append(entry)
    return out


def dumps(cookies: list, fmt: str = "json", origins: list = None) -> str:
    """Render cookies as ``json`` (Playwright storage state) or ``netscape``.

    ``origins`` (storage-state origin entries) are carried into the JSON
    form; Netscape has no origin concept and drops them.
    """
    if fmt == "netscape":
        return to_netscape(cookies)
    if fmt == "cookie-editor":
        return json.dumps(to_cookie_editor(cookies), indent=2)
    if fmt not in ("json", "playwright"):
        raise ValueError("unknown cookie format %r" % (fmt,))
    return json.dumps({"cookies": cookies,
                       "origins": normalize_origins(origins or [])},
                      indent=2)


def _read_capped(path) -> str:
    if os.path.getsize(path) > _MAX_COOKIE_FILE_BYTES:
        raise ValueError("cookie file exceeds %d bytes"
                         % _MAX_COOKIE_FILE_BYTES)
    return Path(path).read_text(encoding="utf-8")


def read_file(path) -> list:
    """Parse a cookie file from disk (format detected from its contents)."""
    return parse(_read_capped(path))


# ---------------------------------------------------------------------------
# Storage-state origins (localStorage + IndexedDB) — improvement #16/#7.
# ---------------------------------------------------------------------------

def _clean_indexed_db(raw) -> list:
    """Validate Playwright ``indexedDB`` origin payloads, pass through deep.

    Shape (Playwright storage state): ``[{"name": str, "version": int,
    "stores": [{"name": str, "autoIncrement": bool, "keyPath": ...,
    "records": [{"key": ..., "value": ...}], "indexes": [...]}]}]``.
    Entries without a name, or that are not JSON-serializable (they could
    never have come from a storage-state file), are dropped.
    """
    out = []
    if not isinstance(raw, list):
        return out
    for db in raw:
        if not isinstance(db, dict) or not isinstance(db.get("name"), str) \
                or not db["name"]:
            continue
        try:
            json.dumps(db)
        except (TypeError, ValueError):
            continue
        out.append(copy.deepcopy(db))
    return out


def normalize_origins(raw) -> list:
    """Clean storage-state ``origins`` into Playwright shape.

    Keeps ``origin`` (http/https only), ``localStorage`` name/value
    string pairs, and ``indexedDB`` payloads; drops everything else.
    Duplicate origins are merged (later localStorage keys and IndexedDB
    databases win).
    """
    by_origin = {}
    order = []
    if not isinstance(raw, list):
        return []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        origin = entry.get("origin")
        if not isinstance(origin, str) or not (
                origin.startswith("http://")
                or origin.startswith("https://")):
            continue
        origin = origin.rstrip("/")
        bucket = by_origin.get(origin)
        if bucket is None:
            bucket = {"origin": origin, "localStorage": {}, "indexedDB": {}}
            by_origin[origin] = bucket
            order.append(origin)
        items = entry.get("localStorage")
        if isinstance(items, list):
            for item in items:
                if not isinstance(item, dict) \
                        or not isinstance(item.get("name"), str):
                    continue
                value = item.get("value")
                if isinstance(value, str):
                    bucket["localStorage"][item["name"]] = value
                elif isinstance(value, (int, float, bool)):
                    bucket["localStorage"][item["name"]] = str(value)
        for db in _clean_indexed_db(entry.get("indexedDB")):
            bucket["indexedDB"][db["name"]] = db
    out = []
    for origin in order:
        bucket = by_origin[origin]
        clean = {"origin": origin,
                 "localStorage": [{"name": n, "value": v} for n, v in
                                  sorted(bucket["localStorage"].items())]}
        if bucket["indexedDB"]:
            clean["indexedDB"] = [bucket["indexedDB"][n] for n in
                                  sorted(bucket["indexedDB"])]
        out.append(clean)
    return out


def parse_storage_state(text: str) -> dict:
    """Parse any supported cookie file into ``{"cookies", "origins"}``.

    Playwright storage-state JSON keeps its origins (localStorage +
    IndexedDB); extension JSON lists, single cookie objects and Netscape
    files yield ``origins: []``.

    L6-16: also returns ``invalid`` (entries/lines that could not
    be parsed) and ``parse_error`` (None for a valid file, incl. a
    valid EMPTY one) so garbage is never a silent empty success.
    """
    text = (text or "").strip()
    if not text:
        return {"cookies": [], "origins": [], "invalid": 0,
                "parse_error": None}
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        cookies, skipped = _parse_netscape_report(text)
        return {"cookies": cookies, "origins": [],
                "invalid": skipped,
                "parse_error": (None if cookies or not skipped else
                                "not JSON and no valid Netscape "
                                "cookie lines (%d line(s) skipped)"
                                % skipped)}
    invalid = 0
    parse_error = None
    if isinstance(data, dict) and ("cookies" in data or "origins" in data):
        raw_cookies = data.get("cookies")
        if raw_cookies is None:
            raw_cookies = []
        elif not isinstance(raw_cookies, list):
            invalid += 1
            parse_error = "'cookies' is not a list"
            raw_cookies = []
        raw_origins = data.get("origins")
        if raw_origins is not None and not isinstance(raw_origins, list):
            invalid += 1
            parse_error = "'origins' is not a list"
            raw_origins = []
        origins = normalize_origins(raw_origins or [])
        if isinstance(raw_origins, list):
            for e in raw_origins:
                if not isinstance(e, dict) or not str(
                        e.get("origin") or "").startswith(
                        ("http://", "https://")):
                    invalid += 1
                    continue
                for item in e.get("localStorage") or []:
                    if not isinstance(item, dict) or not isinstance(
                            item.get("name"), str) or not isinstance(
                            item.get("value"),
                            (str, int, float, bool)):
                        invalid += 1
                for db in e.get("indexedDB") or []:
                    if not isinstance(db, dict) or not db.get("name"):
                        invalid += 1
    elif isinstance(data, dict):
        # A dict with neither cookies/origins nor cookie fields is
        # garbage, not a single cookie.
        if not (data.get("name") and (data.get("domain")
                                      or data.get("host")
                                      or data.get("url"))):
            return {"cookies": [], "origins": [], "invalid": 1,
                    "parse_error": "JSON object is neither a storage "
                                   "state nor a cookie"}
        raw_cookies, origins = [data], []
    elif isinstance(data, list):
        raw_cookies, origins = data, []
    else:
        return {"cookies": [], "origins": [], "invalid": 1,
                "parse_error": "JSON %s is not a cookie file"
                               % type(data).__name__}
    cookies = []
    for x in raw_cookies:
        c = _clean_cookie(x) if isinstance(x, dict) else None
        if c:
            cookies.append(c)
        else:
            invalid += 1
    if invalid and parse_error is None and not cookies and not origins:
        parse_error = "no valid cookies/origins (%d invalid entr%s)" \
            % (invalid, "y" if invalid == 1 else "ies")
    return {"cookies": cookies, "origins": origins,
            "invalid": invalid, "parse_error": parse_error}

def read_storage_state_file(path) -> dict:
    """Parse a cookie/storage-state file from disk (see
    :func:`parse_storage_state`)."""
    return parse_storage_state(_read_capped(path))


def _clean_cookie(raw) -> Optional[dict]:
    """Normalize one cookie, preserving url-form entries normalize drops."""
    c = normalize(raw)
    if c:
        return c
    if isinstance(raw, dict) and raw.get("name") and raw.get("url"):
        secure = _as_bool(raw.get("secure", False))
        same_site = _SAME_SITE.get(
            str(raw.get("sameSite") or "").lower())
        if same_site == "None" and not secure:
            same_site = "Lax"
        _value = raw.get("value", "")
        out = {"name": str(raw["name"]),
               "value": "" if _value is None else str(_value),
               "url": str(raw["url"]),
               "path": str(raw.get("path") or "/"),
               "expires": _parse_expires(raw),
               "httpOnly": _as_bool(raw.get("httpOnly", False)),
               "secure": secure, "sameSite": same_site}
        for key in ("partitionKey", "hostOnly", "storeId"):
            if raw.get(key) is not None:
                out[key] = (_as_bool(raw[key]) if key == "hostOnly"
                            else raw[key])
        return out
    return None


# ---------------------------------------------------------------------------
# Running-profile guard (improvement #2). The GUI server owns the live
# registries (_running, drive sessions, sync sessions); it registers a
# check here so cookie I/O refuses to start a second browser on a live
# profile directory. A check returns None/False when the profile is
# free, or True / a reason string when it is held.
# ---------------------------------------------------------------------------

class ProfileBusyError(RuntimeError):
    """The profile is GUI-running / drive-held / sync-held (HTTP 409)."""

    status_code = 409


_running_check = None


def set_running_check(check) -> None:
    """Register the process-wide running-profile check (or ``None``).

    Server integration (src/gui/server.py, at app creation)::

        from src.cookies.manager import make_running_check, set_running_check
        from src.api.v1 import get_drive_registry
        set_running_check(make_running_check(
            gui_running=_running, gui_lock=_running_lock,
            drive_registry=get_drive_registry(),
            sync_manager=_sync_manager))
    """
    global _running_check
    _running_check = check


def make_running_check(gui_running=None, gui_lock=None, drive_registry=None,
                       sync_manager=None):
    """Build a running check from the server's live registries.

    :param gui_running: mapping ``name -> entry dict`` (the server's
        ``_running``) or a callable ``name -> bool|str|None``. An entry
        counts as held unless its ``status`` is a terminal one
        (``stopped``/``error``/``failed``/``closed``).
    :param gui_lock: optional lock guarding ``gui_running``.
    :param drive_registry: object with ``is_active(name)``
        (:class:`src.drive.DriveRegistry`).
    :param sync_manager: object with ``status()`` returning
        ``{"sessions": [{"master": name, "followers": {...}}, ...]}``
        (:class:`src.sync.manager.SyncManager`).
    """
    terminal = ("stopped", "error", "failed", "closed", "done")

    def check(name):
        if gui_running is not None:
            if callable(gui_running):
                reason = gui_running(name)
                if reason:
                    return reason if isinstance(reason, str) else \
                        "profile '%s' is running" % name
            else:
                if gui_lock is not None:
                    with gui_lock:
                        entry = gui_running.get(name)
                else:
                    entry = gui_running.get(name)
                if entry is not None:
                    status = entry.get("status") \
                        if isinstance(entry, dict) else None
                    if status not in terminal:
                        return ("profile '%s' is %s in the dashboard; "
                                "stop it before cookie import/export"
                                % (name, status or "running"))
        if drive_registry is not None:
            try:
                if drive_registry.is_active(name):
                    return ("profile '%s' has an active drive session; "
                            "close it before cookie import/export" % name)
            except Exception:
                pass
        if sync_manager is not None:
            try:
                sessions = sync_manager.status().get("sessions", [])
            except Exception:
                sessions = []
            for session in sessions:
                followers = session.get("followers") or {}
                if session.get("master") == name or name in followers:
                    return ("profile '%s' is in a sync session; "
                            "stop it before cookie import/export" % name)
        return None

    return check


def _check_not_running(profile_name, running_check=None) -> None:
    """Raise :class:`ProfileBusyError` when the profile is held."""
    check = running_check if running_check is not None else _running_check
    if check is None:
        return
    reason = check(profile_name)
    if reason:
        raise ProfileBusyError(
            reason if isinstance(reason, str)
            else "profile '%s' is running; stop it before cookie "
                 "import/export" % profile_name)


def _busy_result(exc) -> dict:
    return {"error": str(exc), "status": 409, "conflict": True}


def _acquire_cookie_lock(profile_name):
    """Per-profile on-disk lock for cookie/session launches (C10).

    The registry check alone left a race: a GUI/drive launch could
    start on the same dir mid-cookie-import (and backup, which takes
    the lock, could copy a dir cookie I/O was writing). Returns the
    lock handle or raises ProfileBusyError.
    """
    from src.profiles.locks import ProfileLockedError, acquire_profile_lock
    try:
        return acquire_profile_lock(profile_name, owner="cookies")
    except ProfileLockedError as exc:
        raise ProfileBusyError(str(exc))


def _invalid_entries(raw) -> list:
    """Raw entries of a pending payload that cannot be applied.

    Mirrors :func:`parse_storage_state`'s ``invalid`` accounting but
    returns the entries themselves, for quarantine (Lane A): one bad
    entry used to keep the whole pending payload alive forever, so
    every launch re-applied the valid cookies over fresher rotated
    ones. An origin with any invalid part is quarantined whole
    (its valid parts still apply; quarantine is preservation, not
    a second apply queue). Netscape payloads quarantine the
    skipped lines.
    """
    text = raw if isinstance(raw, str) else json.dumps(raw)
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        entries = []
        for line in text.splitlines():
            probe = line.strip()
            if not probe or probe.startswith("#"):
                continue
            raw_line = probe[len("#HttpOnly_"):] \
                if probe.startswith("#HttpOnly_") else line.rstrip("\r")
            parts = raw_line.split("\t") if "\t" in raw_line \
                else probe.split()
            if len(parts) < 7:
                entries.append(line)
                continue
            domain, _flag, path, secure, expiry, name = (
                part.strip() for part in parts[:6])
            value = "\t".join(parts[6:])
            if not normalize({
                    "name": name, "value": value, "domain": domain,
                    "path": path,
                    "expires": float(expiry) if expiry.replace(
                        ".", "", 1).replace("-", "", 1).isdigit()
                    else -1,
                    "secure": secure.upper() == "TRUE"}):
                entries.append(line)
        return entries
    if isinstance(data, dict) and ("cookies" in data
                                   or "origins" in data):
        entries = []
        raw_cookies = data.get("cookies")
        if raw_cookies is None:
            raw_cookies = []
        elif not isinstance(raw_cookies, list):
            entries.append({"cookies": raw_cookies})
            raw_cookies = []
        for entry in raw_cookies:
            if not (isinstance(entry, dict) and _clean_cookie(entry)):
                entries.append(entry)
        raw_origins = data.get("origins")
        if raw_origins is not None and not isinstance(raw_origins, list):
            entries.append({"origins": raw_origins})
            raw_origins = []
        for entry in raw_origins or []:
            if not isinstance(entry, dict) or not str(
                    entry.get("origin") or "").startswith(
                    ("http://", "https://")):
                entries.append(entry)
                continue
            bad = any(
                not isinstance(item, dict)
                or not isinstance(item.get("name"), str)
                or not isinstance(item.get("value"),
                                  (str, int, float, bool))
                for item in entry.get("localStorage") or [])
            bad = bad or any(
                not isinstance(db, dict) or not db.get("name")
                for db in entry.get("indexedDB") or [])
            if bad:
                entries.append(entry)
        return entries
    if isinstance(data, dict):
        return [] if _clean_cookie(data) else [data]
    if isinstance(data, list):
        return [entry for entry in data
                if not (isinstance(entry, dict)
                        and _clean_cookie(entry))]
    return [data]


def _clear_pending_with_quarantine(persona, profile_manager, raw,
                                   entries):
    """Clear pending cookie_json, quarantining invalid entries.

    One ``update`` writes both, so the payload is never cleared
    without its invalid entries landing in
    ``cookie_json_quarantine`` (appended to any existing quarantine,
    encrypted at rest by the profile manager). Only when the
    store's stored payload still matches ``raw`` — a foreign-DB
    persona never clears/quarantines into the wrong store.
    Returns ``(ok, error)``.
    """
    try:
        pm = _profile_manager(profile_manager)
        stored = pm.get(persona["name"])
        if stored.get("cookie_json") != raw:
            return False, (
                "stored cookie_json in the profile store does not "
                "match this persona; not clearing a foreign store")
        fields = {"cookie_json": None}
        if entries:
            if stored.get("cookie_quarantine_unreadable"):
                return False, (
                    "existing cookie quarantine is unreadable; "
                    "refusing to overwrite it")
            existing = []
            prior = stored.get("cookie_json_quarantine")
            if prior:
                try:
                    parsed = json.loads(prior)
                except (ValueError, TypeError):
                    parsed = prior
                existing = parsed if isinstance(parsed, list) \
                    else [parsed]
            fields["cookie_json_quarantine"] = json.dumps(
                existing + list(entries))
        pm.update(persona["name"], **fields)
    except Exception as exc:
        return False, "applied but could not clear column: %s" % exc
    persona["cookie_json"] = None
    if "cookie_json_quarantine" in fields:
        persona["cookie_json_quarantine"] = \
            fields["cookie_json_quarantine"]
    return True, None


def apply_pending_cookie_json(persona, context, engine_name,
                              profile_manager=None):
    """Apply a stored ``cookie_json`` payload at launch (C5).

    The column is cleared ONLY when the payload verifiably landed
    (H6): at least one cookie read back in the jar or one origin
    applied, and no origin skipped. All-expired / nothing-applied /
    partially-skipped payloads are KEPT (reported via
    ``pending_cookie_json_kept``) instead of being destroyed on
    first launch. Lane A: entries that can never parse/apply do
    not block clearing — they are quarantined into
    ``cookie_json_quarantine`` in the same write that clears the
    column, so the valid part is not re-applied over rotated
    cookies on every launch. Clearing goes through
    ``profile_manager`` when given, and only when that store's
    stored payload still matches this persona's — a foreign-DB
    persona never clears the wrong store. Returns counts, or None
    when nothing is pending.
    """
    raw = (persona or {}).get("cookie_json")
    if not raw:
        return None
    try:
        state = parse_storage_state(
            raw if isinstance(raw, str) else json.dumps(raw))
    except Exception as exc:
        return {"error": "stored cookie_json unparseable: %s" % exc,
                "cookies_applied": 0,
                "pending_cookie_json_kept": True}
    if not state["cookies"] and not state["origins"]:
        entries = _invalid_entries(raw) if state.get("invalid") else []
        if entries:
            # Nothing valid will ever land: quarantine the invalid
            # payload and clear, instead of retrying it forever.
            ok, error = _clear_pending_with_quarantine(
                persona, profile_manager, raw, entries)
            return {"error": ("stored cookie_json held only invalid "
                              "entries; quarantined %d"
                              % len(entries)) if ok else error,
                    "cookies_applied": 0,
                    "cookies_quarantined": len(entries) if ok else 0,
                    "pending_cookie_json_kept": not ok}
        return {"error": "stored cookie_json held no cookies/origins",
                "cookies_applied": 0,
                "pending_cookie_json_kept": True}
    try:
        counts = apply_storage_state(
            context, state["cookies"], state["origins"],
            engine_name=engine_name, clear=False, allow_navigation=True,
            profile_name=(persona or {}).get("name"))
    except Exception as exc:
        return {"error": "stored cookie_json apply failed: %s" % exc,
                "cookies_applied": 0,
                "pending_cookie_json_kept": True}
    landed = (counts.get("cookies_verified", 0) > 0
              or counts.get("origins_applied", 0) > 0)
    # L6-03: a PARTIAL landing must not destroy the only copy.
    # Clear only when every live cookie applied AND read back
    # (expired ones are dropped+counted, not lost silently) and
    # every origin applied. Lane A: unparseable entries no longer
    # block clearing — they are quarantined in the clearing write
    # (below), so a complete valid landing clears exactly once.
    complete = (
        landed
        and not counts.get("origins_skipped")
        and counts.get("cookies_applied", 0)
            == counts.get("cookies_expected", -1)
        and counts.get("cookies_verified", 0)
            == counts.get("cookies_applied", 0)
        and counts.get("origins_applied", 0)
            >= counts.get("origins_expected", 0))
    if not complete:
        counts["pending_cookie_json_kept"] = True
        counts.setdefault(
            "error",
            "stored cookie_json did not verifiably land "
            "(applied=%s verified=%s dropped_expired=%s "
            "origins_skipped=%s); kept for retry/inspection"
            % (counts.get("cookies_applied"),
               counts.get("cookies_verified"),
               counts.get("cookies_dropped_expired"),
               counts.get("origins_skipped")))
        return counts
    entries = _invalid_entries(raw) if state.get("invalid") else []
    ok, error = _clear_pending_with_quarantine(
        persona, profile_manager, raw, entries)
    if not ok:
        counts["pending_cookie_json_kept"] = True
        counts["error"] = error
        return counts
    counts["cookies_quarantined"] = len(entries)
    counts["pending_cookie_json_kept"] = False
    return counts


# ---------------------------------------------------------------------------
# Adaptation: browser round-trip through the profile's OWN engine.
# ---------------------------------------------------------------------------

def _export_dir() -> str:
    """Cookie-export dir, honoring ANTIDETECT_HOME (see src.paths)."""
    return _paths.cookie_exports_dir(create=True)

_EXPORT_FORMATS = ("cookie-editor", "netscape", "playwright")

#: How long a converted session cookie stays valid after import into a
#: Chromium profile (Chromium drops session cookies on restart).
SESSION_COOKIE_TTL_SECONDS = 30 * 24 * 60 * 60

#: ~400 days: Firefox's (and Chromium's) maximum cookie lifetime.
_MAX_COOKIE_AGE_SECONDS = 34560000


def _safe_filename(name: str) -> str:
    """Make a profile name safe for use as a file name."""
    return re.sub(r"[^A-Za-z0-9_.-]", "_", name) or "profile"


def _profile_manager(profile_manager=None):
    """Return a ProfileManager (lazy so tests can inject a temp-db one)."""
    if profile_manager is not None:
        return profile_manager
    from src.profiles.manager import ProfileManager
    return ProfileManager()


def _engine_for(persona):
    """The engine that owns this persona's cookie store."""
    from src.engines import get_engine
    return get_engine(persona.get("engine") or "camoufox")


def _launch_headless_ex(persona):
    """Launch the profile headless via its own engine.

    Returns ``(launched, proxy_stripped, engine_name)``. Raises
    RuntimeError when the engine's browser binary is missing (checked
    BEFORE launching so no download is ever triggered) and ValueError
    on an unknown engine name.

    Cookie I/O itself does not depend on the proxy (reading/writing the
    local store visits no site; origins are applied via
    ``set_storage_state``, also navigation-free), so when the launch
    fails only because of the proxy we retry once with the proxy
    stripped from a persona *copy* — the profile keeps its proxy for
    real browsing, and the cookie jar is identical either way. This is
    explicit and narrow, never a silent no-proxy fallback for browsing:
    ``proxy_stripped`` is reported to the caller, and the one
    navigation-based fallback (localStorage origin-replay) is disabled
    for a stripped launch so origins are never visited from the real
    IP. Known proxy-caused launch failures:

    - camoufox's optional ``geoip`` extra is not installed — proxied
      profiles set ``geoip=True``; it only affects spoofed
      locale/timezone signals, irrelevant to the cookie store.
    - a proxy-authentication refusal from the browser build
      (authenticated SOCKS normally goes through src/proxy/relay.py;
      this covers builds/paths where it still surfaces).
    """
    engine = _engine_for(persona)
    try:
        binary_ok = engine.binary_present()
    except Exception:
        binary_ok = False
    if not binary_ok:
        hint = ("run setup_browser.py first" if engine.name == "camoufox"
                else "install it with: python -m patchright install "
                     "chromium")
        raise RuntimeError(
            "%s browser binary not installed; %s" % (engine.name, hint))
    try:
        return engine.launch_profile(persona, headless=True), False, \
            engine.name
    except Exception as exc:
        msg = str(exc).lower()
        proxy_caused = (
            "geoip" in msg
            or ("socks5" in msg and "authentication" in msg)
            or "proxy authentication" in msg
        )
        if not proxy_caused or not persona.get("proxy"):
            raise
        stripped = dict(persona)
        stripped["proxy"] = None
        return engine.launch_profile(stripped, headless=True), True, \
            engine.name


def _launch_headless(persona):
    """Launch the profile headless and return the LaunchedProfile.

    Back-compat wrapper over :func:`_launch_headless_ex` (which see for
    the proxy-strip contract).
    """
    launched, _stripped, _engine = _launch_headless_ex(persona)
    return launched


def _read_storage_state(context) -> dict:
    """Read cookies + origins (incl. IndexedDB) from a live context.

    Tries ``storage_state(indexed_db=True)`` first (verified on both
    engines), then plain ``storage_state()``, then ``cookies()`` alone.
    """
    for kwargs in ({"indexed_db": True}, {}):
        try:
            state = context.storage_state(**kwargs)
        except Exception:
            continue
        if isinstance(state, dict):
            cookies = [c for c in (_clean_cookie(dict(c)) for c in
                                   state.get("cookies") or []) if c]
            return {"cookies": cookies,
                    "origins": normalize_origins(state.get("origins") or [])}
    jar = [c for c in (normalize(dict(c)) for c in context.cookies()) if c]
    return {"cookies": jar, "origins": []}


def _firefox_profile_origins(profile_name: str) -> list:
    """Origins with storage in a Camoufox profile dir, from disk layout.

    Firefox stores per-origin data under
    ``storage/default/<scheme>+++<host>[+<port>][^partition]``. The
    Playwright Firefox driver only reports ``storage_state`` origins
    for origins loaded in the current launch (verified: a fresh
    headless launch exports ``origins: []`` even when localStorage /
    IndexedDB are present and readable after visiting the origin;
    Chromium enumerates all). Export therefore enumerates origins
    from the profile dir and visits each one to materialise it.
    """
    base = os.path.join(_paths.profiles_dir(), profile_name,
                        "storage", "default")
    origins = []
    try:
        names = os.listdir(base)
    except OSError:
        return origins
    for name in sorted(names):
        head = name.split("^", 1)[0]
        scheme, sep, rest = head.partition("+++")
        if not sep or scheme not in ("http", "https") or not rest:
            continue
        host, plus, port = rest.rpartition("+")
        if plus and port.isdigit() and host:
            origins.append("%s://%s:%s" % (scheme, host, port))
        else:
            origins.append("%s://%s" % (scheme, rest))
    return origins


def _chromium_profile_origins(profile_name: str) -> list:
    """Origins with storage in a Patchright profile dir, from disk.

    IndexedDB dir names (``https_example.com_0.indexeddb.leveldb``)
    plus origin strings embedded in Local/Session Storage leveldb
    files. A localStorage-only origin has no cookie domain, so the
    jar alone never enumerates it (H5). False positives are harmless:
    materialisation is network-free (route-fulfilled) and
    storage_state only reports origins that actually hold storage.
    """
    origins = []
    base = os.path.join(_paths.profiles_dir(), profile_name, "Default")
    idb_dir = os.path.join(base, "IndexedDB")
    try:
        for name in sorted(os.listdir(idb_dir)):
            m = re.match(r"^(https?)_(.+)_\d+\.indexeddb", name)
            if m:
                host = m.group(2).replace("_", ".")
                origin = "%s://%s" % (m.group(1), host)
                if origin not in origins:
                    origins.append(origin)
    except OSError:
        pass
    pattern = re.compile(rb"https?://[A-Za-z0-9.-]+(?::\d{1,5})?")
    scanned = 0
    for sub in ("Local Storage/leveldb", "Session Storage"):
        folder = os.path.join(base, *sub.split("/"))
        try:
            names = sorted(os.listdir(folder))
        except OSError:
            continue
        for name in names:
            if not name.endswith((".log", ".ldb")):
                continue
            path = os.path.join(folder, name)
            try:
                size = os.path.getsize(path)
                if scanned + size > 64 * 1024 * 1024:
                    continue
                scanned += size
                with open(path, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            for match in pattern.findall(data):
                try:
                    origin = match.decode("ascii").rstrip(".")
                except UnicodeDecodeError:
                    continue
                host = origin.split("://", 1)[1].split(":")[0]
                if "." in host or host == "localhost" or \
                        re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
                    if origin not in origins:
                        origins.append(origin)
    return origins


def _materialise_origins(context, origins, allow_navigation=True):
    """Load each origin so storage_state reports its storage (H5).

    Network-free first: every request is route-fulfilled with a
    blank page, so the origin document is created locally and its
    on-disk localStorage/IndexedDB becomes visible — this works
    when the network/proxy is broken (exactly when migration
    matters) and never leaks the real IP, so it is safe even on a
    proxy-stripped launch. Only when route interception is
    unavailable does it fall back to real navigation, and then
    only when ``allow_navigation`` (proxy intact).
    Returns ``(attempted, failed)`` origin lists.
    """
    attempted, failed = [], []
    routed = False
    handler = None
    if hasattr(context, "route"):
        _targets = {str(o).rstrip("/") for o in origins}

        def handler(route, request=None):
            # Only intercept the origins being materialised; other
            # tabs/requests (live launch, L6-02 pending apply) must
            # never be blank-fulfilled.
            try:
                req = request or route.request
                url = str(getattr(req, "url", "") or "")
                from urllib.parse import urlsplit
                parts = urlsplit(url)
                origin = "%s://%s" % (parts.scheme, parts.netloc)
                if origin not in _targets:
                    route.continue_()
                    return
            except Exception:
                pass
            try:
                route.fulfill(status=200, content_type="text/html",
                              body="<html><head><title></title>"
                                   "</head><body></body></html>")
            except Exception:
                try:
                    route.abort()
                except Exception:
                    pass
        try:
            context.route("**/*", handler)
            routed = True
        except Exception:
            routed = False
    if not routed and not allow_navigation:
        return [], list(origins)
    try:
        for origin in origins:
            attempted.append(origin)
            page = None
            try:
                page = context.new_page()
                page.goto(origin + "/", wait_until="domcontentloaded",
                          timeout=8000)
            except Exception:
                failed.append(origin)
            finally:
                if page is not None:
                    try:
                        page.close()
                    except Exception:
                        pass
    finally:
        if routed and hasattr(context, "unroute"):
            try:
                context.unroute("**/*", handler)
            except Exception:
                pass
    return attempted, failed


def export_cookies(profile_name, fmt="cookie-editor", profile_manager=None,
                   running_check=None):
    """Export a profile's live cookie jar to a file.

    Launches the profile headless through its own engine, so the store
    read is the one the profile actually uses. The ``playwright``
    format is a full storage state: real ``origins`` (localStorage +
    IndexedDB) are included, not a hard-coded empty list. On Camoufox
    this visits each stored origin once (Firefox only reports origins
    loaded in the launch; Chromium enumerates them directly) — through
    the profile's proxy, never on a proxy-stripped fallback launch.

    :param profile_name: name of an existing profile.
    :param fmt: ``'cookie-editor'`` (flat extension-style JSON list),
        ``'netscape'`` (``cookies.txt``), or ``'playwright'``
        (storage-state JSON with origins).
    :param profile_manager: optional injected manager (tests).
    :param running_check: optional busy check overriding the
        registered one (see :func:`set_running_check`).
    :return: the exported file path (str) on success, or
        ``{'error': msg}`` — unknown profile/format, missing browser
        binary, or ``{'error': msg, 'status': 409, 'conflict': True}``
        when the profile is running/drive-held/sync-held. Never raises
        for those cases.
    """
    if fmt not in _EXPORT_FORMATS:
        return {"error": "unknown format %r; expected one of %s"
                % (fmt, list(_EXPORT_FORMATS))}
    pm = _profile_manager(profile_manager)
    try:
        persona = pm.get(profile_name)
    except (KeyError, LookupError):
        return {"error": "no profile named '%s'" % profile_name}
    if persona.get("deleted_at") is not None:
        return {"error": "profile '%s' is in trash" % profile_name}
    try:
        _check_not_running(profile_name, running_check)
        _lock = _acquire_cookie_lock(profile_name)
    except ProfileBusyError as exc:
        return _busy_result(exc)
    export_report = None
    try:
        launched, stripped, engine_name = _launch_headless_ex(
            dict(persona, _profile_lock=_lock))
    except (RuntimeError, ValueError) as exc:
        _lock.release()
        return {"error": str(exc)}
    except Exception as exc:
        _lock.release()
        return {"error": "launch failed: %s" % exc}
    try:
        if fmt == "playwright":
            state = _read_storage_state(launched.browser)
            # Both engines only report origins loaded this launch
            # (H5). Enumerate candidates from disk (Firefox storage
            # layout / Chromium IndexedDB+leveldb, incl.
            # localStorage-only origins) plus cookie domains, then
            # materialise network-free via route fulfilment.
            known = [o["origin"] for o in state["origins"]]
            if engine_name == "camoufox":
                candidates = _firefox_profile_origins(profile_name)
            else:
                candidates = _chromium_profile_origins(profile_name)
            _cand_hosts = {o.split("://", 1)[1] for o in candidates}
            for c in state["cookies"]:
                host = str(c.get("domain") or "").lstrip(".")
                if host and host not in _cand_hosts:
                    cand = "%s://%s" % (
                        "https" if c.get("secure") else "http", host)
                    candidates.append(cand)
                    _cand_hosts.add(host)
            todo = [o for o in candidates if o not in known]
            truncated = max(0, len(todo) - 500)
            todo = todo[:500]
            _attempted, failed = _materialise_origins(
                launched.browser, todo,
                allow_navigation=not stripped)
            state = _read_storage_state(launched.browser)
            jar, origins = state["cookies"], state["origins"]
            exported = [o["origin"] for o in origins]
            export_report = {
                "origins_candidates": candidates,
                "origins_exported": exported,
                "origins_not_in_export": [
                    o for o in candidates if o not in exported],
                "origins_materialise_failed": failed,
                "origins_truncated": truncated,
                "plaintext_session": True,
                "note": "origins_not_in_export lists candidate "
                        "origins with no storage in the export "
                        "(cookie-only domains legitimately appear)",
            }
        else:
            jar = [c for c in
                   (normalize(dict(c)) for c in launched.browser.cookies())
                   if c]
            origins = []
    finally:
        from src.profiles.lifecycle import close_and_confirm
        close_and_confirm(launched, lock=_lock,
                          label="cookies '%s'" % profile_name)

    export_dir = _export_dir()
    # Format-suffixed + name-hash filename (C9): cookie-editor and
    # playwright used to overwrite each other, and _safe_filename
    # collisions (a/b vs a_b) overwrote other profiles' exports.
    import hashlib as _hashlib
    digest = _hashlib.sha256(profile_name.encode()).hexdigest()[:8]
    base = "%s-%s-%s" % (_safe_filename(profile_name), digest, fmt)
    try:
        if fmt == "netscape":
            body = to_netscape(jar)
            ext = "txt"
        elif fmt == "playwright":
            _doc = json.loads(dumps(jar, fmt="json", origins=origins))
            if export_report is not None:
                _doc["_export"] = export_report
            body = json.dumps(_doc, indent=2)
            ext = "json"
        else:  # cookie-editor: the extension's own dialect
            body = json.dumps(to_cookie_editor(jar), indent=2)
            ext = "json"
    except ValueError as exc:
        return {"error": str(exc)}
    path = os.path.join(export_dir, "%s.%s" % (base, ext))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(body)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def _to_playwright_add(cookies: list) -> list:
    """Convert normalized cookies to the Camoufox/Firefox add shape.

    Three quirks of our Camoufox/Firefox build, all verified empirically:

    1. *Domain*-based ``add_cookies`` calls are silently dropped, so every
       cookie is rewritten in *url* form (``https://`` for secure cookies,
       ``http://`` otherwise; leading dot stripped from the domain; the
       cookie path embedded in the URL). This Playwright build also rejects
       ``url`` combined with ``domain``/``path`` keys, so only ``url`` is
       passed.
    2. Firefox enforces a hard ~400-day maximum cookie lifetime: any
       ``expires`` beyond ``now + 34560000`` s is rejected, so such values
       are clamped to the cap (the session stays logged in as long as the
       browser allows).
    3. Session cookies (``expires <= 0``) omit ``expires`` entirely.
    """
    cap = int(time.time()) + _MAX_COOKIE_AGE_SECONDS
    out = []
    for c in cookies:
        host = str(c.get("domain") or "").lstrip(".")
        if not host and c.get("url"):
            from urllib.parse import urlsplit
            host = urlsplit(str(c["url"])).hostname or ""
        if not host or not c.get("name"):
            continue
        scheme = "https" if c.get("secure") else "http"
        path = c.get("path") or "/"
        if not path.startswith("/"):
            path = "/" + path
        entry = {
            "name": c["name"],
            "value": c.get("value", ""),
            "url": "%s://%s%s" % (scheme, host, path),
            "httpOnly": bool(c.get("httpOnly")),
            "secure": bool(c.get("secure")),
            "sameSite": c.get("sameSite") or "Lax",
        }
        try:
            expires = float(c.get("expires", -1))
        except (TypeError, ValueError):
            expires = -1
        if expires > 0:
            entry["expires"] = min(int(expires), cap)
        out.append(entry)
    return out


def _to_chromium_add(cookies: list):
    """Convert normalized cookies to the Patchright/Chromium add shape.

    Domain-form entries (Chromium honors them; url-form input is passed
    through as url-form). Session cookies get a 30-day expiry — Chromium
    does not persist them across a restart, so an imported login would
    die on first close. Returns ``(entries, made_persistent)``.
    """
    now = int(time.time())
    cap = now + _MAX_COOKIE_AGE_SECONDS
    deadline = now + SESSION_COOKIE_TTL_SECONDS
    out, made_persistent = [], 0
    for c in cookies:
        if not c.get("name") or not (c.get("domain") or c.get("url")):
            continue
        entry = {
            "name": c["name"],
            "value": c.get("value", ""),
            "httpOnly": bool(c.get("httpOnly")),
            "secure": bool(c.get("secure")),
            "sameSite": c.get("sameSite") or "Lax",
        }
        if c.get("domain"):
            entry["domain"] = str(c["domain"])
            entry["path"] = str(c.get("path") or "/")
        else:
            entry["url"] = str(c["url"])
        try:
            expires = float(c.get("expires", -1))
        except (TypeError, ValueError):
            expires = -1
        if expires > 0:
            entry["expires"] = min(int(expires), cap)
        else:
            entry["expires"] = deadline
            made_persistent += 1
        out.append(entry)
    return out, made_persistent


def _to_add_cookies(cookies: list, engine_name: str):
    """Per-engine ``add_cookies`` conversion.

    Returns ``(entries, session_cookies_made_persistent)``. Session
    cookies get a 30-day expiry on both engines (neither persists them
    across a profile close — verified experimentally).
    """
    if engine_name == "patchright":
        return _to_chromium_add(cookies)
    deadline = int(time.time()) + SESSION_COOKIE_TTL_SECONDS
    converted, made_persistent = [], 0
    for c in cookies:
        c = dict(c)
        try:
            expires = float(c.get("expires", -1))
        except (TypeError, ValueError):
            expires = -1
        if expires <= 0:
            c["expires"] = deadline
            made_persistent += 1
        converted.append(c)
    return _to_playwright_add(converted), made_persistent


def _state_cookie(cookie: dict, engine_name: str, now: int,
                  make_persistent=True):
    """One cookie in storage-state form for ``set_storage_state``.

    Returns ``(entry, made_persistent)``. Chromium session cookies are
    made persistent (30 days); expiries are clamped to the ~400-day cap
    both engines enforce.
    """
    entry = {"name": cookie["name"], "value": cookie.get("value", ""),
             "path": str(cookie.get("path") or "/"),
             "httpOnly": bool(cookie.get("httpOnly")),
             "secure": bool(cookie.get("secure")),
             "sameSite": cookie.get("sameSite") or "Lax"}
    if cookie.get("domain"):
        entry["domain"] = str(cookie["domain"])
    elif cookie.get("url"):
        from urllib.parse import urlsplit
        entry["domain"] = urlsplit(str(cookie["url"])).hostname or ""
    if not entry.get("domain"):
        return None, 0
    # M4: partitioning/host scope must survive the merge rewrite.
    for key in ("partitionKey", "hostOnly", "storeId"):
        if cookie.get(key) is not None:
            entry[key] = cookie[key]
    try:
        expires = float(cookie.get("expires", -1))
    except (TypeError, ValueError):
        expires = -1
    made_persistent = 0
    if expires > 0:
        entry["expires"] = min(expires, now + _MAX_COOKIE_AGE_SECONDS)
    elif make_persistent:
        # Neither engine persists session cookies across a close.
        entry["expires"] = now + SESSION_COOKIE_TTL_SECONDS
        made_persistent = 1
    else:
        # Current-jar cookie in a merge: leave its session expiry
        # alone — an unrelated import must not extend it (M4).
        entry["expires"] = -1
    return entry, made_persistent


def _merge_state(current: dict, cookies: list, origins: list,
                 engine_name: str):
    """Merge incoming cookies/origins over the profile's current state.

    ``set_storage_state`` replaces everything, so an additive import
    must hand it the union: current cookies/origins survive unless the
    import overwrites the same cookie (name+domain+path), localStorage
    key, or IndexedDB database. Returns ``(state, made_persistent)``.
    """
    now = int(time.time())
    merged_cookies = {}
    made_persistent = 0
    for raw in (current.get("cookies") or []):
        c = _clean_cookie(dict(raw))
        if c:
            entry, _ = _state_cookie(c, engine_name, now,
                                     make_persistent=False)
            if entry:
                merged_cookies[_cookie_identity(entry)] = entry
    for c in cookies:
        entry, made = _state_cookie(c, engine_name, now)
        if entry:
            made_persistent += made
            merged_cookies[_cookie_identity(entry)] = entry

    merged_origins = {}
    for entry in normalize_origins(current.get("origins") or []):
        merged_origins[entry["origin"]] = entry
    for entry in origins:
        existing = merged_origins.get(entry["origin"])
        if existing is None:
            merged_origins[entry["origin"]] = copy.deepcopy(entry)
            continue
        ls = {i["name"]: i["value"] for i in existing["localStorage"]}
        for item in entry["localStorage"]:
            ls[item["name"]] = item["value"]
        existing["localStorage"] = [{"name": n, "value": v}
                                    for n, v in sorted(ls.items())]
        if entry.get("indexedDB"):
            dbs = {db["name"]: db for db in existing.get("indexedDB") or []}
            for db in entry["indexedDB"]:
                dbs[db["name"]] = copy.deepcopy(db)
            existing["indexedDB"] = [dbs[n] for n in sorted(dbs)]
    state = {"cookies": list(merged_cookies.values()),
             "origins": [merged_origins[o] for o in sorted(merged_origins)]}
    return state, made_persistent


def _replay_local_storage(context, origins: list):
    """Fallback origin-replay: visit each origin, write its localStorage.

    Promoted from the migration lane. NAVIGATES — callers must only use
    this when the launch kept the profile's proxy. Returns
    ``(origins_applied, items_applied)``; one unreachable origin does
    not sink the rest.
    """
    origins_applied = items_applied = 0
    for entry in origins:
        items = entry.get("localStorage") or []
        if not items:
            continue
        page = context.new_page()
        try:
            page.goto(entry["origin"], wait_until="domcontentloaded",
                      timeout=30000)
            page.evaluate(
                """(items) => {
                    for (const it of items) {
                        try { localStorage.setItem(it.name, it.value); }
                        catch (e) { /* origin may deny storage */ }
                    }
                }""",
                items)
            origins_applied += 1
            items_applied += len(items)
        except Exception:
            pass
        finally:
            try:
                page.close()
            except Exception:
                pass
    return origins_applied, items_applied


def apply_storage_state(context, cookies, origins, engine_name="camoufox",
                        clear=False, allow_navigation=True,
                        profile_name=None) -> dict:
    """Apply cookies + origins to an open persistent context.

    Shared by the cookie lane and the migration lane. Cookies go
    through the per-engine conversion; when origins are present the
    whole state is applied with ``set_storage_state`` (merged over the
    current state unless ``clear``), which carries localStorage and
    IndexedDB without navigating. Fallback (no ``set_storage_state``):
    ``add_cookies`` + localStorage origin-replay when
    ``allow_navigation`` (proxy intact), IndexedDB counted skipped.

    Returns counts only — values are never logged or returned:
    ``{cookies_applied, session_cookies_made_persistent,
    origins_applied, localstorage_items_applied,
    indexeddb_origins_applied, indexeddb_databases_applied,
    origins_skipped}``.
    """
    _now = int(time.time())
    _all = [c for c in (_clean_cookie(dict(c)) for c in
                        cookies or []) if c]
    # Expired cookies are dropped AND counted (C9: they used to be
    # counted as imported while the browser discarded them).
    _live = [c for c in _all
             if not (isinstance(c.get("expires"), (int, float))
                     and 0 < c["expires"] < _now)]
    dropped_expired = len(_all) - len(_live)
    # Dedupe (last wins) so counts never overstate (M4).
    _by_key = {}
    for c in _live:
        _by_key[_cookie_identity(c)] = c
    clean_cookies = list(_by_key.values())
    clean_origins = normalize_origins(origins or [])
    counts = {"cookies_applied": 0,
              "cookies_dropped_expired": dropped_expired,
              "cookies_verified": 0,
              "session_cookies_made_persistent": 0,
              "origins_applied": 0,
              "localstorage_items_applied": 0,
              "indexeddb_origins_applied": 0,
              "indexeddb_databases_applied": 0,
              "origins_skipped": 0}
    ls_origins = [o for o in clean_origins if o["localStorage"]]
    idb_origins = [o for o in clean_origins if o.get("indexedDB")]
    counts["cookies_expected"] = len(clean_cookies)
    counts["origins_expected"] = len(
        [o for o in clean_origins
         if o["localStorage"] or o.get("indexedDB")])

    # Lane5 rollback snapshot: every destructive step below
    # (set_storage_state replace, clear_cookies) used to run with
    # no way back — a mid-apply failure wiped the existing jar /
    # origins and the fallback then failed on top of the empty
    # state. Snapshot the current state FIRST; a clear import
    # whose existing state cannot even be read is refused before
    # anything is touched.
    _snapshot = None
    if clear or clean_origins:
        if clear and profile_name and allow_navigation:
            # Make the snapshot complete: Firefox reports only
            # origins loaded this launch (L6-02), so materialise
            # disk origins before snapshotting a clear import.
            # If any cannot be materialised, refuse the clear —
            # proceeding could wipe origins we cannot restore.
            try:
                _cands = (_firefox_profile_origins(profile_name)
                          if engine_name == "camoufox"
                          else _chromium_profile_origins(profile_name))
                _known = {o["origin"] for o in
                          _read_storage_state(context)["origins"]}
                _todo = [o for o in _cands if o not in _known]
                if len(_todo) > 500:
                    raise RuntimeError(
                        "too many stored origins to enumerate safely")
                _att, _failed = _materialise_origins(
                    context, _todo, allow_navigation=True)
                if _failed:
                    raise RuntimeError(
                        "stored origins could not be enumerated: %s"
                        % ", ".join(_failed[:5]))
            except Exception as exc:
                raise RuntimeError(
                    "refusing clear import: existing storage could "
                    "not be snapshotted for rollback (%s)" % exc)
        try:
            _snapshot = _read_storage_state(context)
        except Exception:
            _snapshot = None
        if clear and _snapshot is None:
            raise RuntimeError(
                "refusing clear import: existing cookies could "
                "not be read for rollback")

    def _rollback():
        """Restore the pre-import snapshot; True when restored."""
        if _snapshot is None:
            return False
        if hasattr(context, "set_storage_state"):
            try:
                state, _made = _merge_state(
                    _snapshot, [], [], engine_name)
                context.set_storage_state(state)
                return True
            except Exception:
                pass
        # Cookie restore (known-good old cookies go back), then
        # best-effort localStorage replay when navigation is
        # allowed. IndexedDB cannot be replayed this way.
        try:
            context.clear_cookies()
            old_entries, _made = _to_add_cookies(
                _snapshot.get("cookies") or [], engine_name)
            if old_entries:
                context.add_cookies(old_entries)
        except Exception:
            return False
        if allow_navigation:
            try:
                _replay_local_storage(
                    context,
                    [o for o in _snapshot.get("origins") or []
                     if o.get("localStorage")])
            except Exception:
                pass
        return True

    _set_attempted = False
    if (clean_origins or clear) and hasattr(context, "set_storage_state"):
        try:
            current = {"cookies": [], "origins": []} if clear \
                else _read_storage_state(context)
            if clean_origins and not clear and profile_name:
                # L6-02: Firefox (and Chromium for LS-only origins)
                # reports only origins loaded this launch; merging
                # over that partial view + set_storage_state REPLACES
                # the whole state and wipes every unloaded origin.
                # Materialise disk origins first (as export does);
                # if any cannot be materialised, do NOT take the
                # replacing path — fall through to add_cookies +
                # replay, which never wipes other origins.
                if engine_name == "camoufox":
                    candidates = _firefox_profile_origins(profile_name)
                else:
                    candidates = _chromium_profile_origins(profile_name)
                known = {o["origin"] for o in current["origins"]}
                todo = [o for o in candidates if o not in known]
                if len(todo) > 500:
                    raise RuntimeError(
                        "too many stored origins to enumerate safely")
                _attempted, failed = _materialise_origins(
                    context, todo,
                    allow_navigation=allow_navigation)
                if failed:
                    raise RuntimeError(
                        "stored origins could not be enumerated: %s"
                        % ", ".join(failed[:5]))
                if todo:
                    current = _read_storage_state(context)
            state, made = _merge_state(current, clean_cookies,
                                       clean_origins, engine_name)
            _set_attempted = True
            context.set_storage_state(state)
            counts["cookies_applied"] = sum(
                1 for c in clean_cookies
                if _state_cookie(c, engine_name, _now)[0] is not None)
            counts["session_cookies_made_persistent"] = made
            counts["origins_applied"] = len(
                [o for o in clean_origins
                 if o["localStorage"] or o.get("indexedDB")])
            counts["localstorage_items_applied"] = sum(
                len(o["localStorage"]) for o in ls_origins)
            counts["indexeddb_origins_applied"] = len(idb_origins)
            counts["indexeddb_databases_applied"] = sum(
                len(o["indexedDB"]) for o in idb_origins)
            counts["cookies_verified"] = _verified_count(
                context, clean_cookies)
            return counts
        except Exception as exc:
            if _set_attempted:
                # The replacing write itself failed, possibly
                # after wiping the old state: restore the
                # snapshot before any fallback touches the jar.
                # (Failures before the write leave state intact
                # and must NOT trigger a replacing rollback —
                # L6-02 partial-origin view.)
                if not _rollback():
                    raise RuntimeError(
                        "cookie import failed (%s) and restoring "
                        "the previous cookies/storage also failed"
                        % exc)
                counts["rollback_restored"] = True
            # Fall through to add_cookies + replay (never wipes
            # other origins); say why the replacing path was skipped.
            counts["origins_merge_note"] = (
                "set_storage_state merge skipped (%s); applied via "
                "add_cookies/origin-replay instead" % exc)

    entries, made = _to_add_cookies(clean_cookies, engine_name)
    if clear:
        # Add-then-swap: the new batch is applied (validated by
        # the engine) BEFORE anything is cleared, so a rejected
        # batch leaves the existing jar untouched. Then clear and
        # re-add the known-good batch; any failure there rolls
        # back to the snapshot instead of leaving an empty jar.
        try:
            if entries:
                context.add_cookies(entries)
            context.clear_cookies()
            counts["cleared"] = True
            if entries:
                context.add_cookies(entries)
        except Exception as exc:
            if _rollback():
                counts["rollback_restored"] = True
            raise RuntimeError(
                "clear cookie import failed; previous cookies %s"
                % ("restored" if counts.get("rollback_restored")
                   else "could not be restored")) from exc
        # No set_storage_state: localStorage/IndexedDB cannot be
        # cleared here — say so instead of reporting full success.
        counts["storage_cleared"] = False
        counts["clear_note"] = (
            "cookies cleared; localStorage/IndexedDB NOT cleared "
            "(set_storage_state unavailable on this context)")
    elif entries:
        context.add_cookies(entries)
    counts["cookies_applied"] = len(entries)
    counts["session_cookies_made_persistent"] = made
    if ls_origins and allow_navigation:
        applied, items = _replay_local_storage(context, ls_origins)
        counts["origins_applied"] = applied
        counts["localstorage_items_applied"] = items
        counts["origins_skipped"] += len(ls_origins) - applied
    elif ls_origins:
        # Proxy-stripped launch: never visit origins from the real IP.
        counts["origins_skipped"] += len(ls_origins)
    if idb_origins:
        counts["origins_skipped"] += len(idb_origins)
    counts["cookies_verified"] = _verified_count(context, clean_cookies)
    return counts


def _verified_count(context, clean_cookies):
    """Readback: how many applied cookies are actually in the jar.

    Counts were previously asserted, never verified (C9). Matches
    name+domain (leading dot ignored); 0 when readback is
    unavailable on a fake/foreign context.
    """
    try:
        jar = context.cookies()
    except Exception:
        return 0
    present = [(c.get("name"),
                str(c.get("domain") or "").lstrip("."),
                str(c.get("path") or "/"), c.get("value"))
               for c in jar if isinstance(c, dict)]
    verified = 0
    for c in clean_cookies:
        host = str(c.get("domain") or "").lstrip(".")
        if not host and c.get("url"):
            from urllib.parse import urlsplit
            host = urlsplit(str(c["url"])).hostname or ""
        key = (c.get("name"), host, str(c.get("path") or "/"),
               c.get("value"))
        if key in present:
            present.remove(key)  # one jar entry verifies one cookie
            verified += 1
    return verified


def import_cookies(profile_name, path, clear=False, profile_manager=None,
                   running_check=None):
    """Import cookies (and origins) from a file into a profile.

    The file format is auto-detected (extension JSON, Playwright
    storage state — origins included — or Netscape ``cookies.txt``).
    The profile is launched headless through its own engine, so the
    store written is the one it reads. With ``clear=True`` the
    existing jar/storage is replaced by exactly what the file carries;
    otherwise the import merges over the current state. Session
    cookies are made persistent (30 days) on both engines. Importing
    an empty file is a no-op (no browser launch).

    :param profile_name: name of an existing profile.
    :param path: cookie/storage-state file to import.
    :param clear: replace existing cookies/storage instead of merging.
    :param profile_manager: optional injected manager (tests).
    :param running_check: optional busy check overriding the
        registered one (see :func:`set_running_check`).
    :return: ``{'imported': n}`` — plus, when origins were carried,
        ``origins_applied`` / ``localstorage_items_applied`` /
        ``indexeddb_origins_applied`` /
        ``session_cookies_made_persistent`` / ``origins_skipped``
        counts — or ``{'error': msg}`` (with ``status: 409`` /
        ``conflict: True`` when the profile is running).
    """
    try:
        state = read_storage_state_file(path)
    except OSError as exc:
        return {"error": "cannot read cookie file: %s" % exc}
    except Exception as exc:
        return {"error": "cannot parse cookie file: %s" % exc}
    cookies, origins = state["cookies"], state["origins"]
    # L6-16: garbage is an error, never a silent empty success —
    # and never a reason to CLEAR a live jar.
    if state.get("parse_error"):
        return {"error": "cannot parse cookie file: %s"
                         % state["parse_error"],
                "imported": 0,
                "cookies_invalid": state.get("invalid", 0)}
    if not cookies and not origins and not clear:
        return {"imported": 0,
                "cookies_invalid": state.get("invalid", 0)}
    # Empty file + clear=True still launches and clears (C9: it
    # used to no-op while reporting success).

    pm = _profile_manager(profile_manager)
    try:
        persona = pm.get(profile_name)
    except (KeyError, LookupError):
        return {"error": "no profile named '%s'" % profile_name}
    if persona.get("deleted_at") is not None:
        return {"error": "profile '%s' is in trash" % profile_name}
    try:
        _check_not_running(profile_name, running_check)
        _lock = _acquire_cookie_lock(profile_name)
    except ProfileBusyError as exc:
        return _busy_result(exc)
    export_report = None
    try:
        launched, stripped, engine_name = _launch_headless_ex(
            dict(persona, _profile_lock=_lock))
    except (RuntimeError, ValueError) as exc:
        _lock.release()
        return {"error": str(exc)}
    except Exception as exc:
        _lock.release()
        return {"error": "launch failed: %s" % exc}
    try:
        counts = apply_storage_state(
            launched.browser, cookies, origins, engine_name=engine_name,
            clear=clear, allow_navigation=not stripped,
            profile_name=profile_name)
    except Exception as exc:
        return {"error": "cookie write failed: %s" % exc}
    finally:
        from src.profiles.lifecycle import close_and_confirm
        close_and_confirm(launched, lock=_lock,
                          label="cookies '%s'" % profile_name)
    result = {"imported": counts["cookies_applied"],
              "cookies_invalid": state.get("invalid", 0)}
    for _k in ("cookies_verified", "cookies_dropped_expired",
               "cleared", "storage_cleared", "clear_note",
               "rollback_restored",
               "origins_applied", "localstorage_items_applied",
               "indexeddb_origins_applied", "origins_merge_note",
               "session_cookies_made_persistent", "origins_skipped"):
        if counts.get(_k) is not None:
            result[_k] = counts[_k]
    return result

def count_exported_cookies(path):
    """Count cookies in an export file WITHOUT returning values
    (D11: an empty export used to report exported:true)."""
    try:
        if os.path.getsize(path) > _MAX_COOKIE_FILE_BYTES:
            return None
        text = open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return None
    stripped = text.strip()
    if not stripped:
        return 0
    try:
        import json as _json
        data = _json.loads(stripped)
        if isinstance(data, list):
            return len(data)
        if isinstance(data, dict) and isinstance(
                data.get("cookies"), list):
            return len(data["cookies"])
    except Exception:
        pass
    # Netscape cookies.txt: non-comment lines with tabs.
    return sum(1 for line in text.splitlines()
               if line.strip() and not line.startswith("#")
               and "\t" in line)
