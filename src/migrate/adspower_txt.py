"""One-click AdsPower free-plan ``.txt`` session import (improvement #3).

AdsPower's Local API (the live full-session route in
:mod:`src.migrate.full_session`) is paid-plan only. The route that
works on the free plan is the profile export file: a ``.txt`` carrying
the profile fields, including the cookie JSON field. Until now that
route existed only as a manual agent procedure; this module
productises it: parse the file, build a session package in memory,
and reuse :func:`src.migrate.session_import.import_session_package`
(engine-correct Chromium profile, session cookies made persistent,
counts-only result).

⚠️ FORMAT STATUS: UNPROVEN. No real AdsPower ``.txt`` export sample
was available when this was written (the improvement plan flags the
same blocker). The parser is therefore deliberately tolerant — it
accepts every shape the repo's existing AdsPower handling knows
about, and the tests use SYNTHETIC fixtures only:

  1. Whole-file JSON: a profile object, a list, or the Local API
     nesting ``{"data": {"list": [...]}}`` (same unwrapping as
     :mod:`src.migrate.importers`).
  2. JSON Lines: one profile object per line.
  3. ``key: value`` / ``key=value`` blocks separated by blank lines
     (a ``---`` line also separates), where the cookie field holds
     cookie JSON on one line.

Field aliases follow the AdsPower names already used in this repo
(``name``, ``remark``, ``group_name``, ``user_proxy_config``,
``fingerprint_config``, and the ``cookie`` / ``cookie_json`` session
field mirrored by our profiles table). The cookie field itself may be
a JSON string or value in extension shape, Playwright storage state,
or Netscape text — all parsed by the cookie lane. Tabs come from
``tabs`` / ``open_urls`` / ``urls`` when present (list, or
comma/newline separated); AdsPower exports may not carry them, in
which case the imported profile simply has no startup URLs.

Before this is called proven, one real free-plan ``.txt`` export must
be run through :func:`parse_adspower_txt` and the field mapping
pinned against it. Results carry ``"format_proven": False`` until
then so the UI can say so honestly.

SECURITY: cookie values and proxy passwords in the file are live
secrets. Nothing here logs or returns them; results are counts only.
"""

import src._vendor  # noqa: F401  (must stay first: keeps vendored deps importable)

import json
import os
import re

from src.cookies.manager import parse_storage_state
from src.migrate.importers import _first, _norm_os, _parse_proxy, _split_proxy, _unwrap
from src.migrate.session_import import import_session_package
from src.migrate.session_package import build_package

#: Flip to True only after a real AdsPower free-plan .txt export has
#: been parsed and imported successfully end-to-end.
FORMAT_PROVEN = False

_NAME_KEYS = ("name", "profile_name", "title")
_COOKIE_KEYS = ("cookie", "cookie_json", "cookies", "cookieJson")
_TAB_KEYS = ("tabs", "open_urls", "openUrls", "urls", "startup_urls")
_PROXY_FLAT_KEYS = {
    "host": ("proxy_host", "host", "ip"),
    "port": ("proxy_port", "port"),
    "username": ("proxy_user", "proxy_username", "username", "user"),
    "password": ("proxy_password", "proxy_pass", "password", "pass"),
    "type": ("proxy_type", "proxy_soft", "type"),
}


def _cookie_state(raw) -> dict:
    """Parse a cookie field (JSON string/value or Netscape text)."""
    if raw is None or raw == "":
        return {"cookies": [], "origins": []}
    if isinstance(raw, (list, dict)):
        raw = json.dumps(raw)
    return parse_storage_state(str(raw))


def _tab_urls(raw) -> list:
    """Normalise a tabs field into a list of http(s) URLs."""
    urls = []
    if isinstance(raw, str):
        # Split on whitespace/newlines/semicolons only: a comma in
        # a URL query used to truncate the tab (C16).
        parts = re.split(r"[\s;|]+", raw)
        urls = [p.strip().strip(",") for p in parts if p.strip()]
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, str):
                urls.append(item.strip())
            elif isinstance(item, dict) and item.get("url"):
                urls.append(str(item["url"]).strip())
    return [u for u in urls
            if u.startswith("http://") or u.startswith("https://")]


def _proxy_dict(raw: dict):
    """Proxy dict for the package, from nested or flat export fields."""
    parsed = _parse_proxy(raw)
    if parsed:
        split = _split_proxy(parsed)
        if split:
            return split
    flat = {}
    for field, aliases in _PROXY_FLAT_KEYS.items():
        value = _first(raw, *aliases)
        if value is not None:
            flat[field] = value
    if flat.get("host") and flat.get("port"):
        try:
            port = int(flat["port"])
        except (TypeError, ValueError):
            return None
        ptype = str(flat.get("type") or "http").lower()
        if ptype in ("no_proxy", "none", "direct"):
            return None
        if ptype not in ("http", "https", "socks4", "socks5"):
            ptype = "socks5" if "socks" in ptype else "http"
        return {"host": str(flat["host"]), "port": port,
                "username": flat.get("username"),
                "password": flat.get("password"), "type": ptype}
    return None


def _entry_from_raw(raw: dict) -> dict:
    """One raw export profile -> normalised txt-import entry.

    Entry carries fingerprint hints (UA/timezone/locale/screen),
    tags, platform account and fakey (TOTP, internal only) plus a
    per-entry ``issues`` list naming anything dropped/unparseable
    (M2: loss was silent and garbage cookies "succeeded").
    """
    issues = list(raw.get("__issues__") or [])
    cookie_raw = _first(raw, *_COOKIE_KEYS)
    state = _cookie_state(cookie_raw)
    if cookie_raw not in (None, "", [], {}) and not state["cookies"] \
            and not state["origins"]:
        issues.append(
            "cookie field present but no cookies/origins could be "
            "parsed from it")
    ua = _first(raw, "user_agent", "ua", "fingerprint_config.ua",
                default="") or ""
    os_name = _norm_os(_first(raw, "os", "os_type", "osType"), ua)
    if os_name == "android":
        os_name = "linux"
        issues.append("os 'android' imported as 'linux'")
    fc = raw.get("fingerprint_config") if isinstance(
        raw.get("fingerprint_config"), dict) else {}
    fingerprint = {}
    if ua:
        fingerprint["user_agent"] = ua
    tz = _first(raw, "timezone", "time_zone",
                "fingerprint_config.timezone")
    if isinstance(tz, dict):
        tz = tz.get("timezone")
    if tz:
        fingerprint["timezone"] = str(tz)
    language = _first(raw, "language", "locale",
                      "fingerprint_config.language")
    if isinstance(language, list):
        language = language[0] if language else None
    if language:
        fingerprint["locale"] = str(language)
    resolution = _first(raw, "screen_resolution", "resolution",
                        "fingerprint_config.screen_resolution")
    if resolution:
        try:
            if isinstance(resolution, dict):
                w = int(resolution.get("width")
                        or resolution.get("w"))
                h = int(resolution.get("height")
                        or resolution.get("h"))
            else:
                w, h = (int(x) for x in str(resolution).lower()
                        .replace(" ", "").split("x")[:2])
            fingerprint["screen"] = {"width": w, "height": h}
            fingerprint["viewport"] = {
                "width": w, "height": max(400, h - 88)}
        except (ValueError, AttributeError):
            issues.append("screen_resolution unparseable: dropped")
    _mapped_fc = {"ua", "timezone", "language", "screen_resolution"}
    dropped_fc = sorted(k for k in fc if k not in _mapped_fc
                        and fc.get(k) not in (None, "", [], {}))
    if dropped_fc:
        issues.append("fingerprint_config fields not imported: %s"
                      % ", ".join(dropped_fc))
    tags = _first(raw, "tags", default=[]) or []
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",") if t.strip()]
    tags = [str(t) for t in tags if str(t).strip()]
    _known = set(_NAME_KEYS + _COOKIE_KEYS + _TAB_KEYS) | {
        "os", "os_type", "osType", "remark", "notes", "description",
        "group_name", "group", "user_proxy_config", "proxy",
        "proxyConfig", "fingerprint_config", "user_agent", "ua",
        "timezone", "time_zone", "language", "locale",
        "screen_resolution", "resolution", "tags", "fakey",
        "twofa", "totp", "totp_secret", "platform_acct",
        "platform_account", "account", "site",
        "proxy_host", "host", "ip", "proxy_port", "port",
        "proxy_user", "proxy_username", "username", "user",
        "proxy_password", "proxy_pass", "password", "pass",
        "proxy_type", "proxy_soft", "type", "group_id", "user_id",
        "profile_id", "id", "serial_number", "profile_no"}
    dropped = sorted(k for k in raw if k not in _known
                     and k != "__issues__"
                     and raw.get(k) not in (None, "", [], {}))
    if dropped:
        issues.append("fields not imported: %s" % ", ".join(dropped))
    return {
        "name": str(_first(raw, *_NAME_KEYS,
                           default="imported profile")).strip()
                or "imported profile",
        "os": os_name,
        "remark": str(_first(raw, "remark", "notes", "description",
                             default="") or ""),
        "group_name": _first(raw, "group_name", "group"),
        "proxy": _proxy_dict(raw),
        "cookies": state["cookies"],
        "origins": state["origins"],
        "tabs": _tab_urls(_first(raw, *_TAB_KEYS)),
        "fingerprint": fingerprint,
        "tags": tags,
        "platform_acct": _first(raw, "platform_acct",
                                "platform_account", "account", "site"),
        "fakey": _first(raw, "fakey", "twofa", "totp", "totp_secret"),
        "issues": issues,
    }


_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]*$")
# L6-22: spaced keys ('Profile Name: x') are real export labels;
# they used to fail _KEY_RE and be appended to the PREVIOUS
# value, corrupting it. Accept + normalise via alias folding.
_SPACED_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_ .-]*$")


def _normalise_key(key):
    return re.sub(r"[\s-]+", "_", key.strip().lower())


def _json_unbalanced(value: str) -> bool:
    """True while a JSON array/object value is still open (pretty print)."""
    if value[:1] not in "[{":
        return False
    depth = 0
    in_string = False
    escaped = False
    for ch in value:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
    return depth > 0


def _parse_key_value_blocks(text: str) -> list:
    """Parse ``key: value`` / ``key=value`` blocks (blank-line separated).

    Values may be JSON (the cookie / proxy-config fields); a value that
    parses as JSON is stored parsed, otherwise as the raw string.
    While a JSON value is unbalanced, following lines are its
    continuation (pretty-printed cookie JSON), never new keys.
    L6-22: duplicate keys keep the FIRST value and are reported
    in ``__issues__`` (never silently overwritten); a key-shaped
    line that cannot be a key is reported, not appended to the
    previous value.
    """
    blocks, current, last_key = [], {}, None
    issues = []

    def _flush():
        nonlocal current, last_key, issues
        if current:
            if issues:
                current["__issues__"] = list(issues)
            blocks.append(current)
            current, last_key, issues = {}, None, []

    for line in text.splitlines():
        stripped = line.strip()
        if last_key is not None and isinstance(
                current.get(last_key), str) and _json_unbalanced(
                current[last_key]):
            current[last_key] = current[last_key] + "\n" + stripped
            continue
        if not stripped or stripped == "---":
            _flush()
            continue
        key, sep, value = stripped.partition(":")
        if not sep or not _SPACED_KEY_RE.match(key.strip()):
            key2, sep2, value2 = stripped.partition("=")
            if sep2 and _SPACED_KEY_RE.match(key2.strip()):
                key, sep, value = key2, sep2, value2
            elif sep:
                # 'something: ...' whose key cannot be a field:
                # report it; do not corrupt the previous value.
                issues.append(
                    "unparsed line skipped: %r" % stripped[:80])
                continue
            else:
                key, sep = key, ""
        if sep and _SPACED_KEY_RE.match(key.strip()):
            norm = _normalise_key(key)
            if norm in current:
                issues.append(
                    "duplicate key %r ignored (first value kept)"
                    % norm)
                last_key = None
                continue
            last_key = norm
            current[last_key] = value.strip()
        elif last_key is not None:
            current[last_key] = current[last_key] + "\n" + stripped
        else:
            issues.append(
                "unparsed line skipped: %r" % stripped[:80])
    _flush()
    out = []
    for block in blocks:
        raw = {}
        for key, value in block.items():
            if key == "__issues__":
                raw[key] = value
                continue
            if isinstance(value, str) and value[:1] in "[{":
                try:
                    raw[key] = json.loads(value)
                    continue
                except ValueError:
                    pass
            raw[key] = value
        out.append(raw)
    return out

def parse_adspower_txt(text: str) -> list:
    """Parse AdsPower ``.txt`` export text into normalised entries.

    Accepts whole-file JSON, JSON Lines, or key:value blocks (see the
    module docstring — format UNPROVEN until a real sample is pinned).
    Returns a list of entries (see :func:`_entry_from_raw`); entries
    with neither cookies nor tabs are still returned so the caller can
    report them. Raises :class:`ValueError` when nothing profile-like
    can be found.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValueError("empty AdsPower .txt export")
    stripped = text.strip()
    raw_profiles = None
    if stripped[:1] in "[{":
        try:
            raw_profiles = _unwrap(json.loads(stripped))
        except ValueError:
            raw_profiles = None
    if not raw_profiles:
        # JSON Lines: every non-empty line a JSON object.
        lines = [ln for ln in stripped.splitlines() if ln.strip()]
        parsed = []
        for line in lines:
            try:
                obj = json.loads(line)
            except ValueError:
                parsed = None
                break
            if not isinstance(obj, dict):
                parsed = None
                break
            parsed.append(obj)
        if parsed:
            raw_profiles = parsed
    if not raw_profiles:
        raw_profiles = _parse_key_value_blocks(text)
    entries = [_entry_from_raw(raw) for raw in raw_profiles
               if isinstance(raw, dict)]
    entries = [e for e in entries
               if e["cookies"] or e["origins"] or e["tabs"]
               or e["name"] != "imported profile"]
    if not entries:
        raise ValueError(
            "no profile found in AdsPower .txt export (unrecognised "
            "format — the .txt layout is not yet pinned against a real "
            "sample)")
    return entries


def build_txt_session_package(entry: dict) -> dict:
    """Build a session package (v2) from one parsed txt entry."""
    profile = {"name": entry["name"], "os": entry["os"]}
    if entry.get("remark"):
        profile["remark"] = entry["remark"]
    if entry.get("group_name"):
        profile["group_name"] = str(entry["group_name"])
    if entry.get("engine"):
        profile["engine"] = entry["engine"]
    if entry.get("proxy"):
        profile["proxy"] = entry["proxy"]
    if entry.get("fingerprint"):
        profile["fingerprint"] = entry["fingerprint"]
    if entry.get("tags"):
        profile["tags"] = entry["tags"]
    if entry.get("platform_acct"):
        profile["platform_acct"] = str(entry["platform_acct"])
    return build_package(
        source="adspower-txt",
        profile=profile,
        tabs=[{"url": url, "title": ""} for url in entry["tabs"]],
        storage_state={"cookies": entry["cookies"],
                       "origins": entry["origins"]})


def import_adspower_txt_session(text_or_path, profile_manager=None,
                                headless=True, profile_name=None,
                                engine=None) -> dict:
    """Import an AdsPower free-plan ``.txt`` export as live session(s).

    Endpoint-ready core for ``POST /api/migrate/adspower/txt-session``:
    the handler reads the uploaded file, passes its text here (in a
    worker thread — a browser launches), and returns this dict as JSON.

    :param text_or_path: export text, or a path to the ``.txt`` file.
    :param profile_manager: optional injected manager (tests).
    :param headless: controlled first launch visibility.
    :return: counts-only ``{"imported": [session-import summaries],
        "skipped": [duplicate names], "errors": [{"name", "error"}],
        "format_proven": False}``. Duplicate profile names are skipped,
        never overwritten. Cookie/proxy values are never returned.
    :raises ValueError: when the text holds no recognisable profile.
    """
    if isinstance(text_or_path, (str, os.PathLike)) \
            and os.path.isfile(str(text_or_path)):
        if os.path.getsize(str(text_or_path)) > 32 * 1024 * 1024:
            raise ValueError("AdsPower .txt export exceeds 32 MiB")
        with open(text_or_path, encoding="utf-8") as fh:
            text = fh.read()
    else:
        text = str(text_or_path)
    entries = parse_adspower_txt(text)
    # Route params honoured (C16: profile_name/engine were accepted
    # by the endpoint and ignored). profile_name applies when the
    # file holds exactly one profile.
    if profile_name and len(entries) == 1:
        entries[0]["name"] = str(profile_name)
    if engine:
        from src.engines import normalize_engine_name
        normalized = normalize_engine_name(engine)
        for entry in entries:
            entry["engine"] = normalized
    result = {"imported": [], "skipped": [], "errors": [],
              "issues": {}, "format_proven": FORMAT_PROVEN}
    for entry in entries:
        if entry.get("issues"):
            result["issues"][entry["name"]] = list(entry["issues"])
        # Garbage cookie field: fail this entry honestly instead
        # of creating a hollow profile that looks successful.
        if any("no cookies/origins could be parsed" in i
               for i in entry.get("issues") or []):
            result["errors"].append({
                "name": entry["name"],
                "error": "cookie field present but unparseable; "
                         "profile not created"})
            continue
        try:
            summary = import_session_package(
                build_txt_session_package(entry),
                profile_manager=profile_manager, headless=headless)
            if entry.get("fakey"):
                try:
                    from src.profiles.manager import ProfileManager
                    from src.security.totp import TotpStore
                    pm = profile_manager or ProfileManager()
                    TotpStore(db_path=pm.db_path).set_secret(
                        entry["name"], str(entry["fakey"]))
                    result["issues"].setdefault(
                        entry["name"], []).append(
                        "2FA secret (fakey) imported as TOTP")
                except Exception as exc:
                    result["issues"].setdefault(
                        entry["name"], []).append(
                        "2FA secret not imported: %s" % exc)
            result["imported"].append(summary)
        except ValueError as exc:
            if "already exists" in str(exc) or "in trash" in str(exc):
                result["skipped"].append(entry["name"])
            else:
                result["errors"].append(
                    {"name": entry["name"], "error": str(exc)})
        except Exception as exc:  # one bad profile must not sink the rest
            result["errors"].append(
                {"name": entry["name"], "error": str(exc)})
    return result
