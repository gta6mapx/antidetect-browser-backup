"""Import profiles from other anti-detect browsers (AdsPower / GoLogin / Multilogin).

Portions of this module are vendored VERBATIM from persona-studio
(https://github.com/anhnnp/persona-studio, MIT License,
Copyright (c) 2025 Ahsan, commit d46e984cfbdcd7278063e793e6ab1ad95b8cdc78):
``_first``, ``_norm_os``, ``_parse_resolution``, ``_parse_proxy`` and
``load_export`` — stdlib-only helpers with no persona-studio coupling (the
upstream ``Proxy`` model was replaced by a plain dict). See
``vendor/persona-import/ATTRIBUTION.md``.

Deliberate changes vs upstream (documented, not silent):
  * ``_unwrap`` additionally accepts the real AdsPower Local API nesting
    ``{"data": {"list": [...]}}`` (upstream only checked one level deep).
  * ``_parse_proxy`` returns a plain dict instead of the persona-studio
    ``Proxy`` model (same fields otherwise).
  * ``profile_from_export`` is an ADAPTATION: instead of building a
    persona-studio ``Profile``/``Fingerprint`` it builds a persona through
    our :meth:`src.profiles.manager.ProfileManager.create`, registers any
    imported proxy with :meth:`src.proxy.manager.ProxyManager.add`, and maps
    ``group_name``/``tags`` onto our ``client_tag``. It returns
    ``(persona_dict, issues)`` where ``issues`` is a list of human-readable
    notes about mappings that needed a judgement call.

GoLogin and Multilogin shapes are handled best-effort through the same
tolerant field aliasing (see ``src/migrate/README.md`` for the supported
field shapes). An import is a starting point to review, not a black box.
"""

import src._vendor  # noqa: F401  (must stay first: keeps vendored deps importable)

import json
from pathlib import Path
from typing import Optional

from src.profiles.manager import ProfileManager
from src.proxy.manager import ProxyManager

# ---------------------------------------------------------------------------
# Vendored VERBATIM from persona-studio engine/persona/importers.py
# (MIT, Copyright (c) 2025 Ahsan). Only _parse_proxy's return type changed
# (Proxy model -> plain dict).
# ---------------------------------------------------------------------------


def _first(d: dict, *names, default=None):
    """First present, non-empty value among ``names`` (supports 'a.b' paths)."""
    for name in names:
        node = d
        for part in name.split("."):
            if isinstance(node, dict) and part in node:
                node = node[part]
            else:
                node = None
                break
        if node not in (None, "", [], {}):
            return node
    return default


def _norm_os(value: Optional[str], ua: str = "") -> str:
    text = f"{value or ''} {ua}".lower()
    if "mac" in text or "os x" in text or "darwin" in text:
        return "macos"
    if "android" in text:
        return "android"
    if "linux" in text and "android" not in text:
        return "linux"
    return "windows"


def _parse_resolution(value) -> tuple:
    # L6-18: dict/list screen shapes ({width,height}, [w,h]) used
    # to fall through to the 1920x1080 default silently.
    if isinstance(value, dict):
        try:
            w = int(value.get("width") or value.get("w"))
            h = int(value.get("height") or value.get("h"))
            if w > 0 and h > 0:
                return w, h
        except (TypeError, ValueError):
            pass
        return 1920, 1080
    if isinstance(value, (list, tuple)) and len(value) >= 2:
        try:
            w, h = int(value[0]), int(value[1])
            if w > 0 and h > 0:
                return w, h
        except (TypeError, ValueError):
            pass
        return 1920, 1080
    try:
        w, h = (int(x) for x in str(value).lower().replace(" ", "").split("x")[:2])
        return w, h
    except (ValueError, AttributeError):
        return 1920, 1080


def _resolution_parseable(value) -> bool:
    if isinstance(value, dict):
        return bool(value.get("width") or value.get("w")) and \
            bool(value.get("height") or value.get("h"))
    if isinstance(value, (list, tuple)):
        return len(value) >= 2
    return bool(value) and "x" in str(value).lower()


def _parse_proxy_url(text):
    """Parse 'socks5://user:pass@host:port' style proxy strings."""
    from urllib.parse import unquote, urlsplit
    text = str(text or "").strip()
    if not text or text.lower() in ("no_proxy", "none", "direct"):
        return None
    if "://" not in text:
        from src.proxy.bulk_tools import parse_proxy_lines
        parsed, _bad = parse_proxy_lines(text)
        if not parsed:
            return None
        p = parsed[0]
        return {"host": p["host"], "port": p["port"],
                "type": p.get("type") or "http",
                "server": "%s://%s:%s" % (
                    p.get("type") or "http", p["host"], p["port"]),
                "username": p.get("username"),
                "password": p.get("password"), "country": None}
    parts = urlsplit(text)
    ptype = (parts.scheme or "http").lower()
    if ptype not in ("http", "https", "socks5", "socks4"):
        return None
    if not parts.hostname:
        return None
    return {"host": parts.hostname, "port": parts.port or "",
            "type": ptype,
            "server": "%s://%s:%s" % (ptype, parts.hostname,
                                      parts.port or ""),
            "username": unquote(parts.username)
            if parts.username else None,
            "password": unquote(parts.password)
            if parts.password else None,
            "country": None}


def _parse_proxy(d: dict) -> Optional[dict]:
    """Parse the export's proxy block into a plain dict.

    Phase 4 / C15: proxy type is preserved exactly (https stays
    https, socks4 stays socks4 — both used to be rewritten),
    ``proxy_soft: no_proxy`` means DIRECT even when host/port are
    present, and IPv6 hosts survive. Returns ``{host, port, type,
    username, password, country}`` or None for direct/no proxy.
    """
    px = _first(d, "proxy", "proxyConfig", "user_proxy_config",
                "proxy_url", "proxyUrl", default=None)
    if isinstance(px, str):
        # L6-18: "proxy": "socks5://host:port" used to become a
        # DIRECT profile with no issue recorded (IP-leak class).
        return _parse_proxy_url(px)
    if not isinstance(px, dict):
        # Flat AdsPower fields at top level.
        if _first(d, "proxy_host", "proxy_ip"):
            px = d
        else:
            return None
    _nested_url = _first(px, "server", "url", "proxy_url")
    if isinstance(_nested_url, str) and "://" in _nested_url \
            and not _first(px, "host", "ip", "proxy_host", "addr",
                           "proxy_ip"):
        return _parse_proxy_url(_nested_url)
    soft = str(_first(px, "proxy_soft", default="") or "").lower()
    mode = str(_first(px, "mode", "type", "proxy_type",
                      default="") or "").lower()
    if soft in ("no_proxy", "none", "direct") \
            or mode in ("no_proxy", "none", "direct"):
        return None
    host = _first(px, "host", "ip", "proxy_host", "addr", "proxy_ip")
    if not host:
        return None
    host = str(host).strip().strip("[]")
    ptype = mode or soft
    if ptype not in _PROXY_TYPES_ALL:
        ptype = "socks5" if "socks" in ptype else "http"
    port = _first(px, "port", "proxy_port", default="")
    return {
        "host": host,
        "port": port,
        "type": ptype,
        "server": "%s://%s:%s" % (ptype, host, port),
        "username": _first(px, "username", "user", "proxy_user", "login"),
        "password": _first(px, "password", "pass", "proxy_password"),
        "country": _first(px, "country", "geo"),
    }


_PROXY_TYPES_ALL = ("http", "https", "socks5", "socks4")


def _unwrap(data) -> list:
    """Pull the list of profiles out of whatever the export wraps them in.

    PATCHED vs upstream: also handles the real AdsPower Local API nesting
    ``{"data": {"list": [...]}}`` (``GET /api/v1/user/list``) — upstream
    only checked one level deep.
    """
    if isinstance(data, list):
        return list(data)
    if isinstance(data, dict):
        for key in ("data", "profiles", "list", "items", "rows"):
            inner = data.get(key)
            if isinstance(inner, list):
                return list(inner)
        # Real AdsPower wire format: {"data": {"list": [...]}}.
        data_inner = data.get("data")
        if isinstance(data_inner, dict):
            for key in ("list", "profiles", "items", "rows"):
                sub = data_inner.get(key)
                if isinstance(sub, list):
                    return list(sub)
        return [data]   # a single profile object
    return []


def load_export(path) -> list:
    """Read a JSON export file and return the list of raw profile dicts."""
    import os as _os
    if _os.path.getsize(path) > 32 * 1024 * 1024:
        raise ValueError("export file exceeds 32 MiB")
    return _unwrap(json.loads(Path(path).read_text(encoding="utf-8")))


# ---------------------------------------------------------------------------
# Adaptation layer: persona-studio Profile -> our ProfileManager / ProxyManager
# ---------------------------------------------------------------------------

_PROXY_TYPES = ("http", "https", "socks5", "socks4")

# persona-studio os values -> our ProfileManager os values. Our manager only
# accepts windows/macos/linux, so android falls back to linux (closest).
_OS_MAP = {"windows": "windows", "macos": "macos", "linux": "linux",
           "android": "linux"}

# our os -> navigator.platform default when the export does not say.
_PLATFORM_DEFAULTS = {"windows": "Win32", "macos": "MacIntel",
                      "linux": "Linux x86_64"}

_CHROME_HEIGHT = 88  # pixels reserved for browser chrome (viewport < screen)


def _split_proxy(parsed: dict) -> Optional[dict]:
    """Validate a parsed proxy into our proxy dict (or None).

    A host with no valid port is not launchable: the profile is
    imported direct and the caller reports it in issues.
    """
    if not parsed:
        return None
    host = str(parsed.get("host") or "").strip()
    try:
        port = int(parsed.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    if not host or not 1 <= port <= 65535:
        return None
    ptype = str(parsed.get("type") or "http").lower()
    if ptype not in _PROXY_TYPES:
        ptype = "http"
    return {"host": host, "port": port,
            "username": parsed.get("username"),
            "password": parsed.get("password"), "type": ptype}


def profile_from_export(d: dict, profile_manager: ProfileManager = None,
                        proxy_manager: ProxyManager = None,
                        engine: str = "patchright") -> tuple:
    """Import one exported profile dict into our managers.

    Phase 4 / C15: ``fingerprint_config`` is parsed fully (timezone,
    language list, screen_resolution, ua), cookie payloads land in
    ``cookie_json`` (applied at first launch, C5), remark/group/
    tags/platform/open_urls map to real fields, AdsPower ``fakey``
    becomes the profile TOTP secret, proxy name collisions register
    under a suffixed name (C8, never silently attach another
    proxy), and every judgement call lands in ``issues`` which the
    batch importer returns. Default engine is patchright: AdsPower/
    GoLogin are Chromium, and a Chrome UA on Camoufox is incoherent.

    :return: ``(persona_dict, issues)``
    :raises ValueError: on duplicate profile name.
    """
    pm = profile_manager or ProfileManager()
    pxm = proxy_manager or ProxyManager()
    issues = []
    if not isinstance(d, dict):
        raise ValueError("profile entry is not an object")
    name = str(_first(d, "name", "title", "profile_name",
                      default="imported profile")).strip() \
        or "imported profile"
    # Duplicate check BEFORE any proxy/group side effect (no
    # orphans, M3). Importing over a TRASHED name refuses (H4):
    # trash is recoverable and an import file must not purge it.
    from src import paths as _paths
    _paths.validate_profile_name(name)
    try:
        existing = pm.get(name)
        if existing.get("deleted_at") is not None:
            raise ValueError(
                "profile '%s' is in trash; restore or permanently "
                "delete it before importing over the name" % name)
        raise ValueError("profile '%s' already exists" % name)
    except KeyError:
        pass

    fc = d.get("fingerprint_config") if isinstance(
        d.get("fingerprint_config"), dict) else {}
    ua = _first(d, "navigator.userAgent", "user_agent", "ua",
                "useragent", "fingerprint.ua", "fingerprint.userAgent",
                "fingerprint_config.ua", default="") or ""
    os_raw = _norm_os(_first(d, "os", "os_type", "osType",
                             "navigator.platform"), ua)
    if os_raw == "android":
        issues.append("os 'android' is not supported; imported as 'linux'")
    os_name = _OS_MAP.get(os_raw, "windows")

    _raw_resolution = _first(
        d, "navigator.resolution", "screen_resolution", "resolution",
        "screen", "fingerprint_config.screen_resolution", default="")
    sw, sh = _parse_resolution(_raw_resolution)
    if _raw_resolution and not _resolution_parseable(_raw_resolution):
        issues.append(
            "screen resolution not recognised; default "
            "1920x1080 used")
    overrides = {
        "screen": {"width": sw, "height": sh},
        "viewport": {"width": sw, "height": max(400, sh - _CHROME_HEIGHT)},
    }
    if ua:
        overrides["user_agent"] = ua
    platform = _first(d, "navigator.platform")
    overrides["platform"] = platform or _PLATFORM_DEFAULTS[os_name]
    timezone = _first(d, "timezone.timezone", "timezone", "time_zone",
                      "fingerprint.timezone",
                      "fingerprint_config.timezone")
    # AdsPower timezone may be {"timezone": "Europe/Berlin"} handled
    # by _first path; a dict value here means shape drift.
    if isinstance(timezone, dict):
        timezone = timezone.get("timezone")
    if timezone:
        overrides["timezone"] = str(timezone)
    language = _first(d, "navigator.language", "language", "locale",
                      "fingerprint_config.language")
    if isinstance(language, list):
        language = language[0] if language else None
    if language:
        overrides["locale"] = str(language)
    def _int(aliases):
        try:
            return int(_first(d, *aliases))
        except (TypeError, ValueError):
            return None
    cores = _int(("navigator.hardwareConcurrency", "hardware_concurrency",
                  "cores", "fingerprint_config.hardware_concurrency"))
    if cores:
        overrides["hardware_concurrency"] = cores
    memory = _int(("navigator.deviceMemory", "device_memory", "memory"))
    if memory:
        overrides["device_memory"] = memory
    for field, aliases in (
            ("webgl_vendor", ("webGLMetadata.vendor", "webgl_vendor",
                              "fingerprint.webgl_vendor",
                              "fingerprint_config.webgl_vendor")),
            ("webgl_renderer", ("webGLMetadata.renderer",
                                "webgl_renderer",
                                "fingerprint.webgl_renderer",
                                "fingerprint_config.webgl_renderer"))):
        value = _first(d, *aliases)
        if value:
            overrides[field] = value

    # -- real fields: remark/group/tags/platform/startup/cookie ----
    remark = _first(d, "remark", "notes", "description")
    if remark:
        overrides["remark"] = str(remark)
    group = _first(d, "group_name", "group", "folder")
    if group:
        overrides["group_name"] = str(group)
        # Group creation deferred until just before create (M3:
        # a failed create must not orphan group/proxy).
    tags = _first(d, "tags", default=[]) or []
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",") if t.strip()]
    tags = [str(t) for t in tags if str(t).strip()]
    pm._normalize_tags(tags)  # validate before side effects
    client_tag = str(group) if group else None
    platform_acct = _first(d, "platform_acct", "platform_account",
                           "account", "site")
    if platform_acct:
        overrides["platform_acct"] = str(platform_acct)
    open_urls = _first(d, "open_urls", "openUrls", "startup_urls",
                       "urls", "tabs")
    if open_urls:
        if isinstance(open_urls, str):
            urls = [u.strip() for u in open_urls.replace(
                ",", "\n").splitlines() if u.strip()]
        elif isinstance(open_urls, list):
            urls = [str(u.get("url") if isinstance(u, dict) else u)
                    for u in open_urls]
        else:
            urls = []
        urls = [u for u in urls if u.startswith(("http://", "https://"))]
        if urls:
            overrides["startup_urls"] = urls
    cookie = _first(d, "cookie", "cookie_json", "cookies", "cookieJson")
    if cookie:
        overrides["cookie_json"] = (
            cookie if isinstance(cookie, str) else json.dumps(cookie))
        issues.append(
            "cookie payload stored; it applies at first launch")

    # M3: report fingerprint fields we do not map, instead of
    # silently dropping them; fresh canvas seed = identity change.
    _mapped_fc = {"ua", "timezone", "language", "screen_resolution",
                  "hardware_concurrency", "webgl_vendor",
                  "webgl_renderer"}
    _dropped = sorted(k for k in fc if k not in _mapped_fc
                      and fc.get(k) not in (None, "", [], {}))
    for _section in ("navigator", "fingerprint"):
        _sub = d.get(_section)
        if isinstance(_sub, dict):
            _known = {"userAgent", "user_agent", "resolution",
                      "platform", "language", "hardwareConcurrency",
                      "deviceMemory", "ua", "timezone",
                      "webgl_vendor", "webgl_renderer"}
            _dropped += ["%s.%s" % (_section, k) for k in _sub
                         if k not in _known
                         and _sub.get(k) not in (None, "", [], {})]
    if _dropped:
        issues.append(
            "fingerprint fields not imported (no mapping): %s"
            % ", ".join(_dropped))
    issues.append(
        "canvas seed/identity regenerated fresh (source seed is "
        "not carried); the imported profile is a new identity")
    # UA/engine coherence: a Firefox UA on Chromium (or Chrome UA
    # on Camoufox) is incoherent — switch engine to match the UA.
    _ua_l = ua.lower()
    if "firefox/" in _ua_l and engine == "patchright":
        engine = "camoufox"
        issues.append("Firefox user-agent: engine set to camoufox "
                      "for coherence")
    elif ("chrome/" in _ua_l or "chromium/" in _ua_l) \
            and engine == "camoufox":
        engine = "patchright"
        issues.append("Chrome user-agent: engine set to patchright "
                      "for coherence")

    # -- proxy (collision-explicit registration, C8) ---------------
    parsed_proxy = _parse_proxy(d)
    proxy_dict = _split_proxy(parsed_proxy) if parsed_proxy else None
    if parsed_proxy and not proxy_dict:
        issues.append("proxy host found but port missing/invalid; "
                      "imported as direct")
    elif not parsed_proxy:
        _raw_proxy = _first(
            d, "proxy", "proxyConfig", "user_proxy_config",
            "proxy_url", "proxyUrl", "proxy_host", "proxy_ip",
            default=None)
        _direct = str(_raw_proxy).lower() in (
            "no_proxy", "none", "direct") or (
            isinstance(_raw_proxy, dict) and str(
                _first(_raw_proxy, "proxy_soft", "mode", "type",
                       "proxy_type", default="") or "").lower()
            in ("no_proxy", "none", "direct"))
        if _raw_proxy not in (None, "", {}, []) and not _direct:
            # L6-18: an unmapped proxy shape must never silently
            # become a direct profile.
            issues.append(
                "proxy present but in an unrecognised shape; "
                "imported as direct - check the source export")
    _proxy_created_name = None
    if proxy_dict:
        from src.proxy.bulk_tools import identity_hash
        base_name = "import-%s" % name
        candidate = dict(proxy_dict, name=base_name)
        registered = None
        for attempt in (base_name, "%s-%s" % (
                base_name, (identity_hash(candidate) or "")[:8])):
            try:
                existing_px = pxm.get(attempt)
            except KeyError:
                existing_px = None
            if existing_px is not None:
                if identity_hash(existing_px) == identity_hash(candidate):
                    registered = existing_px
                    break
                continue
            try:
                registered = pxm.add(
                    attempt, proxy_dict["host"], proxy_dict["port"],
                    username=proxy_dict["username"],
                    password=proxy_dict["password"],
                    ptype=proxy_dict["type"])
                _proxy_created_name = attempt
                if attempt != base_name:
                    issues.append(
                        "proxy name '%s' was taken by a different "
                        "proxy; registered as '%s'"
                        % (base_name, attempt))
                break
            except Exception as exc:
                issues.append("proxy not registered: %s" % exc)
                break
        if registered is not None:
            proxy_dict = registered
        else:
            # Never attach an unregistered proxy silently.
            issues.append(
                "proxy could not be registered without colliding "
                "with a different existing proxy; imported direct")
            proxy_dict = None

    _group_created = None
    if group:
        try:
            pm.create_group(str(group))
            _group_created = str(group)
        except ValueError:
            pass
    try:
        persona = pm.create(name, os_name, proxy_dict,
                            client_tag=client_tag, engine=engine,
                            tags=tags or None, **overrides)
    except Exception:
        if _proxy_created_name:
            try:
                pxm.delete(_proxy_created_name)
            except Exception:
                pass
        if _group_created:
            try:
                if not pm.list_by_group(_group_created):
                    pm.delete_group(_group_created)
            except Exception:
                pass
        raise
    # AdsPower fakey / twofa -> TOTP secret (never returned).
    fakey = _first(d, "fakey", "twofa", "totp", "totp_secret")
    if fakey:
        try:
            from src.security.totp import TotpStore
            TotpStore(db_path=pm.db_path).set_secret(name, str(fakey))
            issues.append("2FA secret (fakey) imported as TOTP")
        except Exception as exc:
            issues.append("2FA secret not imported: %s" % exc)
    return pm.get(name), issues


def _import_profiles(items, profile_manager=None,
                     proxy_manager=None) -> dict:
    """Import raw export dicts; never raises.

    Returns created/skipped/errors PLUS per-profile ``issues``
    (C15: judgement calls were built then discarded, so every loss
    was silent) and counts non-dict entries as errors.
    """
    pm = profile_manager or ProfileManager()
    pxm = proxy_manager or ProxyManager()
    result = {"created": 0, "skipped": [], "errors": [], "issues": {}}
    for raw in items:
        if not isinstance(raw, dict):
            result["errors"].append(
                {"name": None, "error": "entry is not an object"})
            continue
        name = _first(raw, "name", "title", "profile_name",
                      default="imported profile")
        try:
            _persona, issues = profile_from_export(
                raw, profile_manager=pm, proxy_manager=pxm)
            result["created"] += 1
            if issues:
                result["issues"][str(name)] = issues
        except ValueError as exc:
            if "already exists" in str(exc) or "in trash" in str(exc):
                result["skipped"].append(name)
            else:
                result["errors"].append({"name": name, "error": str(exc)})
        except Exception as exc:
            result["errors"].append({"name": name, "error": str(exc)})
    return result


def _coerce_items(path_or_dict) -> list:
    """Accept a file path, a dict, a list, or a raw JSON string."""
    if isinstance(path_or_dict, (dict, list)):
        return _unwrap(path_or_dict)
    if isinstance(path_or_dict, (str, Path)):
        text = str(path_or_dict)
        stripped = text.strip()
        if stripped.startswith(("{", "[")):
            return _unwrap(json.loads(stripped))
        return load_export(path_or_dict)
    raise TypeError("expected a file path, dict, list or JSON string, got %r"
                    % type(path_or_dict).__name__)


def import_adspower(path_or_dict, profile_manager=None,
                     proxy_manager=None) -> dict:
    """Import profiles from an AdsPower JSON export.

    Accepts a file path, a dict, a list of dicts, or a raw JSON string —
    including the real AdsPower Local API shape
    ``{"data": {"list": [...]}}``. Tolerant to field renames between
    AdsPower versions (see ``src/migrate/README.md``).

    :return: ``{'created': int, 'skipped': list, 'errors': list}``.
        Duplicate profile names land in ``skipped`` (not errors).
    """
    return _import_profiles(_coerce_items(path_or_dict), profile_manager,
                            proxy_manager)


def import_gologin(path_or_dict, profile_manager=None,
                    proxy_manager=None) -> dict:
    """Import profiles from a GoLogin JSON export (best-effort).

    Same tolerant machinery as :func:`import_adspower` — GoLogin fields
    (``navigator.userAgent``, ``timezone.timezone``, ``webGLMetadata``,
    ``proxy.mode``/``host``/``port``...) are covered by the same alias
    tables; see ``src/migrate/README.md`` for the exact shapes handled.
    Multilogin exports also flow through this path best-effort.

    :return: ``{'created': int, 'skipped': list, 'errors': list}``.
    """
    return _import_profiles(_coerce_items(path_or_dict), profile_manager,
                            proxy_manager)


def detect_source(items) -> str:
    """Best-effort guess of the export origin: ``'adspower'`` or ``'gologin'``.

    AdsPower markers: ``user_proxy_config``, ``group_name``/``group_id``,
    ``fingerprint_config``. GoLogin markers: ``navigator`` dict with
    ``userAgent``/``resolution``, ``webGLMetadata``, ``timezone.timezone``.
    Defaults to ``'adspower'`` when nothing distinctive is found.
    """
    for raw in _unwrap(items):
        if not isinstance(raw, dict):
            continue
        if any(k in raw for k in ("user_proxy_config", "group_name",
                                  "group_id", "fingerprint_config")):
            return "adspower"
        nav = raw.get("navigator")
        if isinstance(nav, dict) and any(
                k in nav for k in ("userAgent", "resolution", "user_agent")):
            return "gologin"
        if "webGLMetadata" in raw:
            return "gologin"
        tz = raw.get("timezone")
        if isinstance(tz, dict) and "timezone" in tz:
            return "gologin"
    return "adspower"
