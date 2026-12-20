"""Launch anti-detect browser profiles with vendored Camoufox.

This module builds Camoufox launch options from a persona dict (produced by
the profiles worker) and launches the browser. It never launches anything at
import time and never downloads anything; the Camoufox browser binary is
installed on the user's machine by ``setup_browser.py``.

Kwargs-building is factored into the pure function
:func:`build_launch_kwargs`, which is unit-testable without launching.

Design notes
------------
* Persona ``os`` values are mapped case-insensitively to camoufox's expected
  values (``'windows'`` / ``'macos'`` / ``'linux'``).
* Persona fields that describe the *generated* fingerprint (``user_agent``,
  ``platform``, ``viewport``, ``screen``, ``webgl_vendor``,
  ``webgl_renderer``, ``hardware_concurrency``, ``device_memory``,
  ``touch_points``, ``color_depth``, ``fonts``, ``canvas_seed``) are
  intentionally NOT forced into camoufox launch options: camoufox's fpgen
  builds a whole-identity fingerprint coherent with the requested OS, and
  forcing mismatched parts would break that consistency. Only the
  launch-level options listed in the contract (plus ``timezone_id``, which
  Playwright applies natively) are passed.
* Geolocation: persona ``geolocation`` is expected as a Playwright-style
  dict ``{'latitude': float, 'longitude': float}`` (``'lat'``/``'lng'``
  aliases are also accepted). When present we pass ``geoip=False`` and hand
  the dict to Playwright's ``launch_persistent_context`` natively, together
  with ``permissions=['geolocation']`` so pages see the permission as
  granted, like a real Firefox with a stored site grant. When absent but a proxy
  is set we pass ``geoip=True`` so camoufox derives locale/timezone/
  geolocation from the proxy exit IP. When neither is present, ``geoip`` is
  not passed at all.
* Persistence uses camoufox's ``persistent_context=True`` path, which
  forwards ``user_data_dir`` to Playwright's
  ``launch_persistent_context``. ``__enter__`` then returns a
  ``BrowserContext`` directly (not a ``Browser``); the wrapper exposes it
  as ``.browser`` and documents that. The profile's user-data directory
  ``~/.antidetect-browser/profiles/<name>/`` is always created, even if a
  future camoufox change ever alters the persistence path.
"""

import os
import re

import src._vendor  # noqa: F401  (must be first: enables vendored imports)

from camoufox.sync_api import Camoufox

from src import paths as _paths

_DATA_HOME = None  # resolved lazily via src.paths (honors ANTIDETECT_HOME)


def _profile_root() -> str:
    """Return the per-profile user-data root dir."""
    return _paths.profiles_dir()


# Directories safe to delete on close (cache/temp — logins preserved).
_CACHE_DIRS = (
    "cache2", "startupCache", "thumbnails", "crashes", "minidumps",
    "shader-cache", "jumpListCache", "offlineCache",
)


def _clean_profile_cache(user_data_dir: str) -> None:
    """Delete cache/temp dirs to save disk space.

    Keeps cookies.sqlite, webappsstore.sqlite (localStorage), prefs.js —
    so Gmail/logins survive. Can cut profile size from 200MB+ to ~15MB.
    Safe to call when browser is closed.
    """
    import shutil
    if not user_data_dir or not os.path.isdir(user_data_dir):
        return
    for dirname in _CACHE_DIRS:
        p = os.path.join(user_data_dir, dirname)
        if os.path.isdir(p):
            try:
                shutil.rmtree(p, ignore_errors=True)
            except Exception:
                pass
    # Also clean the default profile subdir if present.
    for entry in os.listdir(user_data_dir):
        sub = os.path.join(user_data_dir, entry)
        if os.path.isdir(sub) and entry.endswith(".default"):
            for dirname in _CACHE_DIRS:
                p = os.path.join(sub, dirname)
                if os.path.isdir(p):
                    try:
                        shutil.rmtree(p, ignore_errors=True)
                    except Exception:
                        pass


def _assert_no_live_profile_browser(user_data_dir: str) -> None:
    """Abort launch when a live browser already owns this profile dir.

    Dec 21: the log showed ONE launch request yet baqi windows khud
    khul gaye — a previous session's Camoufox survived detached, the
    stale-lock check printed "browser for this profile still
    running; keeping lock" and launch proceeded anyway, so Firefox
    remoted into the orphan instance and opened new + session-restore
    windows. A second launch on a live profile dir is never correct:
    refuse loudly with the recovery action. The orphan is never
    signalled and no profile data is touched.
    """
    from src.profiles.locks import live_browser_processes
    live = live_browser_processes(user_data_dir)
    if live:
        pids = ", ".join(str(p["pid"]) for p in live)
        print("[LOCK] browser for this profile still running "
              "(pid %s); refusing second launch" % pids, flush=True)
        raise RuntimeError(
            "profile browser window from a previous session is "
            "still running (pid %s) — close that window first, "
            "then open the profile again" % pids)


def _clear_stale_locks(user_data_dir: str) -> None:
    """Remove stale Firefox profile lock files left by crashed instances.

    L1: liveness is an EXACT profile-dir argument match (or a path
    under it), normcased — the old substring match let profile
    ``gta`` match a live ``gta2`` browser and could miss a live
    owner on Windows case differences. ``.parentlock`` (the actual
    Linux lock) is cleared too. Nothing is ever signalled here.
    """
    lock_names = ("parent.lock", "lock", ".parentlock")
    if not any(os.path.exists(os.path.join(user_data_dir, n))
               or os.path.islink(os.path.join(user_data_dir, n))
               for n in lock_names):
        return
    live = False
    try:
        import psutil
        needle = os.path.normcase(os.path.normpath(user_data_dir))
        for proc in psutil.process_iter(["pid", "cmdline", "name"]):
            if proc.info["pid"] == os.getpid():
                continue
            cmdline = proc.info.get("cmdline")
            if cmdline is None:
                # F18: AccessDenied cmdline (elevated/other-user).
                # A browser-named process we cannot inspect may be
                # the live owner — assume live, never delete its lock.
                name = str(proc.info.get("name") or "").lower()
                if any(t in name for t in
                       ("firefox", "camoufox", "chrome", "chromium")):
                    live = True
                    break
                continue
            for part in cmdline:
                raw = str(part).strip('"')
                if "=" in raw:
                    raw = raw.split("=", 1)[1]
                if not os.path.isabs(raw):
                    # Relative --user-data-dir: resolve vs proc cwd.
                    try:
                        raw = os.path.join(proc.cwd(), raw)
                    except Exception:
                        pass
                candidate = os.path.normcase(os.path.normpath(raw))
                if candidate == needle or candidate.startswith(
                        needle + os.sep):
                    live = True
                    break
            if live:
                break
    except Exception as exc:
        print("[LOCK] process check failed: %s" % exc)
        live = True  # cannot prove no owner: keep the lock
    if live:
        print("[LOCK] browser for this profile still running; "
              "keeping lock")
        return
    for name in lock_names:
        path = os.path.join(user_data_dir, name)
        try:
            if os.path.islink(path) or os.path.isfile(path):
                os.remove(path)
                print("[LOCK] removed stale lock: %s" % path)
        except OSError as exc:
            print("[LOCK] could not remove %s: %s" % (path, exc))


def _fix_broken_search_engine(user_data_dir: str) -> None:
    """Ensure a working Google search engine is configured.

    ROOT CAUSE: Firefox generates ``https://127.0.0.1/?q={query}``
    when the address bar is used. This is Camoufox's broken built-in
    search engine. Profile-level fixes (prefs, OpenSearch XML) are
    insufficient because Firefox rebuilds from the broken binary.

    FIX: Use Firefox Enterprise Policy (policies.json) to FORCE a
    custom Google search engine with the correct URL template.
    Policies override built-in defaults.

    Does NOT touch cookies, logins, history, or other profile data.
    """
    import json
    dist_dir = os.path.join(user_data_dir, "distribution")
    policies_file = os.path.join(dist_dir, "policies.json")
    existing = {}
    try:
        with open(policies_file, encoding="utf-8") as fh:
            loaded = json.load(fh)
        if isinstance(loaded, dict):
            existing = loaded
    except Exception:
        existing = {}
    policies = dict(existing)
    inner = dict(policies.get("policies") or {})
    # L2: merge into any existing policies instead of clobbering
    # them on every launch; write only when something changes.
    inner["SearchEngines"] = {
        "Add": [{
            "Name": "Google",
            "URLTemplate": "https://www.google.com/search?q={searchTerms}",
            "Method": "GET",
            "IconURL": "https://www.google.com/favicon.ico",
            "Alias": "google",
            "Description": "Google Search",
        }],
        "Default": "Google",
        "Remove": (inner.get("SearchEngines") or {}).get("Remove", []),
    }
    inner["SearchSuggestEnabled"] = False
    # DNS: browser-native DoH (TRR) must never resolve around the
    # proxy — whoer showed DNS=Singapore (Google anycast from the
    # real location) on two different German proxies while
    # trr.mode=5 via firefox_user_prefs could not be verified as
    # applied in this Camoufox build (CONNECT capture + dead-TRR
    # experiments, Dec 14 2026). Enterprise policy is authoritative
    # over prefs. Resolution happens in the local relay via
    # country-matched DoH through the proxy (dns_doh), or at the
    # upstream proxy in dns_mode=proxy.
    inner["DNSOverHTTPS"] = {"Enabled": False, "Locked": True}
    # Force DNS through the proxy at policy level too (research
    # Dec 16): prefs alone (socks5_remote_dns) can be overridden
    # by profile state; UseProxyForDNS cannot. Merge, never
    # clobber an existing Proxy policy block.
    proxy_policy = dict(inner.get("Proxy") or {})
    proxy_policy["UseProxyForDNS"] = True
    inner["Proxy"] = proxy_policy
    policies["policies"] = inner
    if policies == existing:
        return  # already installed; don't churn search config
    # Remove corrupted search config once, when policy first lands.
    search_json = os.path.join(user_data_dir, "search.json.mozlz4")
    try:
        if os.path.isfile(search_json):
            os.remove(search_json)
            print("[SEARCH] removed search.json.mozlz4 (forcing rebuild)")
    except OSError:
        pass
    try:
        os.makedirs(dist_dir, exist_ok=True)
        with open(policies_file, "w", encoding="utf-8") as fh:
            json.dump(policies, fh, indent=2)
        print("[SEARCH] installed Enterprise Policy (forced Google search)")
    except OSError as exc:
        print("[SEARCH] could not install policies: %s" % exc)


_OS_MAP = {
    "windows": "windows",
    "win": "windows",
    "macos": "macos",
    "mac": "macos",
    "osx": "macos",
    "darwin": "macos",
    "linux": "linux",
}

_PROXY_TYPES = {"http", "https", "socks5", "socks4"}


def _map_os(persona_os) -> str:
    """Map a persona OS string to a camoufox `os` value.

    Raises:
        ValueError: If the OS is not recognised.
    """
    if not isinstance(persona_os, str):
        raise ValueError(f"persona os must be a string, got {persona_os!r}")
    mapped = _OS_MAP.get(persona_os.strip().lower())
    if mapped is None:
        raise ValueError(
            f"unsupported persona os {persona_os!r}; "
            f"expected one of {sorted(set(_OS_MAP))}"
        )
    return mapped


def _normalize_geolocation(geo) -> dict:
    """Normalize a persona geolocation dict to Playwright format.

    Accepts ``{'latitude', 'longitude'}`` (optionally ``'accuracy'``) or the
    ``{'lat', 'lng'}`` aliases.

    Raises:
        ValueError: If the dict is missing coordinates or they are not
            numeric.
    """
    lat = geo.get("latitude", geo.get("lat"))
    lng = geo.get("longitude", geo.get("lng"))
    if lat is None or lng is None:
        raise ValueError(
            "persona geolocation needs latitude/longitude (or lat/lng), "
            f"got {geo!r}"
        )
    try:
        lat, lng = float(lat), float(lng)
    except (TypeError, ValueError):
        raise ValueError(
            f"persona geolocation coordinates must be numeric, got {geo!r}"
        )
    result = {"latitude": lat, "longitude": lng}
    if geo.get("accuracy") is not None:
        result["accuracy"] = float(geo["accuracy"])
    return result


def _build_proxy_kwargs(proxy) -> dict:
    """Build the camoufox ``proxy`` kwargs.

    ``proxy`` is the ProxyManager-style dict (``host``, ``port``,
    ``username``, ``password``, ``type``); returns ``{}`` when ``proxy`` is
    falsy. WebRTC handling is NOT decided here — it follows the
    persona's ``webrtc_mode`` via :mod:`src.fingerprint.webrtc`.
    """
    if not proxy:
        return {}
    ptype = str(proxy.get("type", "http")).lower()
    if ptype not in _PROXY_TYPES:
        raise ValueError(
            f"unsupported proxy type {proxy.get('type')!r}; "
            f"expected one of {sorted(_PROXY_TYPES)}"
        )
    host = str(proxy["host"])
    if ":" in host and not host.startswith("["):
        host = "[%s]" % host  # IPv6 literal needs brackets (L3)
    server = f"{ptype}://{host}:{proxy['port']}"
    opts = {"server": server}
    if proxy.get("password") is not None and not proxy.get("username"):
        raise ValueError("proxy password without username")
    if proxy.get("username"):
        opts["username"] = proxy["username"]
    if proxy.get("password") is not None:
        opts["password"] = proxy["password"]
    return {"proxy": opts}


def _maxminddb_available() -> bool:
    """Whether Camoufox geoip can run (needs the maxminddb package)."""
    try:
        import maxminddb  # noqa: F401
        return True
    except ImportError:
        return False


def _geoip_db_ready() -> bool:
    """True when Camoufox's GeoIP MMDB is already on disk and fresh.

    ``camoufox.geolocation.get_geolocation`` downloads the ~54MB
    GeoIP AIO database inline when it is missing or stale — inside
    the launch, on the owner thread. On a slow connection that
    blocked a profile launch for 10+ minutes and Stop could not
    unwedge it (Dec 14 2026). Launch must therefore only enable
    geoip when the DB is already present; otherwise it proceeds
    with derived locale/timezone and prefetches in the background.
    """
    if not _maxminddb_available():
        return False
    try:
        from camoufox.geolocation import get_mmdb_path, needs_update
        # F14: BOTH ip versions (or the combined file, same path) —
        # ipv4-fresh + ipv6-missing used to download inline on an
        # IPv6 exit launch.
        for version in ("ipv4", "ipv6"):
            if not get_mmdb_path(version).exists():
                return False
        return not needs_update()
    except Exception:
        return False


import threading as _threading
_geoip_prefetch_lock = _threading.Lock()
_geoip_prefetch_started = False
_geoip_prefetch_started_at = 0.0
_geoip_prefetch_generation = 0
_GEOIP_PREFETCH_TIMEOUT_S = 600.0


def _prefetch_geoip_background() -> bool:
    """Download the GeoIP DB in a daemon thread (once per process).

    Returns True when a prefetch is running/started. Never blocks
    the caller; progress/result are logged with [GEOIP] lines.
    """
    global _geoip_prefetch_started, _geoip_prefetch_started_at
    global _geoip_prefetch_generation
    import threading
    import time as _time
    with _geoip_prefetch_lock:
        if _geoip_prefetch_started and _time.time() \
                - _geoip_prefetch_started_at \
                < _GEOIP_PREFETCH_TIMEOUT_S:
            return True
        if _geoip_prefetch_started:
            print("[GEOIP] previous background download wedged "
                  ">%.0fs; retrying" % _GEOIP_PREFETCH_TIMEOUT_S,
                  flush=True)
        _geoip_prefetch_started = True
        _geoip_prefetch_started_at = _time.time()
        _geoip_prefetch_generation += 1
        generation = _geoip_prefetch_generation

    def _run():
        print("[GEOIP] downloading GeoIP database in background "
              "(~54MB); launches use derived locale/timezone until "
              "it lands", flush=True)
        try:
            from camoufox.geolocation import download_mmdb
            download_mmdb(progress_callback=lambda *a, **k: None)
            print("[GEOIP] GeoIP database ready; Based-on-IP "
                  "derivation active from next launch", flush=True)
        except Exception as exc:
            print("[GEOIP] background download failed (%s); will "
                  "retry on next launch" % exc, flush=True)
        finally:
            global _geoip_prefetch_started
            with _geoip_prefetch_lock:
                if _geoip_prefetch_generation == generation:
                    _geoip_prefetch_started = False

    threading.Thread(target=_run, daemon=True,
                     name="geoip-prefetch").start()
    return True


_real_ip_cache = {"at": 0.0, "value": (None, None)}
_REAL_IP_TTL_S = 300.0

#: Explicit Playwright launch timeout (ms). Without it the launch
#: inherits Playwright's implicit 180s default, so a wedged launch
#: hangs the profile (and Stop) for three minutes before failing.
#: 90s is generous for a slow Windows first launch with session
#: restore, and is logged on every launch.
LAUNCH_TIMEOUT_MS = 90_000

#: Bound for the exit-IP lookup on the launch path. Camoufox's
#: ``public_ip`` tries 6 URLs x 5s (~30s, through a dead proxy
#: worse); launch must never stall that long on geo derivation.
GEOIP_LOOKUP_TIMEOUT_S = 15.0


def _bounded_public_ip(proxy_str=None,
                       timeout=GEOIP_LOOKUP_TIMEOUT_S) -> str:
    """``camoufox.ip.public_ip`` with a hard launch-path bound.

    Runs in a daemon thread (a late result still fills Camoufox's
    TTL cache); raises TimeoutError past ``timeout`` seconds.
    """
    import threading
    from camoufox.ip import public_ip
    box = {}

    def _lookup():
        try:
            box["ip"] = public_ip(proxy_str) if proxy_str \
                else public_ip()
        except Exception as exc:  # re-raised on the caller thread
            box["error"] = exc

    worker = threading.Thread(target=_lookup, daemon=True,
                              name="geoip-public-ip")
    worker.start()
    worker.join(timeout=timeout)
    if worker.is_alive():
        raise TimeoutError(
            "public_ip lookup exceeded %.0fs" % timeout)
    if "error" in box:
        raise box["error"]
    return box["ip"]


def _languages_for_locale(persona, locale) -> list:
    """Accept-Language list for the PRESENTED ``locale``.

    Single source: the header/navigator.languages list is derived
    from the exact locale the browser will present (exit-derived,
    custom, or stored fallback), never re-derived from the stored
    timezone. An explicit persona list is honoured only when its
    head already is that locale (derive_languages drops stale).
    """
    explicit = (persona or {}).get("languages")
    mode = str((persona or {}).get("language_mode")
               or "ip").lower()
    # Explicit custom choice respected verbatim when it heads
    # with the presented locale.
    if mode == "custom" and explicit \
            and str(explicit[0]).strip() == locale:
        return [str(item).strip() for item in explicit
                if str(item).strip()]
    # Ip mode (Husnain rule, Dec 20): exit IP country decides
    # language -- presented locale + its base ONLY. No en-US
    # tail (whoer fr/us flags on a DE profile) and no stale
    # explicit list rebased behind it.
    languages = [locale]
    base = str(locale).split("-")[0]
    if base and base != locale:
        languages.append(base)
    return languages


def _apply_presented_language(kwargs, persona, locale):
    """Pin navigator.language/languages + Accept-Language to the
    presented locale list, so a stale profile pref or Camoufox
    geoip statistical language cannot split them."""
    if not locale:
        return
    languages = _languages_for_locale(persona, locale)
    kwargs.setdefault("firefox_user_prefs", {})[
        "intl.accept_languages"] = ",".join(languages)
    config = kwargs.setdefault("config", {})
    config["locale:all"] = ",".join(languages)
    config["navigator.language"] = locale
    config["headers.Accept-Language"] = ",".join(languages)
    # Dec 20: record the INTENTIONAL presentation so identity
    # health re-baselines to it instead of alarming drift
    # against the stale stored locale (de-DE presented,
    # en-IE stored -> language/languages drift in log).
    if isinstance(persona, dict):
        persona["_presented_locale"] = locale
        persona["_presented_languages"] = list(languages)


def _primary_locale_for_geo(geo):
    """Primary locale for the exit COUNTRY, generic mapping.

    Camoufox get_geolocation picks a statistically weighted
    language for the country (DE exit can yield fr), which
    presented fr/us on a Frankfurt profile. Exit country
    decides: DE -> de-DE, FR -> fr-FR, etc. via geosync.
    """
    loc = getattr(geo, "locale", None)
    region = getattr(loc, "region", None)
    if region:
        try:
            from src.proxy.geosync import suggest_locale
            primary = suggest_locale(region)
            if primary:
                return primary
        except Exception:
            pass
    if loc and loc.language and loc.region:
        return "%s-%s" % (loc.language, loc.region)
    return None


def _locale_country(locale):
    parts = str(locale or "").replace("_", "-").split("-")
    for part in reversed(parts):
        if len(part) == 2 and part.isalpha():
            return part.upper()
    return None


def _coherent_stored_geo(persona):
    """(locale, timezone) from the stored persona, mutually coherent.

    Effective-persona derivation first (ip mode: locale from the
    stored timezone's country); a missing side is derived from
    the other (locale country -> primary timezone), so the
    fallback pair never splits locale from timezone and never
    silently becomes en-US + host timezone.
    """
    locale = timezone = None
    try:
        from src.fingerprint.effective import (
            resolve_effective_persona)
        eff = resolve_effective_persona(persona)
        locale, timezone = eff.get("locale"), eff.get("timezone")
    except Exception:
        pass
    locale = locale or (persona or {}).get("locale")
    timezone = timezone or (persona or {}).get("timezone")
    if not locale and timezone:
        try:
            from src.proxy.geosync import (
                country_from_timezone, suggest_locale)
            locale = suggest_locale(country_from_timezone(timezone))
        except Exception:
            pass
    locale = locale or "en-US"
    if not timezone:
        try:
            from src.proxy.geosync import suggest_timezone
            timezone = suggest_timezone(_locale_country(locale))
        except Exception:
            pass
    return locale, timezone


def _finalize_geoip_kwargs(persona, kwargs, lookup=None) -> dict:
    """Resolve ``geoip=True`` ourselves, bounded, before launch.

    Passing geoip=True through let Camoufox call ``public_ip``
    unbounded (6 URLs x 5s) inside the launch, and on failure it
    silently continued with NO locale/timezone spoofing -- the
    browser presented en-US + the host timezone while our
    Accept-Language pref said something else entirely (the
    fr/en-US split). Here the exit IP is resolved through the
    launch proxy (the relay, when relayed) with a hard bound:

    * success: ``geoip=<exit ip>`` (Camoufox then only reads its
      local MMDB), and locale/timezone/Accept-Language are all
      set explicitly from that same exit geo;
    * failure/timeout: ``geoip=False`` and locale/timezone/
      Accept-Language come coherently from the stored persona,
      with a loud log + ``_geoip_warning`` -- never en-US/host.

    Custom language/timezone choices are never overridden; a
    ``real`` timezone stays unset (host zone by design).
    ``lookup`` is injectable for tests: ``lookup(proxy_str) -> ip``.
    """
    if kwargs.get("geoip") is not True:
        return kwargs
    from src.fingerprint.effective import language_mode, timezone_mode
    lang_mode = language_mode(persona)
    tz_mode = timezone_mode(persona)
    name = (persona or {}).get("name", "?")
    proxy = kwargs.get("proxy") or {}
    proxy_str = None
    if proxy.get("server"):
        try:
            from camoufox.ip import Proxy
            proxy_str = Proxy(**proxy).as_string()
        except Exception:
            proxy_str = proxy["server"]
    geo_locale = geo_tz = None
    try:
        ip = lookup(proxy_str) if lookup is not None else \
            _bounded_public_ip(proxy_str)
        from camoufox.geolocation import get_geolocation
        geo = get_geolocation(ip)
        geo_locale = _primary_locale_for_geo(geo)
        geo_tz = geo.timezone or None
    except Exception as exc:
        stored_locale, stored_tz = _coherent_stored_geo(persona)
        # Dec 17: lookup timeout on a slow DE proxy presented the
        # stored en-IE/Europe/Dublin pair. Last VERIFIED exit geo
        # (or the proxy's known country) wins over stored persona
        # in ip modes; custom choices still win via kwargs below.
        fallback_locale = fallback_tz = None
        fallback_source = "stored"
        if lang_mode == "ip" or tz_mode == "ip":
            try:
                from src.fingerprint.effective import (
                    last_known_exit_geo)
                known = last_known_exit_geo(persona) or {}
            except Exception:
                known = {}
            country = str(known.get("country") or "").upper() \
                or str((persona.get("proxy") or {})
                       .get("country") or "").upper()
            if len(country) == 2 and country.isalpha():
                from src.proxy.geosync import (
                    suggest_locale, suggest_timezone)
                fallback_locale = suggest_locale(country) \
                    or "en-%s" % country
                fallback_tz = known.get("timezone") \
                    or suggest_timezone(country)
                fallback_source = "last-known exit" if known \
                    else "proxy country"
        kwargs["geoip"] = False
        if "locale" not in kwargs:
            kwargs["locale"] = fallback_locale \
                if lang_mode == "ip" and fallback_locale \
                else stored_locale
        if tz_mode != "real" and "timezone_id" not in kwargs:
            tz_value = fallback_tz \
                if tz_mode == "ip" and fallback_tz else stored_tz
            if tz_value:
                kwargs["timezone_id"] = tz_value
        warning = ("GeoIP exit lookup failed (%s): presenting "
                   "%s locale/timezone (%s / %s), which may "
                   "not match the proxy exit"
                   % (exc, fallback_source, kwargs.get("locale"),
                      kwargs.get("timezone_id")))
        persona["_geoip_warning"] = warning
        print("[GEOIP] WARNING profile '%s': %s" % (name, warning),
              flush=True)
    else:
        kwargs["geoip"] = ip
        try:
            from src.fingerprint.effective import remember_exit_geo
            remember_exit_geo(persona, {
                "country": _locale_country(geo_locale),
                "timezone": geo_tz, "exit_ip": ip})
        except Exception:
            pass
        filled_from_stored = []
        if "locale" not in kwargs:
            if geo_locale:
                kwargs["locale"] = geo_locale
            else:
                kwargs["locale"] = _coherent_stored_geo(persona)[0]
                filled_from_stored.append("locale")
        if tz_mode != "real" and "timezone_id" not in kwargs:
            if geo_tz:
                kwargs["timezone_id"] = geo_tz
            else:
                stored_tz = _coherent_stored_geo(persona)[1]
                if stored_tz:
                    kwargs["timezone_id"] = stored_tz
                    filled_from_stored.append("timezone")
        print("[GEOIP] profile '%s': exit ip=%s locale=%s tz=%s"
              % (name, ip, kwargs.get("locale"),
                 kwargs.get("timezone_id")), flush=True)
        if filled_from_stored:
            warning = ("GeoIP database had no %s for exit %s: "
                       "presenting stored value, which may not "
                       "match the exit"
                       % ("/".join(filled_from_stored), ip))
            persona["_geoip_warning"] = warning
            print("[GEOIP] WARNING profile '%s': %s"
                  % (name, warning), flush=True)
    # Accept-Language from the final presented locale, always.
    _apply_presented_language(kwargs, persona,
                              kwargs.get("locale"))
    if isinstance(persona, dict) and kwargs.get("timezone_id"):
        persona["_presented_timezone"] = kwargs["timezone_id"]
    return kwargs


def _detect_from_real_ip() -> tuple:
    """Detect (locale, timezone_id) from the real (no-proxy) IP via GeoIP.

    Used for "Based on IP" mode when no proxy is attached. Returns
    (None, None) on any failure — the caller then falls back to leaving
    the values unset (Camoufox geoip) or the old saved-value behavior.
    Explicit values are returned (not left to Camoufox) so stale locale
    prefs saved in the profile from earlier launches can't survive.
    """
    import time as _time
    if _time.time() - _real_ip_cache["at"] < _REAL_IP_TTL_S \
            and _real_ip_cache["value"] != (None, None):
        return _real_ip_cache["value"]
    try:
        from camoufox.geolocation import get_geolocation
        # F14: bounded — public_ip tries 6 URLs x 5s; never block
        # the owner thread ~30s on a dead network.
        try:
            ip = _bounded_public_ip()
        except Exception:
            print("[LAUNCH] real-IP lookup timed out/failed; "
                  "launching with stored locale/timezone",
                  flush=True)
            return None, None
        geo = get_geolocation(ip)
        locale = _primary_locale_for_geo(geo)
        tz = geo.timezone or None
        print("[LAUNCH] real-IP geoip: ip=%s locale=%s tz=%s"
              % (ip, locale, tz))
        _real_ip_cache.update(at=_time.time(), value=(locale, tz))
        return locale, tz
    except Exception as exc:
        print("[LAUNCH] real-IP geoip detection failed (%s)" % exc)
        return None, None


def build_launch_kwargs(persona: dict, headless: bool = False,
                        pinned_fingerprint: dict = None) -> dict:
    """Build the keyword arguments for ``Camoufox(**kwargs)`` from a persona.

    NOTE (L4): not strictly pure — "based on IP" modes may do a
    real-IP GeoIP lookup and effective-persona resolution. It
    launches nothing.

    Args:
        persona: Persona dict with keys ``name``, ``os``, ``locale``,
            ``geolocation`` (or ``None``), ``proxy`` (dict or ``None``),
            ``timezone`` (optional). Other keys are ignored (see module
            docstring).
        headless: Passed through to camoufox.
        pinned_fingerprint: The profile's pinned Camoufox identity
            (see :mod:`src.fingerprints.pinned`); passed as
            ``fingerprint=`` so the identity is stable across
            launches. ``launch_profile`` always supplies it; direct
            callers that omit it get a fresh draw per launch.

    Returns:
        Dict of kwargs ready for ``Camoufox(**kwargs)`` plus
        ``persistent_context=True`` / ``user_data_dir`` handling done by
        :func:`launch_profile`.

    Raises:
        KeyError: If ``name`` or ``os`` is missing from the persona.
        ValueError: On an unrecognised OS, proxy type, or malformed
            geolocation.
    """
    name = persona["name"]
    kwargs = {
        "headless": headless,
        "os": [_map_os(persona["os"])],
        # Explicit bound instead of Playwright's implicit 180s.
        "timeout": LAUNCH_TIMEOUT_MS,
    }
    # Pinned identity (plan #1): same device every launch. Geo fields
    # are stripped from the pin, so geoip/locale/timezone below stay
    # dynamic per launch.
    if pinned_fingerprint:
        kwargs["fingerprint"] = pinned_fingerprint
        # Pinning is deliberate (plan #1); silence the vendored
        # LeakWarning that polluted every launch log (A12).
        kwargs["i_know_what_im_doing"] = True
        # Present the pinned core count (Phase 2 / A6): without CPU
        # affinity pinning Camoufox reports the host's snapped count
        # (observed 4 vs pin 8), so dashboard != browser. Costs real
        # CPU affinity; when pin cores exceed the host, the host
        # count presents and identity health reports the drift.
        kwargs["pin_cpu_cores"] = True
    # Humanize (plan #13): per-profile flag. persona["humanize"] may
    # be True (camoufox default max cursor-move time) or a number of
    # seconds (max move duration). Default off: the old blanket
    # disable cited undiagnosed Windows issues, so enabling is an
    # explicit per-profile choice until the Windows PC gate passes.
    humanize = persona.get("humanize")
    if humanize:
        kwargs["humanize"] = humanize

    locale = persona.get("locale")
    language_mode = (persona.get("language_mode") or "ip").lower()
    timezone_mode = (persona.get("timezone_mode") or "ip").lower()
    proxy = persona.get("proxy")
    # geoip derives locale/timezone from the exit IP — via proxy when set,
    # else from the real IP. Only when maxminddb is installed AND the
    # GeoIP database is already on disk: a missing/stale DB would be
    # downloaded inline by camoufox (~54MB) and block the launch for
    # minutes on a slow connection. Missing DB -> launch now with
    # derived values, download in the background for next time.
    geoip_possible = _geoip_db_ready()
    if not geoip_possible and _maxminddb_available():
        _prefetch_geoip_background()
        persona["_geoip_warning"] = (
            "GeoIP database not downloaded yet: launching with "
            "derived locale/timezone; download running in background")
        print("[GEOIP] profile '%s': GeoIP database not ready; "
              "launching without geoip (background download started)"
              % name, flush=True)
    geoip_active = bool(proxy) and geoip_possible
    # Dec 20: DB not ready + empty last-known cache presented the
    # stored en-IE/Dublin pair on a Frankfurt exit. Resolve the
    # exit geo through the proxy instead (cached resolve_exit_geo:
    # check_endpoint + local DB, online exit-IP lookup when the
    # local DB has no country; seeds last-known cache). Bounded
    # by the check/online timeouts; failure keeps the loud stored
    # fallback below — never a silent mismatched launch claim.
    exit_geo_resolved = None
    if proxy and not geoip_possible and (
            language_mode == "ip" or timezone_mode == "ip"):
        try:
            from src.fingerprint.effective import resolve_exit_geo
            exit_geo_resolved = resolve_exit_geo(persona)
        except Exception:
            exit_geo_resolved = None
        country = str((exit_geo_resolved or {}).get("country")
                      or "").upper()
        if len(country) == 2 and country.isalpha():
            persona["_effective_country"] = country
            print("[GEOIP] profile '%s': GeoIP DB not ready; "
                  "presenting resolved exit geo %s/%s"
                  % (name, country,
                     exit_geo_resolved.get("timezone")),
                  flush=True)
            persona.pop("_geoip_warning", None)
        else:
            exit_geo_resolved = None
            print("[GEOIP] WARNING profile '%s': exit geo could "
                  "not be resolved and GeoIP DB not ready; "
                  "stored locale/timezone may not match the "
                  "proxy exit" % name, flush=True)
    # "Based on IP" with no proxy: detect once from the REAL IP so stale
    # saved values can't survive (they caused IP/locale mismatches).
    real_locale = real_tz = None
    real_ip_failed = False
    if not proxy and geoip_possible and (
            language_mode == "ip" or timezone_mode == "ip"):
        real_locale, real_tz = _detect_from_real_ip()
        # Total failure: do NOT defer to a second unbounded-ish
        # Camoufox geoip attempt that silently lands on en-US +
        # host timezone. Fall back to the stored persona below,
        # coherently and loudly.
        real_ip_failed = real_locale is None and real_tz is None
    if language_mode == "custom" and locale:
        kwargs["locale"] = locale
    elif language_mode == "ip" and exit_geo_resolved:
        from src.proxy.geosync import suggest_locale
        kwargs["locale"] = suggest_locale(
            exit_geo_resolved["country"]) \
            or "en-%s" % exit_geo_resolved["country"]
    elif language_mode == "ip" and real_locale:
        kwargs["locale"] = real_locale
    elif language_mode == "ip" and geoip_possible \
            and not real_ip_failed:
        # Proxy geoip derives it from the exit IP at finalize.
        pass
    elif not geoip_active:
        # No geoip possible (package/DB missing): effective-derived
        # locale (timezone country) over stale stored, else saved
        # locale or en-US (bare Camoufox without a locale picks German).
        kwargs["locale"] = locale or "en-US"
        if language_mode == "ip":
            try:
                from src.fingerprint.effective import (
                    resolve_effective_persona)
                _eff_locale = resolve_effective_persona(
                    persona).get("locale")
                if _eff_locale:
                    kwargs["locale"] = _eff_locale
            except Exception:
                pass

    timezone = persona.get("timezone")
    if timezone_mode == "custom" and timezone:
        kwargs["timezone_id"] = timezone
    elif timezone_mode == "real":
        pass  # don't spoof: leave unset -> real system timezone
    elif timezone_mode == "ip" and exit_geo_resolved:
        from src.proxy.geosync import suggest_timezone
        tz_value = exit_geo_resolved.get("timezone") \
            or suggest_timezone(exit_geo_resolved["country"])
        if tz_value:
            kwargs["timezone_id"] = tz_value
    elif timezone_mode == "ip" and real_tz:
        kwargs["timezone_id"] = real_tz
    elif timezone_mode == "ip" and geoip_possible \
            and not real_ip_failed:
        # Proxy geoip derives it from the exit IP at finalize.
        pass
    elif not geoip_active and timezone:
        kwargs["timezone_id"] = timezone

    # Location mode/permission wiring (E4): block provides no
    # coordinates and no geoip derivation; custom uses the stored
    # geolocation; ip derives from the exit (proxy geoip / real IP)
    # and ignores stale stored coordinates. Permission is granted
    # only on location_perm=allow ("ask" actually asks).
    from src.fingerprint.effective import location_mode as _loc_mode
    loc_mode = _loc_mode(persona)
    geo = persona.get("geolocation")
    if loc_mode in ("block", "custom"):
        # geoip=False below must not kill IP-derived timezone/locale:
        # resolve them explicitly from the effective persona instead
        # of leaving them unset for a geoip that will not run.
        if language_mode == "ip" or timezone_mode == "ip":
            try:
                from src.fingerprint.effective import (
                    resolve_effective_persona)
                _eff = resolve_effective_persona(persona)
                if language_mode == "ip" and "locale" not in kwargs \
                        and _eff.get("locale"):
                    kwargs["locale"] = _eff["locale"]
                if timezone_mode == "ip" \
                        and "timezone_id" not in kwargs \
                        and _eff.get("timezone"):
                    kwargs["timezone_id"] = _eff["timezone"]
            except Exception:
                pass
    if loc_mode == "block":
        kwargs["geoip"] = False
    elif loc_mode == "custom" and not geo:
        # Custom with no coordinates: present none, never fall
        # through to IP-derived location.
        kwargs["geoip"] = False
    elif loc_mode == "custom" and geo:
        kwargs["geoip"] = False
        kwargs["geolocation"] = _normalize_geolocation(geo)
        if str(persona.get("location_perm") or "ask").lower() == "allow":
            kwargs["permissions"] = ["geolocation"]
    elif loc_mode == "ip" and geo and not proxy \
            and (not geoip_possible or real_ip_failed):
        # No geoip possible: stored coordinates are the only
        # location available; present them rather than nothing.
        kwargs["geoip"] = False
        kwargs["geolocation"] = _normalize_geolocation(geo)
        if str(persona.get("location_perm") or "ask").lower() == "allow":
            kwargs["permissions"] = ["geolocation"]
    elif proxy:
        # geoip=True makes Camoufox derive locale/timezone/geolocation
        # from the proxy's exit IP — but only when the GeoIP database
        # is already on disk (geoip_possible). Missing package or DB:
        # launch WITHOUT geoip rather than crashing or blocking on a
        # ~54MB inline download: a profile must always open.
        if geoip_possible:
            kwargs["geoip"] = True
        else:
            kwargs["geoip"] = False
            if not _maxminddb_available():
                print("[LAUNCH] maxminddb missing — launching without "
                      "geoip (run: pip install -r requirements.txt)")
                # L4: surface the identity/exit mismatch, not just log it.
                persona["_geoip_warning"] = (
                    "geoip unavailable (maxminddb missing): locale/"
                    "timezone may not match the proxy exit")
    elif (language_mode, timezone_mode).count("ip") \
            and geoip_possible and not real_ip_failed:
        # "Based on IP" with no proxy: real-IP detection already
        # pinned locale/timezone above; geoip (finalized bounded
        # at launch) supplies geolocation from the same exit.
        kwargs["geoip"] = True
    # else: neither proxy nor geolocation -> leave geoip unset entirely

    if kwargs.get("geoip") is not True:
        # No exit derivation will run: locale/timezone must both
        # be explicit and coherent, or the browser silently
        # presents en-US + the HOST timezone. Fill any missing
        # side from the stored persona (derived from the other
        # side when needed) and say so loudly. A "real" timezone
        # is the one deliberate host-zone exception.
        filled = []
        if "locale" not in kwargs:
            kwargs["locale"] = _coherent_stored_geo(persona)[0]
            filled.append("locale=%s" % kwargs["locale"])
        if timezone_mode != "real" and "timezone_id" not in kwargs:
            stored_tz = _coherent_stored_geo(persona)[1]
            if stored_tz:
                kwargs["timezone_id"] = stored_tz
                filled.append("timezone=%s" % stored_tz)
        if real_ip_failed:
            warning = ("real-IP GeoIP lookup failed: presenting "
                       "stored locale/timezone (%s / %s)"
                       % (kwargs.get("locale"),
                          kwargs.get("timezone_id")))
            persona["_geoip_warning"] = warning
            print("[GEOIP] WARNING profile '%s': %s"
                  % (name, warning), flush=True)
        elif filled:
            warning = ("no GeoIP derivation: presenting stored "
                       "persona %s (not en-US/host timezone)"
                       % ", ".join(filled))
            persona.setdefault("_geoip_warning", warning)
            print("[GEOIP] WARNING profile '%s': %s"
                  % (name, warning), flush=True)

    kwargs.update(_build_proxy_kwargs(proxy))
    # WebRTC policy from the persona's webrtc_mode (default "proxy":
    # behind a proxy, WebRTC must never expose a non-proxy IP).
    from src.fingerprint.webrtc import firefox_webrtc
    block_webrtc, webrtc_prefs = firefox_webrtc(persona)
    kwargs["block_webrtc"] = block_webrtc

    kwargs["persistent_context"] = True
    kwargs["user_data_dir"] = os.path.join(_profile_root(), name)
    # NOTE: Do NOT pass our DB persona dict to Camoufox as a
    # fingerprint — it is flat persona fields, not an fpgen identity,
    # and Camoufox rejects non-Firefox shapes. The pinned identity
    # (drawn by camoufox's own generate_fingerprint, persisted in the
    # profile dir) is the only fingerprint= we pass.
    # FIX: Force working search engine. Camoufox's default search points
    # to 127.0.0.1 (broken). Explicitly set Google as default.
    kwargs["firefox_user_prefs"] = {
        "browser.search.defaultenginename": "Google",
        "browser.search.order.1": "Google",
        "browser.search.order.2": "DuckDuckGo",
        "browser.urlbar.placeholderName": "Google",
        # Disable search suggestions to avoid 127.0.0.1 lookups.
        "browser.search.suggest.enabled": False,
        "browser.urlbar.suggest.searches": False,
        # CRITICAL: Override keyword URL (address bar search).
        # When user types non-URL in address bar, Firefox uses this.
        # Default is broken (127.0.0.1). Force Google.
        "keyword.URL": "https://www.google.com/search?q=",
        "browser.fixup.alternate.enabled": False,
        # WORKAROUND: Since address bar search is broken in Camoufox binary,
        # set homepage to Google so users can search from there.
        "browser.startup.homepage": "https://www.google.com",
        # ONE window only (Dec 17: separate windows auto-opened).
        # Native session restore (startup.page=3) reopened every
        # window from the last session on top of the launch window,
        # while tabs.json ALSO restored the same tabs. Tabs are
        # restored by tabs.json into this single window instead;
        # native restore stays off so windows never multiply.
        "browser.startup.page": 1,
        "browser.sessionstore.resume_from_crash": False,
        "browser.sessionstore.resume_session_once": False,
    }
    kwargs["firefox_user_prefs"].update(webrtc_prefs)
    if persona.get("hardware_acceleration") is False:
        kwargs["firefox_user_prefs"]["layers.acceleration.disabled"] = True
        kwargs["firefox_user_prefs"]["gfx.webrender.all"] = False
    if persona.get("restore_tabs") is False:
        # Homepage only; do not restore the previous Firefox session.
        kwargs["firefox_user_prefs"]["browser.startup.page"] = 1
    if proxy:
        # Phase 3 / B2: Firefox bypasses the proxy for loopback by
        # default (network.proxy.no_proxies_on) — a profile page
        # could reach the dashboard/local services direct and keep
        # browsing loopback after relay death, masking it. Clear
        # the bypass and allow hijacking localhost so loopback
        # destinations go through the proxy (and fail closed with
        # it) like every other destination.
        kwargs["firefox_user_prefs"]["network.proxy.no_proxies_on"] = ""
        kwargs["firefox_user_prefs"][
            "network.proxy.allow_hijacking_localhost"] = True
        # DNS must resolve at the proxy, never locally (whoer DNS
        # country mismatch, Dec 14 2026): SOCKS remote DNS on, and
        # DoH/TRR off so no resolver bypasses the proxy either.
        kwargs["firefox_user_prefs"][
            "network.proxy.socks_remote_dns"] = True
        # socks_remote_dns is the SOCKS4-era pref; SOCKS5 remote
        # DNS has its own pref (research Dec 16) — set both so a
        # profile setting cannot bypass relay DoH with local DNS.
        kwargs["firefox_user_prefs"][
            "network.proxy.socks5_remote_dns"] = True
    kwargs["firefox_user_prefs"]["network.trr.mode"] = 5
    # Desktop touch=0 at every layer: pin, pref, and explicit
    # Camoufox config override (whoer reported touch=5 on a Windows
    # host despite the pin; the config value is authoritative).
    kwargs["firefox_user_prefs"].setdefault("dom.w3c_touch_events.enabled", 0)
    kwargs["config"] = {"navigator.maxTouchPoints": 0}
    # DNT presents via Camoufox config (vendor turns it into the
    # pref that drives navigator.doNotTrack, the worker getter
    # and the DNT header together; it OVERWRITES a pref we set
    # alone, and fpgen does not map the pin value). The pin is
    # never written with DNT, so toggling it cannot churn the
    # identity salt and redraw GPU/fonts/audio.
    # Accept-Language derives from the PRESENTED locale only:
    # when geoip will derive that locale from the exit IP, the
    # pref is deferred to _finalize_geoip_kwargs instead of
    # being guessed here from the stored timezone (fr exit +
    # en-US header split).
    try:
        from src.fingerprint.client_hints import parse_bool
        dnt = bool(parse_bool(persona.get("do_not_track")))
        kwargs["config"]["navigator.doNotTrack"] = \
            "1" if dnt else "unspecified"
        kwargs["firefox_user_prefs"][
            "privacy.donottrackheader.enabled"] = dnt
        if kwargs.get("locale"):
            _apply_presented_language(
                kwargs, persona, kwargs["locale"])
    except Exception:
        pass
    # Lane3 wiring: persona GPU edit applied via recorded pair.
    try:
        from src.fingerprints.pinned import camoufox_webgl_config
        webgl_config = camoufox_webgl_config(persona)
        if webgl_config:
            kwargs["webgl_config"] = webgl_config
    except Exception:
        pass
    if kwargs.get("locale"):
        _apply_presented_language(kwargs, persona,
                                  kwargs["locale"])
    if kwargs.get("timezone_id"):
        persona["_presented_timezone"] = kwargs["timezone_id"]
    return kwargs


class LaunchedProfile:
    """Wrapper around a launched camoufox profile.

    Attributes:
        page: The Playwright ``Page`` to drive.
        browser: The underlying launched object. For persistent launches
            (always, via :func:`launch_profile`) this is a Playwright
            ``BrowserContext``; exposed for advanced use.
    """

    def __init__(self, camoufox, browser, page):
        """Wrap an already-entered Camoufox instance.

        Args:
            camoufox: The ``Camoufox`` instance whose ``__enter__`` was
                already called (so its Playwright session is live).
            browser: What ``__enter__`` returned (a ``BrowserContext`` for
                persistent launches).
            page: A fresh ``Page`` from that context.
        """
        self._camoufox = camoufox
        self._browser = browser
        self._page = page
        self._closed = False
        self._relay = None  # LocalProxyRelay, set by launch_profile
        self._relay_recorded = False
        self._user_data_dir = getattr(camoufox, "_user_data_dir", None)

    @property
    def page(self):
        """The Playwright page for this profile."""
        return self._page

    @property
    def browser(self):
        """The underlying launched object (a ``BrowserContext`` for
        persistent launches)."""
        return self._browser

    def close(self):
        """Close the profile cleanly. Returns True when teardown
        completed; False (retryable) when Camoufox exit raised —
        Phase 3 / B10: the old close set ``_closed`` first and let
        ``__exit__`` raise past the relay stop/cache cleanup, so a
        failed close leaked the relay and could never be retried.
        Relay stop always runs; cache cleaning runs only when
        browser exit is proven (never under a possibly-live
        Firefox profile)."""
        if self._closed:
            return True
        from src.proxy.relay import stop_relay_monitor
        stop_relay_monitor(self)
        # F19: tree proven dead incl. driver — __exit__/page.close
        # wedge forever; skip driver teardown, relay stop only.
        skip_driver = bool(getattr(
            self, "_skip_driver_teardown", False))
        if not skip_driver:
            # Persist open tabs (tabs.json) BEFORE tearing down.
            try:
                from src.browser.tabs import snapshot_tabs
                snapshot_tabs(self._browser, self._user_data_dir)
            except Exception:
                pass
            try:
                self._page.close()
            except Exception:
                pass
        exit_ok = True
        try:
            if not skip_driver:
                self._camoufox.__exit__(None, None, None)
        except Exception as exc:
            exit_ok = False
            self._close_error = "%s: %s" % (type(exc).__name__, exc)
            print("[CLOSE] camoufox exit failed (retryable): %s" % exc,
                  flush=True)
        finally:
            if self._relay is not None:
                if not self._relay_recorded:
                    self._relay_recorded = True  # M16: never twice
                    try:
                        from src.proxy.sticky import record_relay_traffic
                        record_relay_traffic(
                            getattr(self, "_proxy_name", None),
                            self._relay)
                    except Exception:
                        pass
                try:
                    self._relay.stop()
                except Exception:
                    pass
                if exit_ok:
                    self._relay = None
        if not exit_ok:
            return False
        self._closed = True
        try:
            _clean_profile_cache(self._user_data_dir)
        except Exception:
            pass
        return True

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
        return False


def browser_binary_present() -> bool:
    """Return True if a camoufox browser build usable by the vendored library
    is installed (no download attempted).

    Uses the vendored package's own ``camoufox_path(download_if_missing=False)``
    resolution, so the answer matches what :func:`launch_profile` would find.
    """
    try:
        from camoufox.pkgman import camoufox_path
        camoufox_path(download_if_missing=False)
        return True
    except Exception:
        return False


def ensure_browser_binary() -> bool:
    """Download the camoufox browser binary if missing (auto-install).

    Returns True when a usable binary exists afterwards. F15: a
    cross-process install lock serializes concurrent first launches
    (two dashboards used to download into the same install dir).
    """
    if browser_binary_present():
        return True
    from src.profiles.locks import cross_process_lock
    with cross_process_lock("camoufox-install",
                            present=browser_binary_present):
        if browser_binary_present():
            return True
        try:
            from camoufox.pkgman import camoufox_path
            camoufox_path(download_if_missing=True)
        except Exception:
            pass
    if not browser_binary_present():
        return False  # L7: don't ensure fpgen for a missing binary
    try:
        from camoufox.fpgen_model import ensure_fpgen_model
        ensure_fpgen_model()
    except Exception:
        pass
    return browser_binary_present()


_VERSION_JSON_NAME = "version.json"
# Matches a leading "156.0.1" in dir names like "156.0.1-beta.36-72637885".
_DIR_VERSION_RE = re.compile(r"(\d+)\.(\d+(?:\.\d+)?)")


def installed_firefox_version():
    """Return ``(major, full)`` of the installed Camoufox browser, or None.

    ``major`` is an int (e.g. ``156``) and ``full`` the version string
    (e.g. ``"156.0.1"``). Resolution:

    1. The vendored ``camoufox_path(download_if_missing=False)`` folder's
       ``version.json`` ``"version"`` field (primary; written by the
       camoufox installer).
    2. The leading ``<major>.<minor>[.<patch>]`` of the browser folder's
       own name (fallback; layout ``<ver>-<hash>``).
    3. ``None`` when the browser is not installed or the version cannot
       be determined — callers must treat this as "unknown", never as a
       failure.

    Never downloads, never raises.
    """
    import json

    try:
        from camoufox.pkgman import camoufox_path
        browser_dir = camoufox_path(download_if_missing=False)
    except Exception:
        return None
    try:
        browser_dir = os.fspath(browser_dir)
    except Exception:
        return None

    # 1) version.json
    try:
        with open(os.path.join(browser_dir, _VERSION_JSON_NAME),
                   encoding="utf-8") as fh:
            info = json.load(fh)
        full = str(info.get("version", "")).strip()
        if full:
            major = int(full.split(".")[0])
            return (major, full)
    except Exception:
        pass

    # 2) folder name fallback
    try:
        match = _DIR_VERSION_RE.match(os.path.basename(browser_dir) or "")
        if match:
            full = match.group(0)
            return (int(match.group(1)), full)
    except Exception:
        pass
    return None



def _prepare_launch_kwargs(persona: dict, headless: bool = False) -> dict:
    """Gate + pin + build kwargs for a Camoufox launch.

    Order matters: the two-tier validator gate (plan #9) runs on the
    persona as passed (post-geosync) BEFORE anything launches, then
    the pinned identity (plan #1) is ensured in the profile dir and
    threaded into the kwargs. A pinning failure is loud, never a
    silent fall back to a fresh identity per launch.
    """
    # Gate on the EFFECTIVE persona (A3): ip-mode stale stored
    # locale derives from the timezone/exit and must not hard-block.
    # Camoufox geoip resolves the actual exit at launch below.
    from src.fingerprint.effective import resolve_effective_persona
    from src.fingerprints.validator import enforce_launch_gate
    # Existing profiles created before create/update coercion carry
    # our own contradictory UA/WebGL pair; repair + persist instead
    # of hard-blocking a profile our software broke.
    from src.profiles.manager import repair_and_persist
    repair_and_persist(persona, engine="camoufox")
    effective = resolve_effective_persona(persona)
    user_data_dir = os.path.join(_profile_root(), persona["name"])
    os.makedirs(user_data_dir, exist_ok=True)
    from src.fingerprints.pinned import (
        draw_identity, ensure_pinned_identity, pin_gate_persona)
    if persona.get("random_fingerprint"):
        # Wired (E4): fresh identity in memory each launch; the
        # saved pin, cookies and logins are untouched. Lane3: gate
        # the DRAWN identity, not the stored persona.
        pinned = draw_identity(persona.get("os") or "windows",
                               persona=persona)
        enforce_launch_gate(pin_gate_persona(effective, pin=pinned))
        print("[IDENTITY] profile '%s': random_fingerprint on — "
              "fresh in-memory identity this launch"
              % persona.get("name"), flush=True)
    else:
        pinned = ensure_pinned_identity(
            user_data_dir, persona.get("os") or "windows",
            persona=persona)
        # Lane3: gate the PRESENTED (pinned) identity merged with
        # effective geo/mode fields, not the stored persona.
        enforce_launch_gate(pin_gate_persona(effective,
                                             user_data_dir))
    # Binary integrity (#22): loud failure on a tampered binary.
    try:
        from src.security.binary_integrity import verify_binary
        _v = verify_binary("camoufox")
        if _v.get("status") == "mismatch":
            raise RuntimeError(_v.get("remedy") or
                               "browser executable hash mismatch")
    except ImportError:
        pass
    kwargs = build_launch_kwargs(persona, headless=headless,
                                 pinned_fingerprint=pinned)
    # Extensions that actually load (#8): extracted addon dirs.
    # ext_mode=none is wired (E4): no addons load.
    try:
        from src.extensions.manager import enabled_extension_resolution
        if str(persona.get("ext_mode") or "").lower() == "none":
            addons, ext_errors = [], []
        else:
            addons, ext_errors = enabled_extension_resolution(
                persona["name"], engine="camoufox")
        persona["_extension_errors"] = ext_errors
        if addons:
            kwargs["addons"] = addons
    except Exception as exc:
        print("[EXT] profile '%s': extension resolution failed: %s"
              % (persona.get("name"), exc), flush=True)
        persona["_extension_error"] = str(exc)
    return kwargs



def _identity_health(page, persona, user_data_dir):
    """Read back the presented Camoufox identity vs the pin (A6/A7).

    Compares UA/platform/screen/cores/touch against the pinned
    display fields; language/timezone are recorded as observed
    (geoip derives them per launch). Returns a health dict the
    dashboard surfaces; never raises.
    """
    # L12: a still-loading restored page reads back false drift;
    # settle briefly (bounded, best-effort) before reading.
    try:
        if hasattr(page, "wait_for_load_state"):
            page.wait_for_load_state("domcontentloaded", timeout=3000)
    except Exception:
        pass
    try:
        observed = page.evaluate("""() => ({
            userAgent: navigator.userAgent,
            platform: navigator.platform,
            hardwareConcurrency: navigator.hardwareConcurrency,
            maxTouchPoints: navigator.maxTouchPoints,
            language: navigator.language,
            languages: Array.from(navigator.languages || []),
            timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
            screenWidth: screen.width,
            screenHeight: screen.height,
            screenAvailWidth: screen.availWidth,
            screenAvailHeight: screen.availHeight,
            colorDepth: screen.colorDepth,
            devicePixelRatio: devicePixelRatio,
            innerWidth: window.innerWidth,
            innerHeight: window.innerHeight,
            doNotTrack: navigator.doNotTrack,
            webdriver: navigator.webdriver,
        })""")
    except Exception as exc:
        return {"observed": None, "drift": {}, "status": "failed",
                "error": str(exc), "errors": [str(exc)]}
    drift = {}
    # Lane3: expected = pin_health_expected (GPU/fonts/DPR/viewport/
    # avail/colorDepth + effective locale/tz/languages/DNT), not
    # UA/platform/screen/cores only.
    try:
        from src.fingerprints.pinned import pin_health_expected
        expected = pin_health_expected(persona, user_data_dir)
    except Exception:
        expected = {"maxTouchPoints": 0}
    if persona.get("random_fingerprint"):
        expected = {"maxTouchPoints": 0}
    # Only compare fields the probe actually read.
    expected = {k: v for k, v in expected.items()
                if k in observed or k == "maxTouchPoints"}
    for field, want in expected.items():
        if want is None:
            continue
        got = observed.get(field)
        if field in ("language", "languages"):
            # Representation, not identity: Camoufox may present
            # base "de" / ["de"] for presented de-DE/[de-DE,de]
            # (Dec 20 drift remained after re-baseline). Same base
            # language everywhere = coherent; any foreign language
            # (fr/en-US on a DE profile) still drifts.
            def _bases(value):
                vals = value if isinstance(value, (list, tuple)) \
                    else [value]
                return [str(v).replace("_", "-").split("-")[0]
                        .lower() for v in vals if v]
            want_bases, got_bases = _bases(want), _bases(got)
            if want_bases and got_bases and all(
                    b == want_bases[0] for b in got_bases):
                continue
        if field == "hardwareConcurrency" and got in (
                4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 28, 32):
            # Vendor snaps min(pin, host affinity) to a plausible
            # count; on Windows the affinity estimate differs
            # from the presented count (Dec 20: CPU 12 presented,
            # drift alarmed). A plausible count is the pin
            # working, not drift; implausible values still alarm.
            continue
        if got != want:
            drift[field] = {"expected": want, "observed": got}
    if observed.get("webdriver"):
        drift["webdriver"] = {"expected": False,
                              "observed": observed.get("webdriver")}
    return {"observed": observed, "drift": drift,
            "status": "drift" if drift else "ok", "errors": []}


def _browser_dead(context) -> bool:
    """True when no live page remains (M10 startup death check)."""
    try:
        pages = list(context.pages)
    except Exception:
        return True
    if not pages:
        return True
    def _closed(page):
        try:
            return bool(page.is_closed())
        except Exception:
            return bool(getattr(page, "closed", False))
    return all(_closed(page) for page in pages)


def _finalize_health(health, persona):
    """Merge extension/geoip honesty into identity health (M5/L4)."""
    try:
        from src.extensions.manager import apply_extension_health
        health = apply_extension_health(health, persona)
    except Exception:
        pass
    warning = persona.get("_geoip_warning") \
        if isinstance(persona, dict) else None
    if warning:
        health.setdefault("errors", []).append(warning)
        if health.get("status") == "ok":
            health["status"] = "drift"
    return health


def launch_profile(persona: dict, headless: bool = False) -> LaunchedProfile:
    """Launch a browser for a persona and return a :class:`LaunchedProfile`.

    Creates the per-profile user-data dir
    ``~/.antidetect-browser/profiles/<name>/`` and launches camoufox with
    ``persistent_context=True`` so cookies, storage, and logins survive
    across runs of the same profile name.

    Args:
        persona: Persona dict (see :func:`build_launch_kwargs`).
        headless: Run the browser headless.

    Returns:
        A :class:`LaunchedProfile` exposing ``.page``, ``.browser`` and
        ``.close()``.

    Raises:
        KeyError / ValueError: From :func:`build_launch_kwargs` on a bad
            persona.
        Exception: If the camoufox browser binary is missing (installed on
            the user's machine by ``setup_browser.py``) or the launch
            otherwise fails.
    """
    # Phase 3 / B5+B12: sticky pin / fresh store proxy drives launch.
    from src.proxy.sticky import resolve_launch_persona
    persona = resolve_launch_persona(persona)
    kwargs = _prepare_launch_kwargs(persona, headless=headless)
    os.makedirs(kwargs["user_data_dir"], exist_ok=True)
    _assert_no_live_profile_browser(kwargs["user_data_dir"])
    _clear_stale_locks(kwargs["user_data_dir"])
    _fix_broken_search_engine(kwargs["user_data_dir"])
    # NOTE: Do NOT clear session restore data here.
    # User explicitly forbade deleting profile data.
    # Instead, we handle 127.0.0.1 URLs surgically after launch (below).

    # DETAILED LAUNCH LOGGING (user requested for 127.0.0.1 diagnosis).
    import json
    _pname = persona.get("name", "?") if isinstance(persona, dict) else "?"
    print("[LAUNCH] profile='%s' engine=camoufox" % _pname)
    print("[LAUNCH] user_data_dir=%s" % kwargs.get("user_data_dir"))
    # Log kwargs (redact sensitive).
    safe_kwargs = {k: v for k, v in kwargs.items()
                   if k not in ("proxy", "fingerprint")}
    if kwargs.get("fingerprint"):
        safe_kwargs["fingerprint"] = "<pinned>"
    if kwargs.get("proxy"):
        safe_kwargs["proxy"] = {"server": kwargs["proxy"].get("server", "?"),
                                "username": "***" if kwargs["proxy"].get("username") else None}
    print("[LAUNCH] kwargs=%s" % json.dumps(safe_kwargs, default=str)[:500])

    # Authenticated SOCKS proxies cannot go to Playwright directly (it
    # rejects socks+auth for every browser): start the local relay and
    # point the browser at the credential-free loopback proxy instead.
    relay = None
    from src.proxy.dns_doh import launch_dns_plan
    from src.proxy.relay import relay_for, relay_needed
    plan = launch_dns_plan(persona)
    print("[DNS] profile '%s': mode=%s provider=%s country=%s "
          "source=%s guaranteed=%s active=%s" % (
              _pname, plan["effective_mode"], plan["provider"],
              plan["country"], plan["country_source"],
              plan["country_guaranteed"], plan["active"]), flush=True)
    for _dns_warning in plan.get("warnings") or []:
        print("[DNS] WARNING profile '%s': %s"
              % (_pname, _dns_warning), flush=True)
    if relay_needed(persona.get("proxy"), plan):
        local_proxy, relay = relay_for(persona["proxy"], dns_plan=plan)
        kwargs.update(_build_proxy_kwargs(local_proxy))
        print("[LAUNCH] proxy relayed via 127.0.0.1:%s" % relay.port)
    # Bounded exit-geo resolution (through the relay when relayed)
    # so locale/timezone/Accept-Language share one source and a
    # GeoIP failure falls back to the stored persona loudly.
    _finalize_geoip_kwargs(persona, kwargs)
    print("[LAUNCH] profile='%s' launch_timeout=%dms geoip=%s "
          "locale=%s timezone=%s"
          % (_pname, kwargs.get("timeout", LAUNCH_TIMEOUT_MS),
             kwargs.get("geoip"), kwargs.get("locale"),
             kwargs.get("timezone_id")), flush=True)
    camoufox = Camoufox(**kwargs)
    try:
        browser = camoufox.__enter__()
    except Exception:
        if relay is not None:
            relay.stop()
        raise
    # F10: capture+record browser identities IMMEDIATELY (before
    # tab restore/health), so a crash anywhere later leaves an
    # orphan-protected lock. Persona may carry _profile_lock.
    _early = type("_Early", (), {})()
    _early.browser = browser
    _early._camoufox = camoufox
    _early._user_data_dir = kwargs["user_data_dir"]
    try:
        from src.profiles.lifecycle import attach_tree_and_record
        _early_tree = attach_tree_and_record(
            _early, persona.get("_profile_lock"))
    except Exception:
        _early_tree = None
    # Log process details.
    try:
        proc = browser.process if hasattr(browser, "process") else None
        if proc:
            print("[LAUNCH] pid=%s" % proc.pid)
            print("[LAUNCH] exe=%s" % (proc.args[0] if proc.args else "unknown"))
        else:
            print("[LAUNCH] no process attr (browser is context, not browser)")
    except Exception as e:
        print("[LAUNCH] proc_info_failed: %s" % e)
    # NOTE: Route interceptor for 127.0.0.1 was causing hangs.
    # Using navigation listener instead (see below).
    # Check homepage pref in profile (may point to 127.0.0.1).
    try:
        prefs_path = os.path.join(kwargs.get("user_data_dir", ""), "prefs.js")
        if os.path.isfile(prefs_path):
            with open(prefs_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if "browser.startup.homepage" in line or "127.0.0.1" in line:
                        print("[LAUNCH] prefs.js: %s" % line.strip()[:120])
                        break
    except Exception:
        pass
    # Log all contexts and pages.
    try:
        contexts = browser.contexts if hasattr(browser, "contexts") else []
        print("[LAUNCH] num_contexts=%d" % len(contexts))
        for ci, ctx in enumerate(contexts):
            print("[LAUNCH] context[%d] pages=%d" % (ci, len(ctx.pages)))
    except Exception:
        pass
    try:
        # Reuse existing page if the persistent profile restored tabs
        # (prevents duplicate windows/tabs).
        existing = browser.pages
        print("[LAUNCH] restored_pages=%d" % len(existing))
        for i, p in enumerate(existing):
            try:
                print("[LAUNCH] restored_page[%d] url=%s" % (i, p.url[:100]))
            except Exception:
                pass
        if existing:
            page = existing[0]
            # Surgical fix: if restored page is 127.0.0.1 (dashboard),
            # navigate to blank instead of deleting session data.
            # Preserves user's other tabs.
            try:
                if "127.0.0.1" in (page.url or ""):
                    print("[LAUNCH] restored page was 127.0.0.1, navigating to blank")
                    page.goto("about:blank", timeout=5000)
            except Exception:
                pass
            # Close any extra restored tabs — but first preserve
            # their URLs into tabs.json (Phase 3 / B9: native
            # Firefox session state tabs.json may not contain was
            # destroyed here). Loopback/dashboard tabs are not
            # preserved.
            try:
                from src.browser.tabs import (
                    collect_tab_urls, load_saved_tabs, save_tabs)
                extra_urls = [u for u in collect_tab_urls(existing[1:])
                              if "127.0.0.1" not in u
                              and "localhost" not in u]
                if extra_urls:
                    merged = list(dict.fromkeys(
                        load_saved_tabs(kwargs["user_data_dir"])
                        + extra_urls))
                    save_tabs(kwargs["user_data_dir"], merged)
            except Exception:
                pass
            # Dec 17: keep non-loopback restored pages OPEN. Closing
            # them here and reopening from tabs.json made windows
            # close/reopen by themselves; the tabs helper claims
            # already-open pages by URL instead of duplicating.
            for extra in list(existing[1:]):
                try:
                    eu = extra.url or ""
                    if "127.0.0.1" in eu or "localhost" in eu:
                        print("[LAUNCH] closing restored 127.0.0.1 tab: %s" % eu[:80])
                        extra.close()
                except Exception:
                    pass
        else:
            page = browser.new_page()
            # New page - go to blank (not dashboard URL).
            try:
                page.goto("about:blank", timeout=5000)
            except Exception:
                pass
        # Log final URL.
        try:
            print("[LAUNCH] final_url=%s" % (page.url[:100] if page.url else "unknown"))
        except Exception:
            pass
        # NOTE: Camoufox intentionally disables address bar search
        # (points to 127.0.0.1 for privacy).
    except Exception:
        camoufox.__exit__(None, None, None)
        if relay is not None:
            relay.stop()
        raise
    lp = LaunchedProfile(camoufox, browser, page)
    lp._process_tree = _early_tree
    lp._relay = relay
    lp._proxy_name = (persona.get("proxy") or {}).get("name")
    lp._user_data_dir = kwargs["user_data_dir"]
    # M9: attach/readback failures must not leak browser+relay.
    try:
        from src.proxy.relay import attach_relay_monitor
        attach_relay_monitor(lp)
        lp.identity_health = _finalize_health(
            _identity_health(page, persona, kwargs["user_data_dir"]),
            persona)
    except Exception:
        try:
            lp.close()
        except Exception:
            pass
        raise
    lp.readback = lp.identity_health
    print("[IDENTITY] profile '%s': status=%s drift=%s"
          % (persona.get("name"), lp.identity_health.get("status"),
             list((lp.identity_health.get("drift") or {}).keys())),
          flush=True)
    # Pending cookie_json (create/edit/import) applies on first
    # launch then clears — main launch too, not only shared/sync.
    try:
        from src.cookies.manager import apply_pending_cookie_json
        pending = apply_pending_cookie_json(persona, browser, "camoufox")
        if pending is not None:
            lp.pending_cookie_apply = pending
    except Exception as exc:
        print("[LAUNCH] pending cookie apply failed: %s" % exc)
    # Open the profile's startup URLs, then restore the tabs saved by
    # the previous session's close() (tabs.json). The helper swallows
    # per-URL navigation errors — a dead URL never fails the launch —
    # and with nothing to open it makes no navigation calls at all.
    try:
        from src.browser.tabs import open_startup_and_saved_tabs
        first_page = open_startup_and_saved_tabs(
            browser, page, persona.get("startup_urls"),
            user_data_dir=kwargs["user_data_dir"],
            restore_tabs=persona.get("restore_tabs"))
        if first_page is not None:
            lp._page = first_page
    except Exception as exc:
        print("[LAUNCH] startup tabs failed: %s" % exc)
    if _browser_dead(browser):
        # M10: never return a dead browser as a successful launch.
        try:
            lp.close()
        except Exception:
            pass
        raise RuntimeError(
            "browser died during startup (no live pages); "
            "relay=%s" % (relay.death_state() if relay is not None
                          else "none"))
    return lp


class SharedBrowser:
    """A profile launched on a caller-owned Playwright instance.

    Same ``.page`` / ``.browser`` / ``.close()`` surface as
    :class:`LaunchedProfile`, but :meth:`close` only closes this browser's
    context — the shared Playwright keeps running for the sibling browsers
    and is stopped by whoever entered it. See :func:`launch_profile_on`.
    """

    def __init__(self, browser, page, user_data_dir=None):
        self._browser = browser
        self._page = page
        self._closed = False
        self._relay = None  # LocalProxyRelay, set by launch_profile_on
        self._relay_recorded = False
        self._user_data_dir = user_data_dir

    @property
    def page(self):
        """The Playwright page for this profile."""
        return self._page

    @property
    def browser(self):
        """The underlying launched object (a ``BrowserContext``)."""
        return self._browser

    def close(self):
        """Close this browser context only. Safe to call more than
        once; returns True when teardown completed. Phase 3 / B9:
        snapshots tabs like every other wrapper (sync sessions used
        to lose them); relay stop runs in finally (B10)."""
        if self._closed:
            return True
        from src.proxy.relay import stop_relay_monitor
        stop_relay_monitor(self)
        skip_driver = bool(getattr(
            self, "_skip_driver_teardown", False))
        if not skip_driver:
            try:
                from src.browser.tabs import snapshot_tabs
                snapshot_tabs(self._browser, self._user_data_dir)
            except Exception:
                pass
            # M16: page.close failure alone never wedges close
            # forever; context close decides (Camoufox model).
            try:
                self._page.close()
            except Exception:
                pass
        ok = True
        try:
            if not skip_driver:
                self._browser.close()
        except Exception as exc:
            ok = False
            self._close_error = "%s: %s" % (type(exc).__name__, exc)
        finally:
            if self._relay is not None:
                if not self._relay_recorded:
                    self._relay_recorded = True
                    try:
                        from src.proxy.sticky import record_relay_traffic
                        record_relay_traffic(
                            getattr(self, "_proxy_name", None),
                            self._relay)
                    except Exception:
                        pass
                try:
                    self._relay.stop()
                except Exception:
                    pass
                if ok:
                    self._relay = None
        self._closed = ok
        return ok

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
        return False


def launch_profile_on(playwright, persona: dict, headless: bool = False) -> SharedBrowser:
    """Launch a profile's browser on an already-entered Playwright instance.

    Needed when several browsers must stay open on ONE thread (e.g. the
    sync session): entering a second ``Camoufox()``/``sync_playwright()``
    while the first is still open raises Playwright's "Sync API inside the
    asyncio loop" error, because each enter leaves its event loop running.
    Sharing one Playwright avoids that entirely.

    Args:
        playwright: A ``sync_playwright()`` instance whose ``__enter__``
            was already called on this thread.
        persona: Persona dict (same as :func:`launch_profile`).
        headless: Passed through to camoufox.

    Returns:
        A :class:`SharedBrowser`. Call :meth:`SharedBrowser.close` when
        done; it does NOT stop the shared Playwright.
    """
    from camoufox.sync_api import NewBrowser

    from src.proxy.sticky import resolve_launch_persona
    persona = resolve_launch_persona(persona)
    kwargs = _prepare_launch_kwargs(persona, headless=headless)
    os.makedirs(kwargs["user_data_dir"], exist_ok=True)
    # M12 parity with launch_profile: stale locks + search fix.
    _assert_no_live_profile_browser(kwargs["user_data_dir"])
    _clear_stale_locks(kwargs["user_data_dir"])
    _fix_broken_search_engine(kwargs["user_data_dir"])
    # Same authenticated-SOCKS relay as launch_profile (see there).
    relay = None
    from src.proxy.dns_doh import launch_dns_plan
    from src.proxy.relay import relay_for, relay_needed
    plan = launch_dns_plan(persona)
    if relay_needed(persona.get("proxy"), plan):
        local_proxy, relay = relay_for(persona["proxy"], dns_plan=plan)
        kwargs.update(_build_proxy_kwargs(local_proxy))
    _finalize_geoip_kwargs(persona, kwargs)
    print("[LAUNCH] profile='%s' launch_timeout=%dms geoip=%s "
          "locale=%s timezone=%s"
          % (persona.get("name", "?"),
             kwargs.get("timeout", LAUNCH_TIMEOUT_MS),
             kwargs.get("geoip"), kwargs.get("locale"),
             kwargs.get("timezone_id")), flush=True)
    try:
        browser = NewBrowser(playwright, **kwargs)
    except Exception:
        if relay is not None:
            relay.stop()
        raise
    _early = type("_Early", (), {})()
    _early.browser = browser
    _early._user_data_dir = kwargs["user_data_dir"]
    try:
        from src.profiles.lifecycle import attach_tree_and_record
        _early_tree = attach_tree_and_record(
            _early, persona.get("_profile_lock"))
    except Exception:
        _early_tree = None
    try:
        existing = browser.pages
        if existing:
            page = existing[0]
            try:
                if "127.0.0.1" in (page.url or ""):
                    page.goto("about:blank", timeout=5000)
            except Exception:
                pass
            try:
                from src.browser.tabs import (
                    collect_tab_urls, load_saved_tabs, save_tabs)
                extra_urls = [u for u in collect_tab_urls(existing[1:])
                              if "127.0.0.1" not in u
                              and "localhost" not in u]
                if extra_urls:
                    save_tabs(kwargs["user_data_dir"], list(
                        dict.fromkeys(
                            load_saved_tabs(kwargs["user_data_dir"])
                            + extra_urls)))
            except Exception:
                pass
            # Keep non-loopback restored pages (see main launch).
            for extra in list(existing[1:]):
                try:
                    eu = extra.url or ""
                    if "127.0.0.1" in eu or "localhost" in eu:
                        extra.close()
                except Exception:
                    pass
        else:
            page = browser.new_page()
    except Exception:
        try:
            browser.close()
        except Exception:
            pass
        if relay is not None:
            relay.stop()
        raise
    shared = SharedBrowser(browser, page,
                           user_data_dir=kwargs["user_data_dir"])
    shared._process_tree = _early_tree
    shared._relay = relay
    shared._proxy_name = (persona.get("proxy") or {}).get("name")
    try:
        from src.proxy.relay import attach_relay_monitor
        attach_relay_monitor(shared)
        shared.identity_health = _finalize_health(
            _identity_health(page, persona, kwargs["user_data_dir"]),
            persona)
    except Exception:
        try:
            shared.close()
        except Exception:
            pass
        raise
    shared.readback = shared.identity_health
    try:
        from src.cookies.manager import apply_pending_cookie_json
        pending = apply_pending_cookie_json(persona, browser, "camoufox")
        if pending is not None:
            shared.pending_cookie_apply = pending
    except Exception:
        pass
    # M12: startup URLs + saved tabs, same as launch_profile
    # (Patchright sync already honored them; Camoufox sync didn't).
    try:
        from src.browser.tabs import open_startup_and_saved_tabs
        first_page = open_startup_and_saved_tabs(
            browser, page, persona.get("startup_urls"),
            user_data_dir=kwargs["user_data_dir"],
            restore_tabs=persona.get("restore_tabs"))
        if first_page is not None:
            shared._page = first_page
    except Exception as exc:
        print("[LAUNCH] startup tabs failed: %s" % exc)
    if _browser_dead(browser):
        try:
            shared.close()
        except Exception:
            pass
        raise RuntimeError("browser died during startup "
                           "(no live pages)")
    return shared
