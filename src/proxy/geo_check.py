"""Geo cross-check: proxy exit country vs persona timezone/locale.

GeoSync derives timezone/locale from the exit IP at persona-build
time, but nothing re-checks later: a proxy whose exit moved country
(or was swapped) then contradicts the persona on every site. This
module resolves the *actual* exit IP through the proxy
(``ProxyManager.check_endpoint`` — the same protocol check the proxy
page uses), looks the exit up in the local GeoIP database, and
cross-checks country against the persona's timezone and locale.

Verdicts: ``ok`` / ``warn`` (locale region differs, or geo data
unavailable) / ``fail`` (timezone country contradicts exit country —
the strong signal). The launch gate is opt-in: only when the operator
sets the ``geo_refuse_launch`` preference (or
``ANTIDETECT_GEO_REFUSE_LAUNCH=1``) does a ``fail`` verdict refuse a
launch; by default it is warn-only (reported via check_profile_ip,
never blocking, and no network check runs on ordinary launches).

Proxy credentials are used to authenticate the check and are never
returned or logged.
"""

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import os
import threading
import time

from src.proxy.geosync import country_from_timezone, suggest_locale, \
    suggest_timezone

#: Preference key (dashboard settings) enabling refuse-on-mismatch.
REFUSE_SETTING = "geo_refuse_launch"
REFUSE_ENV = "ANTIDETECT_GEO_REFUSE_LAUNCH"

_CACHE_TTL_S = 300
#: M13: an "ok" verdict is cached only briefly — a proxy that dies
#: right after checking must not pass the gate for 5 minutes.
_CACHE_OK_TTL_S = 60
#: M13: the cache is bounded (oldest evicted).
_CACHE_MAX = 128
_cache: dict = {}
_cache_lock = threading.Lock()


def refuse_launch_enabled(manager=None) -> bool:
    """True when the operator opted into refuse-launch-on-geo-mismatch."""
    if os.environ.get(REFUSE_ENV, "").strip().lower() in ("1", "true", "yes"):
        return True
    if manager is not None:
        try:
            value = manager.get_setting(REFUSE_SETTING, "")
        except Exception:
            value = ""
        return str(value).strip().lower() in ("1", "true", "yes", "on")
    return False


def assess_geo(persona: dict, exit_ip, geo) -> dict:
    """Pure cross-check of persona tz/locale vs exit geo.

    ``geo`` is a ``src.proxy.geoip.lookup`` dict (or None). Returns
    ``{status, exit_ip, country, timezone, locale, expected_timezone,
    expected_locale, warnings}``.
    """
    persona = persona or {}
    tz = persona.get("timezone") or None
    locale = persona.get("locale") or None
    country = (geo or {}).get("country_code") or None
    if country:
        country = str(country).upper()
    result = {
        "status": "ok",
        "exit_ip": exit_ip or None,
        "country": country,
        "city": (geo or {}).get("city"),
        "timezone": tz,
        "locale": locale,
        "expected_timezone": suggest_timezone(country) if country else None,
        "expected_locale": suggest_locale(country) if country else None,
        # Phase 2: the exit's own zone/coords, so ip-mode launch
        # resolution can derive timezone+geolocation from the exit
        # itself (multi-zone countries: GeoIP zone beats the
        # country-primary table).
        "geo_timezone": (geo or {}).get("timezone"),
        "latitude": (geo or {}).get("latitude"),
        "longitude": (geo or {}).get("longitude"),
        "warnings": [],
    }
    if not exit_ip:
        result["status"] = "warn"
        result["warnings"].append(
            "proxy exit IP could not be resolved; geo not verified")
        return result
    if not country:
        result["status"] = "warn"
        result["warnings"].append(
            "no GeoIP data for exit IP %s; country not verified" % exit_ip)
        return result
    # Timezone country is the strong signal: a Berlin persona exiting
    # in the US contradicts itself on every site.
    tz_country = country_from_timezone(tz) if tz else None
    geo_tz = (geo or {}).get("timezone")
    if tz_country and tz_country != country:
        result["status"] = "fail"
        result["warnings"].append(
            "persona timezone %s (%s) contradicts proxy exit country %s"
            % (tz, tz_country, country))
    elif geo_tz and tz and geo_tz != tz and not tz_country:
        # Timezone not in our compact table: compare against GeoIP's
        # zone for the exit IP directly (warn — multi-zone countries).
        result["status"] = "warn"
        result["warnings"].append(
            "persona timezone %s differs from exit-IP timezone %s (%s)"
            % (tz, geo_tz, country))
    # LOW-16: no timezone AND no locale = unverified identity;
    # it used to pass as "ok".
    if not tz and not locale:
        if result["status"] == "ok":
            result["status"] = "warn"
        result["warnings"].append(
            "persona has no timezone or locale; identity not "
            "verified against exit country %s" % country)
    # Locale region is softer (expats keep their language): warn only.
    if locale:
        from src.proxy.dns_doh import locale_region
        region = locale_region(locale)
        if region and region != country:
            if result["status"] == "ok":
                result["status"] = "warn"
            result["warnings"].append(
                "persona locale %s region differs from exit country %s"
                % (locale, country))
    return result


def _online_geo_lookup(ip):
    """Country/timezone for a KNOWN exit IP via ip-api (Dec 20).

    The local GeoLite2 DB may be missing/stale on the user's PC
    (``no GeoIP data for exit IP``) while the exit IP itself was
    resolved through the proxy fine. Querying that exit IP
    explicitly (the service geosync used before) beats presenting
    a stale stored persona from another country. Bounded 6s;
    returns a geoip.lookup-shaped dict or None. Only the exit IP
    is sent — never credentials, never visited hostnames.
    """
    try:
        import json
        import urllib.request
        url = ("http://ip-api.com/json/%s?fields=status,"
               "countryCode,country,city,timezone,lat,lon" % ip)
        with urllib.request.urlopen(url, timeout=6) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        if data.get("status") != "success" \
                or not data.get("countryCode"):
            return None
        return {"country_code": data["countryCode"],
                "country": data.get("country"),
                "city": data.get("city"),
                "timezone": data.get("timezone"),
                "latitude": data.get("lat"),
                "longitude": data.get("lon")}
    except Exception:
        return None


def check_profile_geo(persona: dict, proxy_checker=None,
                      geo_lookup=None, online_lookup=None) -> dict:
    """Resolve the profile proxy's exit IP and cross-check geo.

    ``proxy_checker(proxy_dict) -> {ok, exit_ip, latency_ms, error}``
    and ``geo_lookup(ip) -> dict|None`` are injectable for tests; the
    defaults use ProxyManager.check_endpoint + the local GeoIP DB,
    with an online lookup of the known exit IP when the local DB
    has no country for it. Never returns proxy credentials.
    """
    persona = persona or {}
    proxy = persona.get("proxy")
    if not proxy or not proxy.get("host"):
        return {"status": "no_proxy", "exit_ip": None, "country": None,
                "timezone": persona.get("timezone"),
                "locale": persona.get("locale"),
                "warnings": ["profile has no proxy; exit geo is the "
                             "machine's own connection"]}
    if proxy_checker is None:
        def proxy_checker(p):
            from src.proxy.manager import ProxyManager
            from src.proxy.relay import proxy_auth_string
            auth = proxy_auth_string(p)
            # Launch-path bound (Dec 16): exit-geo verification
            # must not hold a launch hostage on a slow/dead proxy.
            return ProxyManager().check_endpoint(
                p["host"], int(p["port"]),
                (p.get("type") or "http").lower(), timeout=6, auth=auth)
    if geo_lookup is None:
        from src.proxy.geoip import lookup as geo_lookup
    try:
        check = proxy_checker(proxy) or {}
    except Exception as exc:  # checker contract is never-raise; belt+braces
        check = {"ok": False, "exit_ip": None, "error": str(exc)[:200]}
    exit_ip = check.get("exit_ip")
    geo = None
    if exit_ip:
        try:
            geo = geo_lookup(exit_ip)
        except Exception:
            geo = None
        if not (geo or {}).get("country_code"):
            # Local DB missing/stale (Dec 20): online lookup of the
            # already-resolved exit IP, never the machine's IP.
            try:
                online = (online_lookup or _online_geo_lookup)(
                    exit_ip)
            except Exception:
                online = None
            if (online or {}).get("country_code"):
                geo = online
    result = assess_geo(persona, exit_ip, geo)
    if check.get("ok") and exit_ip and result.get("country"):
        # Seed last-known cache on ANY successful resolution so a
        # later slow/failed lookup falls back to this verified
        # exit, not a stale stored persona.
        try:
            from src.fingerprint.effective import remember_exit_geo
            remember_exit_geo(persona, {
                "country": result["country"],
                "timezone": result.get("geo_timezone")
                or result.get("expected_timezone"),
                "latitude": result.get("latitude"),
                "longitude": result.get("longitude"),
                "exit_ip": exit_ip})
        except Exception:
            pass
    result["proxy_ok"] = bool(check.get("ok"))
    # Verified = exit resolved through the proxy AND country known.
    result["verified"] = bool(
        check.get("ok") and exit_ip and result.get("country"))
    result["latency_ms"] = check.get("latency_ms")
    if check.get("error"):
        result["proxy_error"] = str(check["error"])[:200]
    # Shaped proxy identity only — never username/password.
    result["proxy"] = {"type": proxy.get("type"),
                       "host": proxy.get("host"),
                       "port": proxy.get("port")}
    return result


def launch_geo_gate(persona: dict, manager=None, checker=None):
    """Opt-in refuse-launch gate.

    Returns ``(allowed, result_or_None)``. When the operator has not
    opted in, returns ``(True, None)`` immediately — no network check
    runs on ordinary launches (warn-only default; the verdict is
    available on demand via check_profile_ip). When opted in, a
    ``fail`` verdict refuses, and so do dead/unverifiable proxies
    (Phase 3 / B7 — refuse mode must not pass what it cannot
    verify); a verified soft ``warn`` (locale region) and
    ``no_proxy`` pass. Verdicts are cached per
    profile+proxy-identity (incl. type + credential hash) for
    5 minutes.
    """
    if not refuse_launch_enabled(manager):
        return True, None
    persona = persona or {}
    proxy = persona.get("proxy") or {}
    # Phase 3 / B7: cache identity includes proxy type + credential
    # identity (hashed — never the raw password): rotating
    # credentials or changing type on the same host:port is a
    # different exit and must not reuse a verdict.
    import hashlib
    cred_id = hashlib.sha256(
        ("%s\x1f%s" % (proxy.get("username") or "",
                        proxy.get("password") or ""))
        .encode("utf-8")).hexdigest()[:16]
    key = (persona.get("name"), proxy.get("host"), proxy.get("port"),
           (proxy.get("type") or "http").lower(), cred_id,
           persona.get("timezone"), persona.get("locale"))
    now = time.time()

    def _allowed(result):
        # Refuse mode refuses proven mismatch AND dead/unverifiable
        # proxies (Phase 3 / B7). A verified soft warn (locale
        # region only) still passes; no_proxy passes (nothing to
        # verify — the operator chose direct).
        if result.get("status") == "fail":
            return False
        if result.get("status") == "no_proxy":
            return True
        if result.get("status") == "ok":
            return True
        return bool(result.get("verified"))

    with _cache_lock:
        hit = _cache.get(key)
        if hit:
            ttl = (_CACHE_OK_TTL_S if hit[1].get("status") == "ok"
                   else _CACHE_TTL_S)
            if now - hit[0] < ttl:
                result = hit[1]
                return _allowed(result), result
            _cache.pop(key, None)
    result = (checker or check_profile_geo)(persona)
    if result.get("status") in ("ok", "fail") or result.get("verified"):
        with _cache_lock:
            # Evict expired first, then oldest, to stay bounded.
            expired = [k for k, (ts, _r) in _cache.items()
                       if now - ts >= _CACHE_TTL_S]
            for k in expired:
                _cache.pop(k, None)
            while len(_cache) >= _CACHE_MAX:
                oldest = min(_cache, key=lambda k: _cache[k][0])
                _cache.pop(oldest, None)
            _cache[key] = (now, result)
    return _allowed(result), result
