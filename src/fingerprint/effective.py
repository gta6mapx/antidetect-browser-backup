"""Effective-persona resolution: what the browser will PRESENT.

Phase 2 / A3+A9. The stored persona is never rewritten by a launch;
instead each launch resolves an *effective copy* whose locale /
timezone / geolocation already reflect the mode pills:

* ``language_mode`` / ``timezone_mode`` unset means ``"ip"`` on BOTH
  engines (the GUI pill default; Camoufox already defaulted to ip,
  Patchright kept the stored locale — same profile, different
  language per engine). Edit-save materializing ``"ip"`` is therefore
  no longer a behaviour flip.
* ip mode derives from the exit geo when it was resolved through the
  proxy (Patchright: :func:`resolve_exit_geo`; Camoufox: its own
  geoip at launch), else from the stored timezone's country — the
  timezone geosync aligned with the proxy at assign time.
* ``custom`` keeps stored values verbatim; timezone ``real`` presents
  the host zone (no spoof) and is marked so launchers leave the
  context timezone unset.
* ``location_mode``: ``ip`` -> exit coordinates when resolved,
  ``custom`` -> stored geolocation, ``block`` -> no geolocation and
  permission denied. Unset means ``ip`` (GUI default), but without a
  resolved exit it falls back to the stored geolocation rather than
  fabricating coordinates.
* ``display_lang_mode``: ``based`` (default) -> Intl/display locale
  follows the effective language; ``real`` -> host locale is left
  alone by the injection (``_display_locale=None``); ``custom`` ->
  stored locale. Patchright consumes this via the identity config;
  Camoufox's UI language follows its launch locale (labelled).

The validator gate runs on the effective copy, so a stale stored
locale (uk-UA under a Berlin exit, language_mode=ip) no longer
hard-blocks the exact launch the ip-mode derivation exists to fix:
the pair the gate checks (effective locale vs effective timezone) is
the pair the browser presents.

Internal keys on the copy are underscore-prefixed and never
persisted: ``_stored_locale``, ``_stored_timezone``,
``_effective_country``, ``_geo_source`` (``exit``/``stored``/None),
``_timezone_real``, ``_location_blocked``, ``_display_locale``.
"""

import copy
import logging
import threading
import time

log = logging.getLogger("src.fingerprint.effective")


def normalize_mode(persona, key, default="ip"):
    """Mode pill value normalized; unset/unknown -> ``default``."""
    value = str((persona or {}).get(key) or "").strip().lower()
    return value or default


_WARNED_MODES = set()


def _mode(persona, key, allowed, default="ip"):
    mode = normalize_mode(persona, key, default)
    if mode in allowed:
        return mode
    # Unknown pill values used to silently become ip/based (L4);
    # fail-safe default stands, but say so once per value.
    if (key, mode) not in _WARNED_MODES:
        _WARNED_MODES.add((key, mode))
        log.warning("[MODE] unknown %s=%r; treating as %r",
                    key, mode, default)
    return default


def language_mode(persona):
    return _mode(persona, "language_mode", ("ip", "custom"))


def timezone_mode(persona):
    return _mode(persona, "timezone_mode", ("ip", "custom", "real"))


def location_mode(persona):
    return _mode(persona, "location_mode", ("ip", "custom", "block"))


def _host_timezone():
    """Best-effort IANA name of the host zone, or None."""
    try:
        from datetime import datetime
        tz = datetime.now().astimezone().tzinfo
        key = getattr(tz, "key", None)
        if key:
            return key
    except Exception:
        pass
    return None


def resolve_effective_persona(persona, exit_geo=None):
    """Return the effective copy of ``persona`` (input untouched).

    ``exit_geo`` is an optional resolved-exit dict
    ``{country, timezone, latitude, longitude}`` (see
    :func:`resolve_exit_geo`); when present and the modes say ip,
    it wins over stored values.
    """
    from src.proxy.geosync import (country_from_timezone, suggest_locale,
                                   suggest_timezone)

    # Idempotence (lane3 F1): an already-effective persona re-resolved
    # WITHOUT new exit geo must come back byte-identical. The old code
    # overwrote _stored_* with presented values and nulled the
    # resolved geolocation, so the validator gated a fictional pair
    # the browser never presents. With explicit exit geo, re-resolve
    # from the STORED values recorded on the first pass.
    if isinstance(persona, dict) and "_effective_country" in persona \
            and "_stored_locale" in persona:
        if not exit_geo:
            return copy.deepcopy(persona)
        persona = copy.deepcopy(persona)
        persona["locale"] = persona.get("_stored_locale")
        persona["timezone"] = persona.get("_stored_timezone")
        if "_stored_geolocation" in persona:
            persona["geolocation"] = persona.get("_stored_geolocation")
        if "_stored_languages" in persona:
            if persona.get("_stored_languages") is None:
                persona.pop("languages", None)
            else:
                persona["languages"] = persona["_stored_languages"]
        for key in list(persona):
            if key.startswith("_"):
                del persona[key]

    eff = copy.deepcopy(persona or {})
    eff["_stored_locale"] = eff.get("locale")
    eff["_stored_timezone"] = eff.get("timezone")
    eff["_stored_geolocation"] = copy.deepcopy(eff.get("geolocation"))
    eff["_stored_languages"] = copy.deepcopy(eff.get("languages"))
    eff["_geo_source"] = None
    eff["_timezone_real"] = False
    eff["_location_blocked"] = False
    eff["_location_unverified"] = False

    exit_geo = exit_geo or {}
    exit_country = (str(exit_geo.get("country") or "").strip().upper()
                    or None)
    exit_tz = exit_geo.get("timezone") or (
        suggest_timezone(exit_country) if exit_country else None)
    if exit_country and exit_tz \
            and country_from_timezone(exit_tz) not in (None, exit_country):
        # Geo provider handed back a timezone from another country
        # (exit DE + Europe/Zurich): presenting both splits locale
        # from timezone. Country wins; timezone follows it. A junk
        # country with no known zone loses to the timezone's
        # country instead (en-XX would be an invalid locale).
        suggested = suggest_timezone(exit_country)
        if suggested:
            exit_tz = suggested
        else:
            exit_country = country_from_timezone(exit_tz)

    # --- timezone ---------------------------------------------------
    tz_mode = timezone_mode(eff)
    if tz_mode == "real":
        eff["_timezone_real"] = True
        host_tz = _host_timezone()
        if host_tz:
            eff["timezone"] = host_tz
        # else keep stored for validation/display; launcher leaves
        # the context timezone unset so the host zone presents.
    elif tz_mode == "ip" and exit_tz:
        eff["timezone"] = exit_tz
        eff["_geo_source"] = "exit"
    # custom, or ip without a resolved exit: stored timezone stands
    # (geosync aligned it with the proxy when the proxy was assigned).

    # --- locale -----------------------------------------------------
    lang_mode = language_mode(eff)
    country = None
    if lang_mode == "ip":
        if exit_country:
            country = exit_country
            eff["_geo_source"] = eff["_geo_source"] or "exit"
        elif eff["_timezone_real"]:
            # Host timezone is not the exit (M9): derive from the
            # stored (geosync-aligned) timezone, never the host's.
            country = country_from_timezone(eff.get("_stored_timezone"))
        else:
            country = country_from_timezone(eff.get("timezone"))
        derived = suggest_locale(country) if country else None
        if not derived and country and len(str(country)) == 2 \
                and str(country).isalpha():
            # Unlisted exit country (lane3 F2): present en-<CC> so
            # the locale region matches the exit instead of leaving
            # a stale foreign locale that hard-blocks the launch.
            derived = "en-%s" % str(country).upper()
        if derived:
            eff["locale"] = derived
        else:
            # Derivation impossible (unknown zone): stored locale
            # stands and the gate must warn, never hard-block a
            # profile our own ip mode could not derive for.
            eff["_locale_derivation_failed"] = True
    eff["_effective_country"] = (
        country or country_from_timezone(eff.get("timezone")))

    # Languages list follows the effective locale in ip mode: a stale
    # explicit list contradicting it is dropped from the copy (the
    # stored persona keeps it; custom mode keeps it verbatim).
    # Always materialize the presented list from the single
    # derivation (H3), so no downstream consumer re-derives a
    # different pair. Custom explicit lists survive as fallbacks.
    from src.fingerprint.client_hints import derive_languages
    eff["languages"] = derive_languages(eff)

    # --- geolocation --------------------------------------------------
    loc_mode = location_mode(eff)
    if loc_mode == "block":
        eff["geolocation"] = None
        eff["_location_blocked"] = True
    elif loc_mode == "ip":
        lat, lon = exit_geo.get("latitude"), exit_geo.get("longitude")
        if lat is not None and lon is not None:
            eff["geolocation"] = {"latitude": float(lat),
                                  "longitude": float(lon)}
        else:
            # Unresolved exit: stored coordinates may be another
            # country entirely (M9 fail-open). Present no fix
            # rather than a contradicting one; flag it honestly.
            eff["geolocation"] = None
            eff["_location_unverified"] = True
    # custom: stored geolocation verbatim.

    # --- display language ---------------------------------------------
    disp = normalize_mode(eff, "display_lang_mode", "based")
    if disp == "real":
        eff["_display_locale"] = None
    elif disp == "custom":
        eff["_display_locale"] = (eff.get("display_locale")
                                  or eff["_stored_locale"]
                                  or eff.get("locale"))
    else:  # based on language
        eff["_display_locale"] = eff.get("locale")
    return eff


# ---------------------------------------------------------------------------
# Exit-geo resolution (Patchright ip modes; Camoufox uses its geoip)
# ---------------------------------------------------------------------------

_CACHE_TTL_S = 300
_FAILURE_CACHE_TTL_S = 60  # failures retry sooner (M9)
_cache = {}
_cache_lock = threading.Lock()


def _geo_from_check(persona):
    """Resolve exit geo through the persona proxy, or None."""
    from src.proxy.geo_check import check_profile_geo
    result = check_profile_geo(persona)
    if not result.get("country"):
        log.warning("[GEO] profile=%r exit geo unresolved: %s",
                    persona.get("name"),
                    "; ".join(result.get("warnings") or [])
                    or result.get("status"))
        return None
    return {
        "country": result.get("country"),
        "timezone": result.get("geo_timezone")
        or result.get("expected_timezone"),
        "latitude": result.get("latitude"),
        "longitude": result.get("longitude"),
        "exit_ip": result.get("exit_ip"),
    }


_REAL_IP_TIMEOUT_S = 8.0


def _geo_from_real_ip():
    """Resolve geo of this machine's own exit (no-proxy ip mode).

    Bounded: camoufox ``public_ip`` tries 6 URLs x 5s, so an
    unbounded call on the launch path could stall ~30s on a dead
    network. The lookup runs in a daemon thread; a timeout
    returns None and the caller falls back to stored-tz
    derivation (logged there), never to a silent host identity.
    """
    try:
        from camoufox.ip import public_ip
        from src.proxy.geoip import lookup
        box = {}

        def _lookup():
            try:
                box["ip"] = public_ip()
            except Exception as exc:  # surfaced below
                box["error"] = exc

        worker = threading.Thread(target=_lookup, daemon=True,
                                  name="real-ip-geo")
        worker.start()
        worker.join(timeout=_REAL_IP_TIMEOUT_S)
        if worker.is_alive():
            log.warning("[GEO] real-IP lookup timed out after %.0fs; "
                        "falling back to stored timezone derivation",
                        _REAL_IP_TIMEOUT_S)
            return None
        if "error" in box:
            raise box["error"]
        ip = box.get("ip")
        geo = lookup(ip) if ip else None
    except Exception as exc:
        log.warning("[GEO] real-IP geo lookup failed: %s", exc)
        return None
    if not geo or not geo.get("country_code"):
        return None
    return {
        "country": geo.get("country_code"),
        "timezone": geo.get("timezone"),
        "latitude": geo.get("latitude"),
        "longitude": geo.get("longitude"),
        "exit_ip": ip,
    }


_LAST_KNOWN_TTL_S = 7 * 24 * 3600


def _exit_geo_key(persona):
    persona = persona or {}
    proxy = persona.get("proxy") or {}
    import hashlib
    cred = hashlib.sha256(("%s\0%s" % (proxy.get("username") or "",
                                       proxy.get("password") or "")
                           ).encode()).hexdigest()[:16]
    return (persona.get("name"), proxy.get("host"), proxy.get("port"),
            proxy.get("type"), cred)


def _last_known_path():
    from src import paths as _paths
    import os
    return os.path.join(_paths.data_dir(), "exit-geo-cache.json")


def _last_known_id(persona):
    import hashlib
    return hashlib.sha256(
        repr(_exit_geo_key(persona)).encode()).hexdigest()


def remember_exit_geo(persona, geo):
    """Persist last-known exit geo per profile+proxy (Dec 17).

    A slow proxy can make the launch-time lookup time out; the
    fallback must then be the last VERIFIED exit (e.g. DE/Berlin),
    never a stale stored persona from another country (en-IE/
    Dublin on a Frankfurt exit). Only country/timezone/coords/
    exit_ip are stored — never credentials (key is a hash).
    """
    if not geo or not geo.get("country"):
        return
    try:
        import json
        import os
        path = _last_known_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        data = {}
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh) or {}
        except Exception:
            data = {}
        data[_last_known_id(persona)] = {
            "at": time.time(),
            "geo": {k: geo.get(k) for k in
                    ("country", "timezone", "latitude",
                     "longitude", "exit_ip")}}
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        os.replace(tmp, path)
    except Exception as exc:
        log.warning("[GEO] last-known exit geo save failed: %s", exc)


def last_known_exit_geo(persona):
    """Last verified exit geo for this profile+proxy, or None."""
    try:
        import json
        with open(_last_known_path(), encoding="utf-8") as fh:
            data = json.load(fh) or {}
        entry = data.get(_last_known_id(persona)) or {}
        geo = entry.get("geo") or {}
        if geo.get("country") and \
                time.time() - float(entry.get("at") or 0) \
                < _LAST_KNOWN_TTL_S:
            return dict(geo)
    except Exception:
        pass
    return None


def resolve_exit_geo(persona, checker=None):
    """Best-effort exit geo for ip modes; None when unresolvable.

    Only called when a mode actually needs the exit (language /
    timezone / location = ip). Results (including failures) are
    cached 5 minutes per profile+proxy so repeat launches do not
    re-probe; a failure falls back to stored-tz derivation in
    :func:`resolve_effective_persona` and is logged loudly — the
    launch proceeds, but never silently presents stale geo as
    verified. ``checker`` is injectable for tests.
    """
    persona = persona or {}
    proxy = persona.get("proxy") or {}
    key = _exit_geo_key(persona)
    now = time.time()
    with _cache_lock:
        hit = _cache.get(key)
        if hit:
            ttl = _CACHE_TTL_S if hit[1] else _FAILURE_CACHE_TTL_S
            if now - hit[0] < ttl:
                return hit[1]
    try:
        if checker is not None:
            geo = checker(persona)
        elif proxy.get("host"):
            geo = _geo_from_check(persona)
        else:
            geo = _geo_from_real_ip()
    except Exception as exc:  # resolution must never break a launch
        log.warning("[GEO] profile=%r exit geo resolution raised: %s",
                    persona.get("name"), exc)
        geo = None
    if geo and geo.get("country"):
        remember_exit_geo(persona, geo)
    elif proxy.get("host"):
        # Lookup failed/timed out (slow proxy): last VERIFIED exit
        # beats a stale stored persona from another country.
        known = last_known_exit_geo(persona)
        if known:
            log.warning(
                "[GEO] profile=%r exit lookup failed; using "
                "last-known exit geo %s/%s",
                persona.get("name"), known.get("country"),
                known.get("timezone"))
            geo = known
    with _cache_lock:
        _cache[key] = (now, geo)
    return geo


def is_effective_persona(persona):
    """True when ``persona`` already went through resolution."""
    return isinstance(persona, dict) \
        and "_effective_country" in persona \
        and "_stored_locale" in persona


def needs_exit_geo(persona):
    """True when any ip mode would consume a resolved exit."""
    return (language_mode(persona) == "ip"
            or timezone_mode(persona) == "ip"
            or location_mode(persona) == "ip")
