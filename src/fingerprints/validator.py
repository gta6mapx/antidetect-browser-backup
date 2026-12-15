"""Consistency checks for anti-detect browser personas.

Every check validates that the fields of a generated persona are mutually
consistent (OS token in UA matches the declared OS, WebGL vendor matches the
OS, timezone matches locale region, and so on). This module is pure logic:
no I/O, no network, stdlib only (``re`` and ``zoneinfo``), except for check
``ua_matches_installed_browser``, which lazily queries
:func:`src.browser.launcher.installed_firefox_version` (itself I/O-free
apart from reading the local browser dir) and never fails when the browser
is not installed.

Engine dispatch: :func:`validate` routes on ``profile['engine']`` —
the full 27 Firefox checks (:class:`ConsistencyValidator`) for camoufox
profiles (the default), and a Chromium-appropriate subset
(:class:`ChromiumConsistencyValidator`) for patchright profiles. The
Chromium checks assert a Chrome UA (never a ``HeadlessChrome`` token)
whose major matches the installed Patchright Chromium, platform↔OS
consistency, and the generic automation-tell expectations. Phase 2 /
A5: they also check the spoofed fields for *impossible* values
(deviceMemory above Chrome's cap of 8, non-ANGLE WebGL strings real
Chrome never reports, mac resolutions on Windows) — warn-tier, so an
existing persona still launches but the dashboard/log say why it
looks wrong. (The old "patchright does not spoof WebGL/fonts" note
was stale since the round-2 identity injection.)

Validation runs on the EFFECTIVE persona (mode pills resolved, see
:mod:`src.fingerprint.effective`): an ip-mode profile whose stored
locale is stale but whose presented locale derives from the exit
timezone is coherent and must not hard-block (Phase 2 / A3).
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional
from zoneinfo import available_timezones

# Mapping of common IANA timezones to their ISO-3166-1 alpha-2 country code,
# plus a coarse lat/lon bounding box (min_lat, max_lat, min_lon, max_lon)
# used for geolocation plausibility. Boxes are deliberately rough.
_TIMEZONE_COUNTRIES: Dict[str, tuple[str, tuple[float, float, float, float]]] = {
    "America/New_York": ("US", (24.0, 50.0, -126.0, -66.0)),
    "America/Chicago": ("US", (24.0, 50.0, -126.0, -66.0)),
    "America/Denver": ("US", (24.0, 50.0, -126.0, -66.0)),
    "America/Los_Angeles": ("US", (24.0, 50.0, -126.0, -66.0)),
    "America/Anchorage": ("US", (24.0, 72.0, -126.0, -66.0)),
    "America/Toronto": ("CA", (42.0, 72.0, -142.0, -52.0)),
    "America/Vancouver": ("CA", (42.0, 72.0, -142.0, -52.0)),
    "America/Mexico_City": ("MX", (14.0, 33.0, -118.0, -86.0)),
    "America/Sao_Paulo": ("BR", (-34.0, 6.0, -74.0, -34.0)),
    "Europe/London": ("GB", (49.0, 59.0, -6.0, 2.0)),
    "Europe/Paris": ("FR", (41.0, 52.0, -6.0, 10.0)),
    "Europe/Berlin": ("DE", (47.0, 55.0, 6.0, 15.0)),
    "Europe/Madrid": ("ES", (35.0, 44.0, -10.0, 5.0)),
    "Europe/Rome": ("IT", (35.0, 48.0, 6.0, 19.0)),
    "Europe/Amsterdam": ("NL", (50.0, 54.0, 3.0, 8.0)),
    "Europe/Stockholm": ("SE", (55.0, 70.0, 11.0, 25.0)),
    "Europe/Dublin": ("IE", (51.0, 56.0, -11.0, -5.0)),
    "Europe/Zurich": ("CH", (45.0, 48.0, 6.0, 11.0)),
    "Europe/Vienna": ("AT", (46.0, 49.0, 9.0, 18.0)),
    "Asia/Dubai": ("AE", (22.0, 27.0, 51.0, 57.0)),
    "Asia/Singapore": ("SG", (1.0, 2.0, 103.0, 105.0)),
    "Asia/Tokyo": ("JP", (30.0, 46.0, 129.0, 146.0)),
    "Asia/Kolkata": ("IN", (8.0, 36.0, 68.0, 98.0)),
    "Australia/Sydney": ("AU", (-40.0, -10.0, 113.0, 154.0)),
    "Australia/Melbourne": ("AU", (-40.0, -10.0, 113.0, 154.0)),
    "Pacific/Auckland": ("NZ", (-48.0, -34.0, 166.0, 179.0)),
}

_UA_OS_TOKENS: Dict[str, str] = {
    "windows": "Windows NT",
    "macos": "Macintosh",
    "linux": "Linux",
}

_PLATFORM_FOR_OS: Dict[str, str] = {
    "windows": "Win32",
    "macos": "MacIntel",
    "linux": "Linux x86_64",
}

_WINDOWS_ONLY_FONTS = frozenset({
    "Calibri", "Segoe UI", "Agency FB", "Cambria", "Candara", "Consolas",
    "Constantia", "Corbel", "Segoe UI Light", "Segoe UI Semibold",
})

_APPLE_ONLY_FONTS = frozenset({
    "Helvetica", "Geneva", "San Francisco", "SF Pro", "SF Pro Text",
    "New York", "Menlo", "Lucida Grande", "Apple Chancery",
})

_COMMON_RESOLUTIONS = frozenset({
    (1920, 1080), (1366, 768), (1536, 864), (1440, 900), (2560, 1440),
    (1280, 720), (1600, 900), (1920, 1200), (3440, 1440), (1280, 800),
    (1512, 982), (1728, 1117), (2560, 1600), (3840, 2160), (1024, 768),
})

_VALID_DEVICE_MEMORY = frozenset({0.25, 0.5, 1, 2, 4, 8, 16, 32, 64})
#: Real Chrome caps navigator.deviceMemory at 8 (spec buckets top
#: out there); 16/32 is a value no Chrome can produce (A5).
_CHROME_DEVICE_MEMORY_MAX = 8
#: Resolutions that only ship on Apple laptops.
_MAC_ONLY_RESOLUTIONS = frozenset({(1512, 982), (1728, 1117)})
_VALID_COLOR_DEPTHS = frozenset({24, 30})
_VALID_PROXY_TYPES = frozenset({"http", "https", "socks5", "socks4"})
_VALID_OS_VALUES = frozenset({"windows", "macos", "linux"})

_LOCALE_RE = re.compile(r"^[a-z]{2}-[A-Z]{2}$")

#: Real ISO-639-1 language codes seen in browser locales (subset
#: broad enough for personas; zz/qq/xx-style fakes fail).
_KNOWN_LOCALE_LANGS = frozenset(
    "aa ab ae af ak am an ar as av ay az ba be bg bh bi bm bn bo br bs "
    "ca ce ch co cr cs cu cv cy da de dv dz ee el en eo es et eu fa ff "
    "fi fj fo fr fy ga gd gl gn gu gv ha he hi ho hr ht hu hy ia id ie "
    "ig ii ik io is it iu ja jv ka kg ki kj kk kl km kn ko kr ks ku kv "
    "kw ky la lb lg li ln lo lt lu lv mg mh mi mk ml mn mr ms mt my na "
    "nb nd ne ng nl nn no nr nv ny oc oj om or os pa pi pl ps pt qu rm "
    "rn ro ru rw sa sc sd se sg si sk sl sm sn so sq sr ss st su sv sw "
    "ta te tg th ti tk tl tn to tr ts tt ty ug uk ur uz ve vi vo wa wo "
    "xh yi yo za zh zu fil".split())
_KNOWN_COUNTRIES = frozenset(
    "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG "
    "BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI "
    "CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH "
    "ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ "
    "GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT "
    "JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS "
    "LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU "
    "MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG "
    "PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG "
    "SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK "
    "TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU "
    "WF WS YE YT ZA ZM ZW".split())
#: Country centres for the geolocation fallback box (generous).
_COUNTRY_CENTRES = {
    "DE": (51.1, 10.4), "CH": (46.8, 8.2), "AT": (47.6, 14.1),
    "PK": (30.4, 69.3), "IN": (21.1, 78.4), "US": (39.8, -98.6),
    "GB": (54.0, -2.5), "FR": (46.6, 2.5), "NL": (52.2, 5.3),
    "UA": (48.4, 31.2), "PL": (51.9, 19.1), "ES": (40.2, -3.6),
    "IT": (42.8, 12.8), "SE": (62.0, 15.0), "NO": (64.5, 11.5),
    "DK": (56.3, 9.5), "FI": (63.2, 25.9), "BE": (50.5, 4.5),
    "IE": (53.4, -8.2), "PT": (39.6, -8.0), "CZ": (49.8, 15.5),
    "HU": (47.2, 19.5), "RO": (45.9, 25.0), "GR": (39.1, 21.8),
    "TR": (39.0, 35.2), "AE": (24.2, 54.4), "SG": (1.35, 103.8),
    "JP": (36.2, 138.3), "KR": (36.4, 127.9), "AU": (-25.3, 133.8),
    "NZ": (-41.8, 172.8), "CA": (56.1, -106.3), "MX": (23.9, -102.6),
    "BR": (-14.2, -51.9), "AR": (-38.4, -63.6), "ZA": (-30.6, 22.9),
    "EG": (26.8, 30.8), "NG": (9.6, 7.5), "KE": (0.5, 37.9),
    "ID": (-2.2, 118.0), "TH": (15.9, 101.0), "VN": (14.1, 108.3),
    "PH": (12.9, 121.8), "MY": (4.2, 101.9), "HK": (22.3, 114.2),
    "TW": (23.7, 121.0), "CN": (35.0, 105.0), "RU": (61.5, 105.3),
}
_FIREFOX_RE = re.compile(r"Firefox/(\d+)")
_CHROME_RE = re.compile(r"Chrome/(\d+)")

#: Single engine-normalization table (lane3 F24): every dispatch
#: site (validator, repair, launch) must agree on aliases.
_ENGINE_ALIASES = {
    "camoufox": "camoufox", "firefox": "camoufox",
    "patchright": "patchright", "chromium": "patchright",
    "chrome": "patchright",
}


def normalize_engine(engine) -> str:
    """Canonical engine name; '' for missing, None-ish unknown kept
    lowercased so callers can reject it instead of guessing."""
    value = str(engine or "").strip().lower()
    return _ENGINE_ALIASES.get(value, value)


_VERSION_CACHE: Dict[str, Any] = {}
_TIMEZONES_CACHE = None


def _available_timezones():
    """available_timezones() walks the tzdb on every call (~0.3s);
    cache it for the process (M14)."""
    global _TIMEZONES_CACHE
    if _TIMEZONES_CACHE is None:
        _TIMEZONES_CACHE = frozenset(available_timezones())
    return _TIMEZONES_CACHE


def _installed_version(kind: str):
    """Installed binary version, cached 60s per resolver (M14).

    Validation spawned ``chromium --version`` per persona; bulk
    validation paid a subprocess each. Keyed by resolver identity
    so monkeypatching in tests still takes effect.
    """
    import sys
    import time
    module = sys.modules.get(
        "src.browser.launcher" if kind == "firefox"
        else "src.engines.patchright_engine")
    if module is not None:
        fn = getattr(module, "installed_firefox_version"
                     if kind == "firefox"
                     else "installed_chromium_version")
    elif kind == "firefox":
        from src.browser.launcher import installed_firefox_version as fn
    else:
        from src.engines.patchright_engine import (
            installed_chromium_version as fn)
    hit = _VERSION_CACHE.get(kind)
    now = time.monotonic()
    if hit and hit[0] is fn and now - hit[1] < 60:
        return hit[2]
    result = fn()
    _VERSION_CACHE[kind] = (fn, now, result)
    return result


def _result(name: str, passed: bool, detail: str) -> Dict[str, Any]:
    """Build the canonical per-check result dict."""
    return {"check": name, "passed": passed, "detail": detail}


class ConsistencyValidator:
    """Runs a fixed set of consistency checks against a persona dict.

    ``validate`` never raises on bad persona data: every check is wrapped
    in try/except and a failing check yields ``passed=False`` with an
    explanatory detail string.
    """

    def _get(self, persona: Dict[str, Any], key: str) -> Any:
        """Fetch a persona field, returning None instead of raising."""
        if not isinstance(persona, dict):
            return None
        return persona.get(key)

    # -- individual checks ------------------------------------------------

    def check_ua_os_token(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """UA must contain the OS token for persona['os'] and not the others'."""
        name = "ua_os_token"
        os_name = self._get(persona, "os")
        ua = self._get(persona, "user_agent") or ""
        if os_name not in _UA_OS_TOKENS:
            return _result(name, False, f"unknown os value: {os_name!r}")
        expected = _UA_OS_TOKENS[os_name]
        if expected not in ua:
            return _result(name, False, f"UA missing OS token {expected!r} for os={os_name!r}")
        wrong = [tok for other, tok in _UA_OS_TOKENS.items() if other != os_name and tok in ua]
        if wrong:
            return _result(name, False, f"UA contains other OS tokens: {wrong}")
        return _result(name, True, f"UA contains {expected!r}, no conflicting OS tokens")

    def check_ua_firefox_sane(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """UA must contain Firefox/<major> with major >= 100 (Camoufox)."""
        name = "ua_firefox_sane"
        ua = self._get(persona, "user_agent") or ""
        m = _FIREFOX_RE.search(ua)
        if not m:
            return _result(name, False, "UA does not contain a Firefox/<version> token")
        major = int(m.group(1))
        if major < 100:
            return _result(name, False, f"Firefox major version {major} < 100")
        rv = re.search(r"rv:(\d+)\.0", ua)
        if rv and int(rv.group(1)) != major:
            return _result(name, False,
                           f"rv:{rv.group(1)}.0 != Firefox/{major}")
        return _result(name, True, f"Firefox major version {major} is sane")

    def check_platform_matches_os(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """navigator.platform must match the declared OS."""
        name = "platform_matches_os"
        os_name = self._get(persona, "os")
        platform = self._get(persona, "platform")
        if os_name not in _PLATFORM_FOR_OS:
            return _result(name, False, f"unknown os value: {os_name!r}")
        expected = _PLATFORM_FOR_OS[os_name]
        if platform == expected:
            return _result(name, True, f"platform {platform!r} matches os={os_name!r}")
        return _result(name, False, f"platform {platform!r} != expected {expected!r} for os={os_name!r}")

    def check_webgl_vendor_matches_os(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """WebGL vendor string must be plausible for the declared OS."""
        name = "webgl_vendor_matches_os"
        os_name = self._get(persona, "os")
        vendor = self._get(persona, "webgl_vendor") or ""
        renderer = self._get(persona, "webgl_renderer") or ""
        if os_name == "macos":
            ok = "Apple" in vendor
            detail = "vendor contains 'Apple'" if ok else f"macOS vendor should contain 'Apple', got {vendor!r}"
        elif os_name == "windows":
            gpu_ok = any(tok in vendor for tok in ("NVIDIA", "Intel", "AMD", "Qualcomm"))
            angle_ok = vendor == "Google Inc." and "ANGLE" in renderer
            ok = gpu_ok or angle_ok
            detail = (f"vendor {vendor!r} plausible for windows"
                      if ok else f"windows vendor {vendor!r} not Google Inc./NVIDIA/Intel/AMD/Qualcomm")
        elif os_name == "linux":
            ok = any(tok in vendor for tok in ("Mesa", "Intel", "AMD", "NVIDIA", "X.Org"))
            detail = (f"vendor {vendor!r} plausible for linux"
                      if ok else f"linux vendor {vendor!r} not Mesa/Intel/AMD/NVIDIA/X.Org")
        else:
            ok = False
            detail = f"unknown os value: {os_name!r}"
        if ok:
            match = self.check_webgl_vendor_renderer_match(persona)
            if not match["passed"]:
                return _result(name, False, match["detail"])
        return _result(name, ok, detail)

    def check_webgl_renderer_os_consistent(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """Renderer backend must be consistent with the OS."""
        name = "webgl_renderer_os_consistent"
        os_name = self._get(persona, "os")
        renderer = self._get(persona, "webgl_renderer") or ""
        if "Direct3D" in renderer and os_name != "windows":
            return _result(name, False, f"'Direct3D' renderer only valid on windows, got os={os_name!r}")
        if "Apple GPU" in renderer and os_name != "macos":
            return _result(name, False, f"'Apple GPU' renderer only valid on macos, got os={os_name!r}")
        if os_name == "macos" and "NVIDIA" in renderer:
            # No NVIDIA GPU has shipped in a Mac since 2013 / no
            # drivers since Mojave (M3: mac+RTX passed every check).
            return _result(name, False,
                           f"NVIDIA renderer impossible on macos: {renderer!r}")
        if os_name == "macos" and "Adreno" in renderer:
            return _result(name, False,
                           f"Adreno renderer impossible on macos: {renderer!r}")
        engine = str(persona.get("engine") or getattr(self, "engine", "")
                     or "").lower()
        if "ANGLE" in renderer and os_name == "macos" \
                and engine not in ("patchright", "chromium", "chrome"):
            # Firefox/macOS reports "Apple M*"; Chrome/macOS reports
            # ANGLE Metal — only the former contradicts ANGLE.
            return _result(name, False, f"ANGLE renderer not expected on os={os_name!r}")
        return _result(name, True, f"renderer {renderer!r} consistent with os={os_name!r}")

    def check_fonts_os_sane(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """Font list must be OS-typical and free of cross-OS markers.

        M3: one marker used to pass a list full of the other OS's
        fonts, and Linux accepted anything.
        """
        name = "fonts_os_sane"
        fonts = self._get(persona, "fonts")
        os_name = self._get(persona, "os")
        if not isinstance(fonts, list) or not fonts:
            return _result(name, False, "font list is empty or missing")
        font_set = set(fonts)
        if os_name == "windows":
            cross = font_set & _APPLE_ONLY_FONTS
            if cross:
                return _result(name, False,
                               f"Apple-only fonts on windows: {sorted(cross)}")
            hit = font_set & _WINDOWS_ONLY_FONTS
            if hit:
                return _result(name, True, f"windows-only font present: {sorted(hit)[0]!r}")
            return _result(name, False, "no Windows-only font (e.g. Calibri, Segoe UI) in list")
        if os_name == "macos":
            cross = font_set & _WINDOWS_ONLY_FONTS
            if cross:
                return _result(name, False,
                               f"Windows-only fonts on macos: {sorted(cross)}")
            hit = font_set & _APPLE_ONLY_FONTS
            if hit:
                return _result(name, True, f"Apple font present: {sorted(hit)[0]!r}")
            return _result(name, False, "no Apple font (e.g. Helvetica, Geneva) in list")
        if os_name == "linux":
            cross = font_set & {"Segoe UI", "Calibri", "San Francisco",
                                "SF Pro", "Geneva"}
            if cross:
                return _result(name, False,
                               f"cross-OS marker fonts on linux: {sorted(cross)}")
            linux_markers = {"DejaVu Sans", "Liberation Sans",
                             "Noto Sans", "Ubuntu", "Cantarell",
                             "FreeSans", "Droid Sans", "Roboto"}
            if not (font_set & linux_markers):
                return _result(name, False,
                               "no Linux-typical font (DejaVu/Liberation/"
                               "Noto/Ubuntu) in list")
            return _result(name, True, f"{len(fonts)} fonts listed for linux")
        return _result(name, False, f"unknown os value: {os_name!r}")

    def check_timezone_valid(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """Timezone must be a real IANA zone name."""
        name = "timezone_valid"
        tz = self._get(persona, "timezone")
        if isinstance(tz, str) and tz in _available_timezones():
            return _result(name, True, f"{tz!r} is a valid IANA timezone")
        return _result(name, False, f"{tz!r} is not a valid IANA timezone")

    def check_locale_format(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """Locale must be a real xx-XX locale (M3: zz-ZZ passed)."""
        name = "locale_format"
        locale = self._get(persona, "locale") or ""
        if not _LOCALE_RE.match(locale):
            return _result(name, False, f"locale {locale!r} does not match xx-XX format")
        lang, country = locale.split("-")
        if lang not in _KNOWN_LOCALE_LANGS:
            return _result(name, False,
                           f"locale language {lang!r} is not a real "
                           f"ISO language")
        if country not in _KNOWN_COUNTRIES:
            return _result(name, False,
                           f"locale country {country!r} is not a real "
                           f"ISO country")
        languages = self.check_languages_coherent(persona)
        if not languages["passed"]:
            return _result(name, False, languages["detail"])
        return _result(name, True, f"locale {locale!r} format OK")

    def check_timezone_locale_region(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """Country from locale should match country mapped from timezone.

        Runs on the effective persona (validate() resolves modes), so
        ip-mode derivation is what is checked, not a stale stored
        locale. Country lookup uses the full tzdb table (A9), not
        just the bounding-box subset.
        """
        name = "timezone_locale_region"
        tz = self._get(persona, "timezone")
        locale = self._get(persona, "locale") or ""
        try:
            from src.proxy.geosync import country_from_timezone
            country = country_from_timezone(tz)
        except Exception:
            country = None
        if not country:
            return _result(name, True, f"timezone {tz!r} not in mapping table, skipped")
        parts = locale.split("-")
        locale_country = parts[1] if len(parts) == 2 else ""
        if locale_country == country:
            return _result(name, True, f"locale country {locale_country} matches timezone country {country}")
        return _result(name, False, f"locale country {locale_country!r} != timezone country {country!r}")

    def check_geolocation_timezone_plausible(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """Geolocation must fall inside the coarse box for the timezone country."""
        name = "geolocation_timezone_plausible"
        geo = self._get(persona, "geolocation")
        if geo is None:
            return _result(name, True, "no geolocation set")
        tz = self._get(persona, "timezone")
        if tz not in _TIMEZONE_COUNTRIES:
            # Fallback (M3): country from the full tzdb table +
            # generous centre box, instead of skipping entirely
            # (Berlin coords under Asia/Karachi passed geo).
            try:
                from src.proxy.geosync import country_from_timezone
                country = country_from_timezone(tz)
            except Exception:
                country = None
            centre = _COUNTRY_CENTRES.get(country or "")
            if centre is None:
                return _result(name, True,
                               f"timezone {tz!r} country unknown, skipped")
            lat = geo.get("latitude") if isinstance(geo, dict) else None
            lon = geo.get("longitude") if isinstance(geo, dict) else None
            if isinstance(lat, bool) or isinstance(lon, bool) \
                    or not isinstance(lat, (int, float)) \
                    or not isinstance(lon, (int, float)):
                return _result(name, False,
                               f"geolocation missing numeric "
                               f"latitude/longitude: {geo!r}")
            if abs(lat - centre[0]) <= 14 and abs(lon - centre[1]) <= 20:
                return _result(name, True,
                               f"({lat}, {lon}) plausible for {country}")
            return _result(name, False,
                           f"({lat}, {lon}) implausible for timezone "
                           f"country {country}")
        country, (min_lat, max_lat, min_lon, max_lon) = _TIMEZONE_COUNTRIES[tz]
        lat = geo.get("latitude") if isinstance(geo, dict) else None
        lon = geo.get("longitude") if isinstance(geo, dict) else None
        if isinstance(lat, bool) or isinstance(lon, bool) or not isinstance(lat, (int, float)) or not isinstance(lon, (int, float)):
            return _result(name, False, f"geolocation missing numeric latitude/longitude: {geo!r}")
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            return _result(name, False, f"({lat}, {lon}) outside valid lat/lon range")
        if min_lat <= lat <= max_lat and min_lon <= lon <= max_lon:
            return _result(name, True, f"({lat}, {lon}) inside {country} bounding box")
        return _result(name, False, f"({lat}, {lon}) outside {country} bounding box")

    def check_viewport_within_screen(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """Viewport must fit inside the screen and be positive."""
        name = "viewport_within_screen"
        vp = self._get(persona, "viewport") or {}
        sc = self._get(persona, "screen") or {}
        vw, vh = vp.get("width"), vp.get("height")
        sw, sh = sc.get("width"), sc.get("height")
        for label, v in (("viewport.width", vw), ("viewport.height", vh),
                         ("screen.width", sw), ("screen.height", sh)):
            if not isinstance(v, (int, float)) or v <= 0:
                return _result(name, False, f"{label} must be a positive number, got {v!r}")
        if vw <= sw and vh <= sh:
            return _result(name, True, f"viewport {int(vw)}x{int(vh)} fits screen {int(sw)}x{int(sh)}")
        return _result(name, False, f"viewport {int(vw)}x{int(vh)} exceeds screen {int(sw)}x{int(sh)}")

    def check_viewport_aspect_sane(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """Viewport aspect ratio should be in [1.2, 2.2]."""
        name = "viewport_aspect_sane"
        vp = self._get(persona, "viewport") or {}
        w, h = vp.get("width"), vp.get("height")
        if not isinstance(w, (int, float)) or not isinstance(h, (int, float)) or h <= 0:
            return _result(name, False, f"bad viewport dimensions: width={w!r}, height={h!r}")
        ratio = w / h
        if 1.2 <= ratio <= 2.2:
            return _result(name, True, f"aspect ratio {ratio:.2f} in [1.2, 2.2]")
        return _result(name, False, f"aspect ratio {ratio:.2f} outside [1.2, 2.2]")

    def check_screen_resolution_common(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """Screen resolution must be one of the common desktop resolutions."""
        name = "screen_resolution_common"
        sc = self._get(persona, "screen") or {}
        w, h = sc.get("width"), sc.get("height")
        if (w, h) in _COMMON_RESOLUTIONS:
            dpr = self.check_device_pixel_ratio_sane(persona)
            if not dpr["passed"]:
                return _result(name, False, dpr["detail"])
            return _result(name, True, f"screen {w}x{h} is a common resolution")
        return _result(name, False, f"screen {w}x{h} not in common-resolution list")

    def check_hardware_concurrency_sane(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """hardwareConcurrency int; 2..32 pass, 33..64 warn, else fail."""
        name = "hardware_concurrency_sane"
        hc = self._get(persona, "hardware_concurrency")
        if isinstance(hc, bool) or not isinstance(hc, int):
            return _result(name, False, f"hardware_concurrency must be int, got {hc!r}")
        if 2 <= hc <= 32:
            coherent = self.check_hardware_gpu_coherent(persona)
            if not coherent["passed"]:
                return _result(name, False, coherent["detail"])
            return _result(name, True, f"hardware_concurrency={hc} in 2..32")
        if 33 <= hc <= 64:
            return _result(name, False,
                           f"hardware_concurrency={hc} is workstation-class; "
                           f"statistically rare for a desktop persona")
        return _result(name, False, f"hardware_concurrency={hc} outside 2..64")

    def check_device_memory_sane(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """deviceMemory must be a real bucket; Chrome caps at 8 (A5)."""
        name = "device_memory_sane"
        dm = self._get(persona, "device_memory")
        if isinstance(dm, bool) or not isinstance(dm, (int, float)):
            return _result(name, False, f"device_memory must be numeric, got {dm!r}")
        if float(dm) not in _VALID_DEVICE_MEMORY:
            return _result(name, False, f"device_memory={dm} not in {sorted(_VALID_DEVICE_MEMORY)}")
        engine = str(persona.get("engine") or getattr(self, "engine", "")
                     or "").lower()
        if engine in ("patchright", "chromium", "chrome") \
                and float(dm) > _CHROME_DEVICE_MEMORY_MAX:
            return _result(
                name, False,
                f"device_memory={dm} impossible on Chrome "
                f"(navigator.deviceMemory caps at 8); injection "
                f"presents 8, regenerate or edit to <=8")
        return _result(name, True, f"device_memory={dm} is a valid bucket")

    def check_touch_points_desktop_zero(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """Desktop-only product: maxTouchPoints must be 0."""
        name = "touch_points_desktop_zero"
        tp = self._get(persona, "touch_points")
        if tp == 0:
            return _result(name, True, "touch_points=0 (desktop)")
        return _result(name, False, f"touch_points={tp!r} != 0 for a desktop persona")

    def check_color_depth_valid(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """colorDepth must be 24 or 30."""
        name = "color_depth_valid"
        cd = self._get(persona, "color_depth")
        if cd in _VALID_COLOR_DEPTHS:
            return _result(name, True, f"color_depth={cd} valid")
        return _result(name, False, f"color_depth={cd!r} not in {sorted(_VALID_COLOR_DEPTHS)}")

    def check_canvas_seed_present(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """canvas_seed must be a non-empty string."""
        name = "canvas_seed_present"
        seed = self._get(persona, "canvas_seed")
        if isinstance(seed, str) and seed:
            return _result(name, True, "canvas_seed present")
        return _result(name, False, f"canvas_seed must be a non-empty string, got {seed!r}")

    def check_proxy_shape_valid(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """Proxy dict (if set) must have host, port 1..65535, and a valid type."""
        name = "proxy_shape_valid"
        proxy = self._get(persona, "proxy")
        if proxy is None:
            return _result(name, True, "direct connection (no proxy)")
        if not isinstance(proxy, dict):
            return _result(name, False, f"proxy must be a dict or None, got {type(proxy).__name__}")
        host = proxy.get("host")
        if not isinstance(host, str) or not host:
            return _result(name, False, f"proxy host must be a non-empty string, got {host!r}")
        port = proxy.get("port")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            return _result(name, False, f"proxy port must be int in 1..65535, got {port!r}")
        ptype = proxy.get("type")
        if ptype not in _VALID_PROXY_TYPES:
            return _result(name, False, f"proxy type {ptype!r} not in {sorted(_VALID_PROXY_TYPES)}")
        return _result(name, True, f"proxy {ptype}://{host}:{port} shape valid")

    def check_proxy_webrtc_managed(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """WebRTC mode must not leak around the proxy (M3/M6).

        Was a tautology that always passed with a false detail.
        ``real`` behind a proxy exposes the non-proxy IP; the
        forward/replace pills apply proxy-only/blocked policy
        (nothing is forwarded or replaced -- see webrtc.py).
        """
        name = "proxy_webrtc_managed"
        proxy = self._get(persona, "proxy")
        mode = str(persona.get("webrtc_mode") or "proxy").strip().lower()
        if mode not in ("forward", "replace", "real", "disabled",
                        "proxy"):
            return _result(name, False,
                           f"unknown webrtc_mode {mode!r}")
        if proxy is not None and mode == "real":
            return _result(name, False,
                           "webrtc_mode=real behind a proxy leaks the "
                           "non-proxy public IP via ICE")
        if proxy is not None:
            return _result(name, True,
                           f"webrtc_mode={mode} behind proxy: ICE "
                           f"confined to proxy path / blocked")
        return _result(name, True,
                       f"no proxy, webrtc_mode={mode} direct policy")

    def check_name_present(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """Persona name must be a non-empty string."""
        name = "name_present"
        pname = self._get(persona, "name")
        if isinstance(pname, str) and pname:
            return _result(name, True, f"name {pname!r} present")
        return _result(name, False, f"name must be a non-empty string, got {pname!r}")

    def check_os_value_valid(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """os must be one of windows/macos/linux."""
        name = "os_value_valid"
        os_name = self._get(persona, "os")
        if os_name in _VALID_OS_VALUES:
            return _result(name, True, f"os={os_name!r} valid")
        return _result(name, False, f"os {os_name!r} not in {sorted(_VALID_OS_VALUES)}")

    def check_ua_matches_installed_browser(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """Persona UA major must match the installed Camoufox browser major.

        Passes with a note (never fails) when the browser binary is not
        installed or its version cannot be determined — an unknown version
        is not an inconsistency.
        """
        name = "ua_matches_installed_browser"
        try:
            installed = _installed_version("firefox")
        except Exception as exc:  # noqa: BLE001 - version lookup must not fail validation
            return _result(name, True, f"version lookup failed ({exc}); skipped")
        if installed is None:
            return _result(name, True, "browser binary not installed; version match skipped")
        installed_major, installed_full = installed
        ua = self._get(persona, "user_agent") or ""
        m = _FIREFOX_RE.search(ua)
        if not m:
            return _result(name, False, "UA has no Firefox/<version> token to compare")
        ua_major = int(m.group(1))
        if ua_major == installed_major:
            return _result(name, True,
                            f"UA Firefox/{ua_major} matches installed browser {installed_full}")
        return _result(name, False,
                        f"UA Firefox/{ua_major} != installed browser {installed_full} "
                        f"(major {installed_major})")

    # -- Chromium (patchright engine) checks --------------------------------

    def check_ua_chrome_sane(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """UA must be a Chrome UA with major >= 100 and no HeadlessChrome token.

        The ``HeadlessChrome`` token is the default headless UA leak our
        launcher always overrides; a persona carrying it would launch
        detectably.
        """
        name = "ua_chrome_sane"
        ua = self._get(persona, "user_agent") or ""
        if "HeadlessChrome" in ua:
            return _result(name, False,
                            "UA contains the 'HeadlessChrome' headless leak token")
        m = _CHROME_RE.search(ua)
        if not m:
            return _result(name, False,
                            "UA does not contain a Chrome/<version> token")
        major = int(m.group(1))
        if major < 100:
            return _result(name, False, f"Chrome major version {major} < 100")
        return _result(name, True, f"Chrome major version {major} is sane")

    def check_ua_matches_installed_chromium(
            self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """Persona UA Chrome major must match the installed Patchright Chromium.

        Passes with a note (never fails) when the Chromium binary is not
        installed or its version cannot be determined — an unknown version
        is not an inconsistency. Mirrors ``ua_matches_installed_browser``
        for the Firefox engine.
        """
        name = "ua_matches_installed_chromium"
        try:
            installed = _installed_version("chromium")
        except Exception as exc:  # noqa: BLE001 - version lookup must not fail validation
            return _result(name, True, f"version lookup failed ({exc}); skipped")
        if installed is None:
            return _result(name, True,
                            "chromium binary not installed; version match skipped")
        installed_major, installed_full = installed
        ua = self._get(persona, "user_agent") or ""
        if "HeadlessChrome" in ua:
            return _result(name, False,
                            "UA contains the 'HeadlessChrome' headless leak token")
        m = _CHROME_RE.search(ua)
        if not m:
            return _result(name, False, "UA has no Chrome/<version> token to compare")
        ua_major = int(m.group(1))
        if ua_major == installed_major:
            return _result(name, True,
                            f"UA Chrome/{ua_major} matches installed chromium {installed_full}")
        return _result(name, False,
                        f"UA Chrome/{ua_major} != installed chromium {installed_full} "
                        f"(major {installed_major})")

    def check_webgl_format_coherent(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """WebGL strings must be in the format the engine reports (A5).

        Real Chrome always reports ``ANGLE (<vendor>, <gpu> ...)``
        with vendor ``Google Inc. (<vendor>)`` on every desktop OS.
        Bare Firefox-style strings (``NVIDIA GeForce RTX 4070/PCIe/
        SSE2``, vendor ``NVIDIA``) under a Chrome UA are impossible.
        Firefox personas conversely should not carry the Chrome
        ``Google Inc. (X)`` vendor form. Empty renderer warns: the
        injection seed-draws one, so presented != stored.
        """
        name = "webgl_format_coherent"
        vendor = self._get(persona, "webgl_vendor") or ""
        renderer = self._get(persona, "webgl_renderer") or ""
        engine = str(persona.get("engine") or getattr(self, "engine", "")
                     or "").lower()
        if not renderer:
            return _result(name, False,
                           "webgl_renderer empty; presented GPU is a "
                           "seed-drawn substitute, not the stored value")
        if engine in ("patchright", "chromium", "chrome"):
            if not renderer.startswith("ANGLE ("):
                return _result(name, False,
                               f"Chrome renderer must be ANGLE-format, "
                               f"got {renderer!r}")
            if vendor in ("", "Google Inc."):
                # spoofer._webgl_vendor repairs this to
                # "Google Inc. (<angle vendor>)" at injection.
                return _result(name, True,
                               "Chrome ANGLE renderer; vendor repaired "
                               "to Google Inc. (<vendor>) at injection")
            if not (vendor.startswith("Google Inc. (")
                    and vendor.endswith(")")):
                return _result(name, False,
                               f"Chrome WebGL vendor must be "
                               f"'Google Inc. (<gpu vendor>)', got {vendor!r}")
            return _result(name, True, "Chrome ANGLE WebGL format coherent")
        if vendor.startswith("Google Inc. ("):
            return _result(name, False,
                           f"Firefox WebGL vendor is not the Chrome "
                           f"'Google Inc. (X)' form, got {vendor!r}")
        return _result(name, True, "Firefox WebGL format coherent")

    def check_screen_os_coherent(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """Mac-laptop resolutions on a Windows persona are a tell (A5)."""
        name = "screen_os_coherent"
        sc = self._get(persona, "screen") or {}
        res = (sc.get("width"), sc.get("height"))
        os_name = self._get(persona, "os")
        if os_name in ("windows", "linux") and res in _MAC_ONLY_RESOLUTIONS:
            return _result(name, False,
                           f"screen {res[0]}x{res[1]} is an Apple-laptop "
                           f"resolution on a {os_name} persona")
        if os_name == "macos" and res in ((1536, 864), (1600, 900),
                                          (1366, 768)):
            return _result(name, False,
                           f"screen {res[0]}x{res[1]} is a Windows "
                           f"scaled resolution on a macos persona")
        return _result(name, True, f"screen {res} plausible for os={os_name!r}")

    def check_color_depth_os_coherent(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """colorDepth 30 is a macOS/retina value; Windows Chrome is 24."""
        name = "color_depth_os_coherent"
        cd = self._get(persona, "color_depth")
        os_name = self._get(persona, "os")
        if cd == 30 and os_name in ("windows", "linux"):
            return _result(name, False,
                           f"color_depth=30 unusual on {os_name} "
                           f"(desktop Chrome/Firefox report 24)")
        # Warn-tier home for the reduced-UA check (ua_chrome_sane
        # is hard-tier; a full-build UA must warn, not block).
        reduced = self.check_ua_reduced_form(persona)
        if not reduced["passed"]:
            return _result(name, False, reduced["detail"])
        return _result(name, True, f"color_depth={cd} plausible for os={os_name!r}")

    def check_engine_known(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """Engine must be a known value (lane3 F24).

        Unknown engines used to silently dispatch to the Firefox
        check set, so a bogus engine + Firefox UA passed the gate
        while repair/launch treated it differently. Missing engine
        is the legacy Camoufox default and passes.
        """
        name = "engine_known"
        engine = str(persona.get("engine") or "").strip().lower()
        if not engine or engine in _ENGINE_ALIASES:
            return _result(name, True,
                           f"engine {engine or 'camoufox (default)'!r} known")
        return _result(name, False,
                       f"unknown engine {engine!r}; expected camoufox "
                       f"or patchright")

    def check_webdriver_false(self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """Automation tell ``navigator.webdriver`` must be false.

        Generic across engines: both camoufox and patchright hide this
        tell at launch. The persona dict carries no webdriver field, so a
        missing/False value passes; an explicit True fails.
        """
        name = "webdriver_false"
        value = self._get(persona, "webdriver")
        if value is None or value is False:
            return _result(name, True,
                            "navigator.webdriver hidden by the engine (no opt-out in persona)")
        return _result(name, False,
                        f"persona declares webdriver={value!r}; engine must hide it")


    def check_webgl_vendor_renderer_match(
            self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """Vendor token must match the renderer GPU (M3)."""
        name = "webgl_vendor_renderer_match"
        vendor = self._get(persona, "webgl_vendor") or ""
        renderer = self._get(persona, "webgl_renderer") or ""
        if not renderer:
            return _result(name, True, "no renderer to match")
        tokens = ("NVIDIA", "Intel", "AMD", "Qualcomm", "Apple",
                  "Mesa")
        renderer_token = next(
            (t for t in tokens if t in renderer), None)
        if renderer_token is None:
            return _result(name, True,
                           f"renderer {renderer!r} has no vendor token")
        if renderer_token == "Mesa":
            ok = any(t in vendor for t in ("Mesa", "Intel", "AMD",
                                           "Google Inc.", "X.Org"))
        elif renderer_token in ("Intel", "AMD") and vendor in (
                "Mesa", "X.Org"):
            ok = True  # Mesa/X.Org vendor forms on Linux
        else:
            ok = renderer_token in vendor or vendor in (
                "", "Google Inc.")
        if ok:
            return _result(name, True,
                           f"vendor {vendor!r} matches renderer "
                           f"{renderer_token}")
        return _result(name, False,
                       f"vendor {vendor!r} contradicts renderer "
                       f"GPU {renderer_token} ({renderer!r})")

    def check_languages_coherent(
            self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """Explicit languages list must start at the locale (M3/H3)."""
        name = "languages_coherent"
        languages = self._get(persona, "languages")
        if not languages:
            return _result(name, True,
                           "no explicit languages; derived from locale")
        if not isinstance(languages, list):
            return _result(name, False, "languages must be a list")
        locale = self._get(persona, "locale") or ""
        if languages[0] != locale:
            return _result(name, False,
                           f"languages[0]={languages[0]!r} != "
                           f"locale {locale!r} (presented language "
                           f"would contradict Intl)")
        if len(set(languages)) != len(languages):
            return _result(name, False, "languages contains duplicates")
        bad = [x for x in languages
               if not re.match(r"^[a-z]{2,3}(-[A-Z]{2})?$", str(x))]
        if bad:
            return _result(name, False,
                           f"malformed language entries: {bad}")
        return _result(name, True, f"languages {languages} coherent")

    def check_device_pixel_ratio_sane(
            self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """DPR, when set, must be a real desktop scaling factor."""
        name = "device_pixel_ratio_sane"
        dpr = self._get(persona, "device_pixel_ratio")
        if dpr is None:
            return _result(name, True, "DPR derived from screen/OS")
        if isinstance(dpr, bool) or not isinstance(dpr, (int, float)):
            return _result(name, False, f"DPR must be numeric, got {dpr!r}")
        if float(dpr) in (1, 1.25, 1.5, 1.75, 2, 2.25, 2.5, 3):
            return _result(name, True, f"DPR {dpr} plausible")
        return _result(name, False,
                       f"DPR {dpr} is not a desktop scaling factor")

    def check_hardware_gpu_coherent(
            self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """Cores/memory/screen must be possible with the GPU (M2/M3)."""
        name = "hardware_gpu_coherent"
        renderer = self._get(persona, "webgl_renderer") or ""
        cores = self._get(persona, "hardware_concurrency")
        memory = self._get(persona, "device_memory")
        screen = self._get(persona, "screen") or {}
        os_name = self._get(persona, "os")
        problems = []
        if "Adreno" in renderer and cores != 12:
            problems.append(f"Adreno X1 ships with 12 cores, got {cores}")
        if "Apple M" in renderer and isinstance(cores, int):
            if "Max" in renderer and cores < 12:
                problems.append(f"{renderer} with {cores} cores")
            elif "Pro" in renderer and cores not in (10, 12):
                problems.append(f"{renderer} with {cores} cores")
            elif "Pro" not in renderer and "Max" not in renderer \
                    and cores not in (8, 10):
                problems.append(f"{renderer} with {cores} cores")
        if os_name == "macos" and isinstance(memory, (int, float)) \
                and memory < 8:
            problems.append(f"macos deviceMemory {memory} < 8")
        igpu = any(t in renderer for t in
                   ("UHD Graphics", "Iris", "Radeon(TM)", "llvmpipe"))
        if igpu and (screen.get("width"), screen.get("height")) \
                == (3840, 2160):
            problems.append("4K screen on integrated GPU")
        if problems:
            return _result(name, False, "; ".join(problems))
        return _result(name, True, "hardware/GPU/screen coherent")

    def check_ua_reduced_form(
            self, persona: Dict[str, Any]) -> Dict[str, Any]:
        """Chrome UA must be reduced Chrome/<major>.0.0.0 (M2)."""
        name = "ua_reduced_form"
        ua = self._get(persona, "user_agent") or ""
        m = re.search(r"Chrome/(\d+)\.(\d+)\.(\d+)\.(\d+)", ua)
        if not m:
            return _result(name, True, "no full Chrome version in UA")
        if m.group(2) == "0" and m.group(3) == "0" and m.group(4) == "0":
            return _result(name, True, "Chrome UA reduced form")
        return _result(name, False,
                       f"Chrome UA carries full build "
                       f"{m.group(0)}; real Chrome UA is reduced "
                       f"Chrome/{m.group(1)}.0.0.0")

    # -- runner ------------------------------------------------------------

    def _run_checks(self, persona: Dict[str, Any],
                    check_names: List[str]) -> List[Dict[str, Any]]:
        """Run ``check_names`` against ``persona``.

        Every check is wrapped in try/except: a check that raises is
        reported as ``passed=False`` with the exception in the detail, so
        one bad check can never crash the whole run.
        """
        results: List[Dict[str, Any]] = []
        for name in check_names:
            method = getattr(self, "check_" + name)
            try:
                result = method(persona)
            except Exception as exc:  # noqa: BLE001 - defensive catch is the point
                result = _result(name, False, f"check raised {type(exc).__name__}: {exc}")
            results.append(result)
        return results

    def validate(self, persona: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Run all consistency checks against ``persona``.

        Returns a list of ``{'check': str, 'passed': bool, 'detail': str}``
        dicts, one per check in ``CHECK_NAMES`` order. A check that raises is
        caught and reported as ``passed=False`` with the exception in the
        detail, so one bad check can never crash the whole run.
        """
        return self._run_checks(persona, CHECK_NAMES)


#: Ordered list of all check names run by :meth:`ConsistencyValidator.validate`.
CHECK_NAMES: List[str] = [
    "ua_os_token",
    "ua_firefox_sane",
    "platform_matches_os",
    "webgl_vendor_matches_os",
    "webgl_renderer_os_consistent",
    "fonts_os_sane",
    "timezone_valid",
    "locale_format",
    "timezone_locale_region",
    "geolocation_timezone_plausible",
    "viewport_within_screen",
    "viewport_aspect_sane",
    "screen_resolution_common",
    "hardware_concurrency_sane",
    "device_memory_sane",
    "touch_points_desktop_zero",
    "color_depth_valid",
    "canvas_seed_present",
    "proxy_shape_valid",
    "proxy_webrtc_managed",
    "name_present",
    "os_value_valid",
    "ua_matches_installed_browser",
    "webgl_format_coherent",
    "screen_os_coherent",
    "color_depth_os_coherent",
    "engine_known",
]


#: Ordered list of check names run for patchright (Chromium) profiles.
#: Inherits the generic coherence checks from :class:`ConsistencyValidator`
#: and replaces the Firefox-specific UA checks with Chromium ones.
#: Phase 2 / A5: WebGL/fonts/coherence checks are included (warn
#: tier) — the identity injection DOES present WebGL, and impossible
#: values must warn instead of passing silently.
CHROMIUM_CHECK_NAMES: List[str] = [
    "ua_os_token",
    "ua_chrome_sane",
    "platform_matches_os",
    "timezone_valid",
    "locale_format",
    "timezone_locale_region",
    "geolocation_timezone_plausible",
    "viewport_within_screen",
    "viewport_aspect_sane",
    "screen_resolution_common",
    "hardware_concurrency_sane",
    "device_memory_sane",
    "touch_points_desktop_zero",
    "color_depth_valid",
    "canvas_seed_present",
    "proxy_shape_valid",
    "proxy_webrtc_managed",
    "name_present",
    "os_value_valid",
    "ua_matches_installed_chromium",
    "webdriver_false",
    "webgl_vendor_matches_os",
    "webgl_renderer_os_consistent",
    "webgl_format_coherent",
    "fonts_os_sane",
    "screen_os_coherent",
    "color_depth_os_coherent",
    "engine_known",
]


class ChromiumConsistencyValidator(ConsistencyValidator):
    engine = "patchright"
    """Consistency checks for patchright (Chromium) personas.

    Reuses every generic check from :class:`ConsistencyValidator`; only the
    UA-family checks differ (Chrome instead of Firefox). ``validate``
    runs ``CHROMIUM_CHECK_NAMES`` instead of ``CHECK_NAMES``.
    """

    def validate(self, persona: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Run the Chromium check set against ``persona``.

        Returns a list of ``{'check': str, 'passed': bool, 'detail': str}``
        dicts, one per check in ``CHROMIUM_CHECK_NAMES`` order.
        """
        return self._run_checks(persona, CHROMIUM_CHECK_NAMES)


def validate(profile: Dict[str, Any],
             exit_geo: Optional[Dict[str, Any]] = None
             ) -> List[Dict[str, Any]]:
    """Validate a profile persona, dispatching on ``profile['engine']``.

    Gates the PRESENTED identity (lane3 F1): an already-effective
    persona is validated as-is, never re-resolved without its exit
    geo; a raw persona is resolved once, with ``exit_geo`` when the
    caller resolved the exit. Unknown engines fail the hard
    ``engine_known`` check instead of silently dispatching Firefox.

    Never raises on bad persona data: per-check failures are caught by
    the validators themselves.
    """
    engine = ""
    if isinstance(profile, dict):
        engine = normalize_engine(profile.get("engine"))
    try:
        from src.fingerprint.effective import (
            is_effective_persona, resolve_effective_persona)
        if exit_geo or not is_effective_persona(profile):
            profile = resolve_effective_persona(profile, exit_geo)
    except Exception:
        pass
    if engine == "patchright":
        return ChromiumConsistencyValidator().validate(profile)
    validator = ConsistencyValidator()
    validator.engine = engine or "camoufox"
    return validator.validate(profile)


# ---------------------------------------------------------------------------
# Two-tier launch gate (improvement plan item #9)
# ---------------------------------------------------------------------------

#: Checks whose failure is an identity CONTRADICTION: launching would
#: present a self-inconsistent device, so the launch is hard-blocked
#: (UA<->OS, timezone<->locale, viewport>screen, plus structural
#: name/os/proxy-shape sanity).
#: UA *version* vs installed binary is deliberately warn-tier: an
#: imported profile (AdsPower UA) that worked for months must not
#: become unlaunchable because the local binary moved on — injection
#: presents the stored UA coherently; the warning names the fix
#: (Edit -> shuffle UA). Family/OS contradictions stay hard.
HARD_CHECKS = frozenset({
    "name_present",
    "os_value_valid",
    "ua_os_token",
    "ua_firefox_sane",
    "ua_chrome_sane",
    "platform_matches_os",
    "timezone_valid",
    "timezone_locale_region",
    "viewport_within_screen",
    "proxy_shape_valid",
    "engine_known",
    "locale_format",
})

#: Per-check fix guidance appended to the block message so the user
#: knows exactly what to change in Edit.
_CHECK_FIX_HINTS = {
    "ua_os_token": "Edit -> General: OS pill and User-Agent must "
                   "name the same OS (shuffle the UA after switching)",
    "ua_firefox_sane": "Edit -> General: User-Agent must be a "
                       "Firefox UA for the Camoufox engine",
    "ua_chrome_sane": "Edit -> General: User-Agent must be a "
                      "Chrome UA for the Chromium engine",
    "platform_matches_os": "Edit -> Fingerprint -> Show more: "
                           "Platform must match the OS",
    "timezone_locale_region": "Edit -> Fingerprint: Timezone and "
                              "Language must agree (or Based on IP)",
    "viewport_within_screen": "Edit -> Fingerprint: Screen "
                              "Resolution must be >= the viewport",
    "os_value_valid": "Edit -> General: pick Windows/macOS/Linux",
    "proxy_shape_valid": "Edit -> Proxy: fix host/port/type",
}

#: Every other check is statistical/plausibility: warn-only, never blocks.
# (Derived, so a new check defaults to warn tier until promoted.)


class LaunchGateError(ValueError):
    """Raised when the launch gate hard-blocks a persona.

    Carries the gate verdict dict on ``.verdict`` so callers can show
    exactly which contradictions blocked the launch.
    """

    def __init__(self, verdict: Dict[str, Any]):
        self.verdict = verdict
        names = "; ".join(
            "%s (%s)%s" % (f["check"], f["detail"],
                           (" — fix: " + _CHECK_FIX_HINTS[f["check"]])
                           if f["check"] in _CHECK_FIX_HINTS else "")
            for f in verdict["hard_failures"])
        super().__init__(
            "launch blocked by fingerprint validator (identity "
            "contradictions: %s). Or set validator_override=true on "
            "the profile to launch anyway (logged)." % names)


def _tz_locale_demoted(profile) -> bool:
    """timezone_locale_region warn-tier cases (lane3 F2/F11).

    An explicitly custom language OR timezone pill is the user's
    deliberate choice (independent pills the UI allows) — warn, do
    not launch-block. Same when ip derivation was impossible
    (unlisted exit country / unmappable zone): our own software
    must never hard-block a persona it could not derive for.
    Both-custom stays hard: that pair is fully user-authored and
    contradictory with no ip derivation involved.
    """
    if not isinstance(profile, dict):
        return False
    if profile.get("_locale_derivation_failed"):
        return True
    try:
        from src.fingerprint.effective import (
            language_mode, timezone_mode)
        lang_custom = language_mode(profile) == "custom"
        tz_custom = timezone_mode(profile) in ("custom", "real")
        return lang_custom != tz_custom
    except Exception:
        return False


def gate_verdict(profile: Dict[str, Any],
                 exit_geo: Optional[Dict[str, Any]] = None
                 ) -> Dict[str, Any]:
    """Two-tier verdict for ``profile`` without raising.

    Returns ``{allowed, hard_failures, warnings, results}`` where
    ``hard_failures``/``warnings`` are the failing per-check dicts in
    each tier. Gates the presented (effective) identity: pass the
    resolved exit geo or an already-effective persona (F1).
    """
    effective = profile
    try:
        from src.fingerprint.effective import (
            is_effective_persona, resolve_effective_persona)
        if exit_geo or not is_effective_persona(profile):
            effective = resolve_effective_persona(profile, exit_geo)
    except Exception:
        effective = profile
    results = validate(effective)
    demote_tz_locale = _tz_locale_demoted(effective)

    def _is_hard(r):
        if r["check"] not in HARD_CHECKS:
            return False
        if r["check"] == "timezone_locale_region" and demote_tz_locale:
            return False
        return True

    hard = [r for r in results if not r["passed"] and _is_hard(r)]
    warnings = [r for r in results
                if not r["passed"] and not _is_hard(r)]
    return {
        "allowed": not hard,
        "hard_failures": hard,
        "warnings": warnings,
        "results": results,
    }


def enforce_launch_gate(profile: Dict[str, Any], logger=None,
                        exit_geo=None) -> Dict[str, Any]:
    """Enforce the two-tier gate before a launch; return the verdict.

    * Hard contradictions raise :class:`LaunchGateError` — unless the
      persona carries ``validator_override: true`` (per-profile logged
      override), in which case the launch proceeds and the override is
      logged loudly.
    * Statistical failures only log a warning line each.
    """
    import logging
    log = logger or logging.getLogger("src.fingerprints.validator")
    verdict = gate_verdict(profile, exit_geo=exit_geo)
    name = profile.get("name") if isinstance(profile, dict) else None
    for warning in verdict["warnings"]:
        log.warning("[VALIDATOR] profile=%r warn %s: %s",
                    name, warning["check"], warning["detail"])
    if verdict["hard_failures"]:
        detail = "; ".join("%s: %s" % (f["check"], f["detail"])
                           for f in verdict["hard_failures"])
        if isinstance(profile, dict) and profile.get("validator_override"):
            log.warning("[VALIDATOR] profile=%r OVERRIDE: launching "
                        "despite identity contradictions: %s",
                        name, detail)
            verdict["overridden"] = True
            verdict["allowed"] = True
        else:
            log.error("[VALIDATOR] profile=%r BLOCKED: %s", name, detail)
            raise LaunchGateError(verdict)
    return verdict
