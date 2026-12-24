"""Client Hints + locale derivation from a persona (round 2, lane E).

Single source of truth: everything Chromium reports about brand /
platform / version — ``navigator.userAgentData`` (JS) and the
``sec-ch-ua*`` request headers (wire) — is derived here from the same
persona fields that produce the UA string (``user_agent`` + ``os``),
so the three can never contradict each other. Before this module the
context set only ``user_agent``; Chromium derived hints from the real
binary (brand "Chromium", host OS), leaking e.g. Linux hints under a
Windows persona UA (verified live, Chromium 153).

Derivation is deterministic per persona: the only variation
(platformVersion) is seeded from ``canvas_seed``, which is pinned at
profile creation, so a profile presents identical hints on every
launch. No new persona keys are required (flat schema preserved);
optional flat overrides are honoured where noted.
"""

import hashlib
import re

_CHROME_RE = re.compile(r"Chrome/(\d+(?:\.\d+){0,3})")

#: persona os -> Client Hints platform token.
_PLATFORM_FOR_OS = {
    "windows": "Windows",
    "macos": "macOS",
    "linux": "Linux",
}

#: Plausible platformVersion values per OS. Windows UA is frozen at
#: NT 10.0 for both Win10 (platformVersion 10.0.0) and Win11
#: (13.0.0-15.0.0); macOS UA is frozen at 10_15_7 while hints carry
#: the real release; Linux reports an empty platformVersion.
_PLATFORM_VERSIONS = {
    "windows": ("15.0.0", "15.0.0", "10.0.0"),
    "macos": ("14.5.0", "15.3.0", "13.6.0"),
    "linux": ("",),
}

# Greased brand Chrome ships alongside the real brands. Version "8"
# matches the grease Chromium 153 emits (verified live); the brand
# list order rotates between Chrome releases, any order is plausible.
_GREASE_BRAND = "Not_A Brand"
_GREASE_VERSION = "8"
_GREASE_FULL_VERSION = "8.0.0.0"


def parse_bool(value, default=False):
    """Strict persona boolean (lane3 F8).

    Only True / 1 / "true" / "1" / "yes" are true; the string
    "false" (imported personas) must not invert noise/DNT/battery
    toggles via Python truthiness. None -> ``default``.
    """
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value == 1
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes", "on")
    return default


def ensure_canvas_seed(persona: dict) -> bool:
    """Mint+persist-in-place a canvas_seed when missing (F9).

    Returns True when a seed was minted (caller persists). Manager
    wiring: call in repair_and_persist / create so seedless
    imported personas stop drifting with exit geo.
    """
    if isinstance(persona.get("canvas_seed"), str) \
            and persona["canvas_seed"]:
        return False
    import secrets
    persona["canvas_seed"] = secrets.token_hex(8)
    return True


def _seed_material(persona: dict) -> str:
    """Stable seed material; never the profile name (L1: a rename must
    not change presented identity). canvas_seed is the pinned source;
    the fallback hashes DEVICE fields only — never locale/timezone
    (lane3 F9: an ip-mode exit change redrew GPU/battery/hints for
    seedless personas)."""
    if persona.get("canvas_seed"):
        return str(persona["canvas_seed"])
    screen = persona.get("screen") or {}
    # UA browser-version tokens are volatile (Lane A): a Chrome/
    # Firefox update must not redraw GPU/battery/hints for a
    # seedless persona, same as the Camoufox identity_seed.
    ua = re.sub(r"(Firefox|Chrome|Chromium|Edg)/\d+(?:\.\d+)*",
                r"\1/", str(persona.get("user_agent") or ""))
    ua = re.sub(r"rv:\d+(?:\.\d+)*", "rv:", ua)
    return "|".join(str(x or "") for x in (
        ua, persona.get("os"),
        persona.get("platform"), screen.get("width"),
        screen.get("height"), persona.get("webgl_renderer")))


def _seed_int(persona: dict, salt: str) -> int:
    digest = hashlib.sha256(
        (salt + ":" + _seed_material(persona)).encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big")


def persona_os(persona: dict) -> str:
    """Persona OS, falling back to UA/platform sniffing for old rows."""
    os_name = str(persona.get("os") or "").lower()
    if os_name in _PLATFORM_FOR_OS:
        return os_name
    ua = str(persona.get("user_agent") or "")
    platform = str(persona.get("platform") or "")
    if "Windows" in ua or platform == "Win32":
        return "windows"
    if "Macintosh" in ua or platform.startswith("Mac"):
        return "macos"
    return "linux"


def _installed_chromium_full(major):
    """Installed Chromium full build for ``major``, or None (F7).

    Real Chrome's UA is reduced (153.0.0.0) but fullVersionList /
    uaFullVersion carry the real build (153.0.8010.x); presenting
    the reduced form there is a fabricated-version tell. Only used
    when the installed major matches the persona UA major.
    """
    full = None
    try:
        from src.engines.patchright_engine import (
            installed_chromium_version)
        installed = installed_chromium_version()
        if installed and str(installed[0]) == str(major) \
                and installed[1] and "." in str(installed[1]):
            candidate = str(installed[1]).strip()
            parts = candidate.split(".")
            if len(parts) >= 3 and parts[0] == str(major) \
                    and any(p not in ("0", "") for p in parts[1:]):
                while len(parts) < 4:
                    parts.append("0")
                full = ".".join(parts[:4])
    except Exception:
        full = None
    return full


def chrome_version(persona: dict):
    """``(major_str, full_str)`` from the persona UA, or None.

    None for non-Chrome UAs (Firefox personas have no Client Hints).
    A reduced ``Chrome/153.0.0.0`` UA keeps the reduced UA string
    but the full-version fields use the installed binary's real
    build when majors match (lane3 F7).
    """
    match = _CHROME_RE.search(str(persona.get("user_agent") or ""))
    if not match:
        return None
    full = match.group(1)
    parts = full.split(".")
    while len(parts) < 4:
        parts.append("0")
    full = ".".join(parts[:4])
    if full == "%s.0.0.0" % parts[0]:
        installed_full = _installed_chromium_full(parts[0])
        if installed_full:
            full = installed_full
    return parts[0], full


def derive_user_agent_data(persona: dict, presented_renderer=None):
    """``navigator.userAgentData`` payload for the persona, or None.

    Shape matches fingerprint-suite's ``overrideUserAgentData`` input:
    low-entropy ``brands``/``mobile``/``platform`` plus the
    high-entropy fields ``getHighEntropyValues`` may be asked for.
    Returns None for non-Chrome personas (nothing to override).
    """
    version = chrome_version(persona)
    if version is None:
        return None
    major, full = version
    os_name = persona_os(persona)
    # Edge personas present Edge brands (M10), not Google Chrome's.
    edge = re.search(r"Edg/(\d+(?:\.\d+){0,3})",
                     str(persona.get("user_agent") or ""))
    if edge:
        eparts = edge.group(1).split(".")
        while len(eparts) < 4:
            eparts.append("0")
        product = {"brand": "Microsoft Edge", "version": eparts[0]}
        product_full = {"brand": "Microsoft Edge",
                        "version": ".".join(eparts[:4])}
    else:
        product = {"brand": "Google Chrome", "version": major}
        product_full = {"brand": "Google Chrome", "version": full}
    brands = [
        {"brand": "Chromium", "version": major},
        product,
        {"brand": _GREASE_BRAND, "version": _GREASE_VERSION},
    ]
    full_version_list = [
        {"brand": "Chromium", "version": full},
        product_full,
        {"brand": _GREASE_BRAND, "version": _GREASE_FULL_VERSION},
    ]
    # Brand order rotates between Chrome releases/installs; a frozen
    # order for every profile is itself a cluster signal (M10).
    # Rotate deterministically from the pinned seed so JS, wire and
    # worker (all derived here) always agree for one profile.
    rot = _seed_int(persona, "brand-order") % 3
    brands = brands[rot:] + brands[:rot]
    full_version_list = (full_version_list[rot:]
                         + full_version_list[:rot])
    # ARM personas report arm: Apple-silicon (bare "Apple M1" or the
    # ANGLE form "... ANGLE Metal Renderer: Apple M1, ...") and
    # Qualcomm Adreno / ARM Windows GPUs. Phase 2 / A5: the Adreno
    # X1 pool entry previously paired with architecture "x86".
    # Architecture follows the PRESENTED renderer (M1): callers that
    # repair/seed-draw the renderer pass it in; deriving from the
    # stored (possibly empty) string paired Apple M4 with x86.
    renderer = str(presented_renderer
                   if presented_renderer is not None
                   else persona.get("webgl_renderer") or "")
    if renderer:
        architecture = "arm" if any(
            token in renderer
            for token in ("Apple M", "Adreno", "Qualcomm", "ARM")) else "x86"
    else:
        # No renderer known: macOS pool is all Apple-silicon.
        architecture = "arm" if os_name == "macos" else "x86"
    versions = _PLATFORM_VERSIONS[os_name]
    platform_version = versions[_seed_int(persona, "platformVersion")
                                 % len(versions)]
    return {
        "brands": brands,
        "mobile": False,
        "platform": _PLATFORM_FOR_OS[os_name],
        "architecture": architecture,
        "bitness": "64",
        "model": "",
        "platformVersion": platform_version,
        "uaFullVersion": full,
        "fullVersionList": full_version_list,
        "formFactors": ["Desktop"],
        "wow64": False,
    }


def effective_locale(persona: dict) -> str:
    """THE single presented-locale derivation (H3).

    Every consumer -- JS language/languages, Accept-Language wire
    header, Intl display locale, readback, validator -- must get the
    same locale. Precedence:

    1. An effective persona (``_effective_country`` set by
       :func:`src.fingerprint.effective.resolve_effective_persona`)
       in ip mode: locale derives from that country -- the EXIT
       country when resolved, else the timezone country the resolver
       recorded. Re-deriving from the timezone here split the pair
       whenever exit country != timezone country (exit DE + Zurich
       tz presented de-CH against a de-DE display locale).
    2. Raw persona, ip mode: derive from the stored timezone's
       country (the only geo signal available pre-resolution).
    3. Custom mode: stored locale verbatim.
    """
    from src.fingerprint.effective import language_mode
    if language_mode(persona) == "ip":
        country = persona.get("_effective_country")
        if country:
            try:
                from src.proxy.geosync import suggest_locale
                derived = suggest_locale(str(country).upper())
            except Exception:
                derived = None
            if derived:
                return derived
            if len(str(country)) == 2 and str(country).isalpha():
                return "en-%s" % str(country).upper()
            # Resolver already derived eff["locale"] from this
            # country; trust it over a timezone re-derivation.
            if persona.get("locale"):
                return str(persona["locale"])
        try:
            from src.proxy.geosync import (country_from_timezone,
                                           suggest_locale)
            derived = suggest_locale(
                country_from_timezone(persona.get("timezone")))
        except Exception:
            derived = None
        if derived:
            return derived
    return str(persona.get("locale") or "en-US")


def derive_languages(persona: dict) -> list:
    """``navigator.languages`` list coherent with the persona locale.

    The first entry is ALWAYS :func:`effective_locale` exactly
    (H3/M10: an explicit ``de-AT`` list under a de-DE locale
    presented a language contradicting Intl).

    Ip mode (laneB): the exit country alone decides — exactly
    ``[locale, base]`` (DE exit: ``de-DE, de``), NO en-US tail
    and an explicit list is never presented verbatim, not even
    when its head matches and only the tail is foreign. This
    matches the Camoufox launcher rule (Dec 20 whoer fr+us).

    Custom mode is unchanged: an explicit list headed by the
    locale is verbatim, a contradicting one survives as
    fallbacks behind the locale, and no list expands to
    ``[locale, base, en-US, en]`` like real Chrome.
    """
    locale = effective_locale(persona)
    from src.fingerprint.effective import language_mode
    if language_mode(persona) == "ip":
        languages = [locale]
        base = locale.split("-")[0]
        if base != locale:
            languages.append(base)
        return languages
    explicit = persona.get("languages")
    if explicit:
        langs = []
        for item in explicit:
            item = str(item).strip()
            if item and item not in langs:
                langs.append(item)
        if langs and langs[0] == locale:
            return langs
        if langs:
            merged = [locale]
            base = locale.split("-")[0]
            if base != locale:
                merged.append(base)
            for item in langs:
                if item not in merged:
                    merged.append(item)
            return merged
    languages = [locale]
    base = locale.split("-")[0]
    if base != locale:
        languages.append(base)
    for fallback in ("en-US", "en"):
        if fallback not in languages:
            languages.append(fallback)
    return languages


def accept_language_header(persona: dict) -> str:
    """Accept-Language value matching :func:`derive_languages`.

    q-values strictly decrease and stay in (0, 1]: the old 0.1 floor
    produced duplicate q=0.1 entries beyond 10 languages (M10).
    """
    languages = derive_languages(persona)
    n = len(languages)
    step = 0.1 if n <= 10 else 0.9 / max(1, n - 1)
    parts = []
    for index, language in enumerate(languages):
        if index == 0:
            parts.append(language)
        else:
            q = max(0.01, 1.0 - step * index)
            parts.append("%s;q=%s" % (
                language, ("%.2f" % q).rstrip("0").rstrip(".")))
    return ",".join(parts)


def derive_headers(persona: dict) -> dict:
    """Extra HTTP headers making the wire agree with the persona.

    Only low-entropy Client Hints (sent by real Chrome on every
    request) plus Accept-Language / DNT. High-entropy hints
    (``sec-ch-ua-full-version-list`` etc.) are deliberately NOT sent:
    real Chrome sends them only after an ``Accept-CH`` opt-in, so
    sending them unconditionally would itself be a tell; the JS
    ``getHighEntropyValues`` surface is covered by the injection.
    """
    headers = {"Accept-Language": accept_language_header(persona)}
    data = derive_user_agent_data(persona)
    if data is not None:
        headers["sec-ch-ua"] = ", ".join(
            '"%s";v="%s"' % (entry["brand"], entry["version"])
            for entry in data["brands"])
        headers["sec-ch-ua-mobile"] = "?0"
        headers["sec-ch-ua-platform"] = '"%s"' % data["platform"]
    if parse_bool(persona.get("do_not_track")):
        headers["DNT"] = "1"
    return headers
