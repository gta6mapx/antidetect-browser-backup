"""High-entropy persona generator for the anti-detect browser.

This module fixes the Phase 2 finding that browserforge's per-OS fingerprint
pool is too small (10 same-OS personas produced 23 collisions across
user_agent / viewport / fonts / webgl_renderer / timezone).  It builds
personas from wide, per-OS value pools so that hundreds of same-OS personas
stay distinguishable on the high-signal fields, while every output still
passes every :class:`~src.fingerprints.validator.ConsistencyValidator`
check.

Design notes
------------
* The default engine is Camoufox = Firefox-based, so generated user agents
  are **Firefox UAs by default**; pass ``engine="chromium"`` for the
  patchright engine and the UA becomes a Chrome UA whose major matches
  the installed Patchright Chromium (mirroring the Firefox UA auto-match).
  A Chrome UA on the Firefox engine (or vice versa) fails the consistency
  validator and looks fake.
* Exact user-agent uniqueness across 100+ same-OS personas is impossible
  with realistic UAs (real users share UAs too -- that is fine and expected);
  entropy is therefore prioritized in the high-signal fields: canvas_seed
  (cryptographically unique), fonts signature, webgl_renderer, viewport and
  timezone.
* Screen resolutions are derived from the validator's own
  ``_COMMON_RESOLUTIONS`` list (filtered to those whose ``height - 80``
  viewport keeps an aspect ratio in [1.2, 2.2]), so
  ``screen_resolution_common`` and ``viewport_aspect_sane`` pass by
  construction.
* Timezone/locale pairs come from :mod:`src.proxy.geosync`'s
  ``COUNTRY_TIMEZONES`` / ``COUNTRY_LOCALES`` tables, so
  ``timezone_locale_region`` passes by construction.
* Randomness: everything except ``canvas_seed`` uses the caller-supplied
  ``random.Random`` (``rng`` param, seedable for tests); ``canvas_seed`` uses
  ``secrets.token_hex(8)`` and is guaranteed unique per persona.
"""

import src._vendor  # noqa: F401  (must be first: enables vendored imports)

import random
import secrets
from typing import Any, Dict, List, Optional, Tuple

from src.fingerprints.validator import (
    _APPLE_ONLY_FONTS,
    _COMMON_RESOLUTIONS,
    _WINDOWS_ONLY_FONTS,
)
from src.proxy.geosync import COUNTRY_LOCALES, COUNTRY_TIMEZONES

#: The exact persona contract keys, in a fixed order. generate_persona
#: returns EXACTLY these keys (incl. ``engine`` -- deep10 M2: without
#: it validate() dispatched a Chromium persona to the Firefox checks
#: and hard-failed it).
PERSONA_KEYS = (
    "name",
    "os",
    "user_agent",
    "platform",
    "viewport",
    "screen",
    "timezone",
    "locale",
    "geolocation",
    "webgl_vendor",
    "webgl_renderer",
    "fonts",
    "hardware_concurrency",
    "device_memory",
    "touch_points",
    "color_depth",
    "proxy",
    "canvas_seed",
    "engine",
)

_CHROME_HEIGHT = 80  # pixels reserved for browser chrome (viewport < screen)
_VALID_OS = ("windows", "macos", "linux")

_PLATFORM_FOR_OS = {
    "windows": "Win32",
    "macos": "MacIntel",
    "linux": "Linux x86_64",
}

# Firefox desktop version pool. Kept for reference/history; the generator
# no longer samples it (see _resolve_ua_version below).
_UA_VERSIONS = (
    "128.0", "128.0.2", "128.0.3",
    "129.0", "129.0.1",
    "130.0", "130.0.1",
    "131.0", "131.0.2",
    "132.0", "132.0.2",
    "133.0", "133.0.3",
    "134.0", "134.0.2",
    "135.0", "135.0.1",
    "136.0", "136.0.2",
    "137.0", "137.0.2",
    "138.0", "138.0.1",
    "139.0", "139.0.1",
    "140.0", "140.0.2", "140.0.4",
    "141.0",
    "142.0",
)

#: Fallback UA versions, used ONLY when the Camoufox browser binary is not
#: installed (so its exact version cannot be known) and the caller did not
#: pin a version: a narrow recent range instead of the full historical pool.
#: Update the majors here as new Firefox releases ship.
_FALLBACK_UA_VERSIONS = ("155.0", "156.0", "156.0.1", "157.0")

# Per-OS Firefox UA templates. NEVER Chrome/Chromium: the engine is Firefox.
# ``rv`` is the major-only token (``rv:156.0``), ``full`` the exact build
# (``Firefox/156.0.1``) — real Firefox UAs use both forms.
_UA_TEMPLATES = {
    "windows": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{rv}) "
        "Gecko/20100101 Firefox/{full}"
    ),
    "macos": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:{rv}) "
        "Gecko/20100101 Firefox/{full}"
    ),
    "linux": (
        "Mozilla/5.0 (X11; Linux x86_64; rv:{rv}) "
        "Gecko/20100101 Firefox/{full}"
    ),
}

#: Fallback Chrome versions, used ONLY when the Patchright Chromium binary
#: is not installed (so its exact version cannot be known) and the caller
#: did not pin a version: a narrow recent range instead of a guess.
#: ``full`` is the dotted ``major.minor.build.patch`` form real Chrome UAs
#: carry (e.g. ``Chrome/153.0.0.0``).
_FALLBACK_CHROME_VERSIONS = ("152.0.0.0", "153.0.0.0")

# Per-OS Chrome/Chromium UA templates for the patchright engine.
# ``full`` is the exact dotted build (``Chrome/153.0.8010.12``).
_CHROME_UA_TEMPLATES = {
    "windows": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/{full} Safari/537.36"
    ),
    "macos": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{full} Safari/537.36"
    ),
    "linux": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/{full} Safari/537.36"
    ),
}


def _viewport_for(screen: Tuple[int, int]) -> Dict[str, int]:
    """Return the viewport for ``screen`` (browser chrome subtracted)."""
    width, height = screen
    return {"width": width, "height": height - _CHROME_HEIGHT}


def _aspect_ok(screen: Tuple[int, int]) -> bool:
    """True when ``screen`` yields a validator-legal viewport aspect."""
    vp = _viewport_for(screen)
    if vp["height"] <= 0:
        return False
    return 1.2 <= vp["width"] / vp["height"] <= 2.2


# Resolutions allowed by the validator (common list + legal viewport aspect).
# Derived from the validator itself so the two can never drift apart.
_VALID_RESOLUTIONS = sorted(
    res for res in _COMMON_RESOLUTIONS if _aspect_ok(res)
)

# Per-OS resolution preference lists, weight-weighted towards the common
# ones.  Every entry must be in _VALID_RESOLUTIONS (guarded at import).
_RESOLUTION_PREFERENCES: Dict[str, List[Tuple[Tuple[int, int], int]]] = {
    "windows": [
        ((1920, 1080), 5), ((1366, 768), 4), ((1536, 864), 3),
        ((1440, 900), 3), ((1600, 900), 2), ((2560, 1440), 2),
        ((1280, 720), 2), ((1920, 1200), 2), ((1280, 800), 1),
        ((2560, 1600), 1), ((3840, 2160), 1), ((1024, 768), 1),
        # Phase 2 / A5: 1512x982 / 1728x1117 are Apple-laptop
        # resolutions; they no longer sample for Windows.
    ],
    "macos": [
        ((1512, 982), 4), ((1728, 1117), 3), ((2560, 1600), 3),
        ((1440, 900), 3), ((1920, 1080), 2), ((2560, 1440), 2),
        ((1280, 800), 2), ((1920, 1200), 2), ((3840, 2160), 1),
        # 1536x864 / 1600x900 are Windows scaled resolutions; they
        # do not sample for macOS (M2).
    ],
    "linux": [
        ((1920, 1080), 5), ((1366, 768), 3), ((1600, 900), 2),
        ((1440, 900), 2), ((1536, 864), 2), ((1280, 720), 2),
        ((2560, 1440), 2), ((1920, 1200), 1), ((1280, 800), 1),
        ((2560, 1600), 1), ((3840, 2160), 1), ((1024, 768), 1),
    ],
}

_RESOLUTION_POOLS: Dict[str, List[Tuple[Tuple[int, int], int]]] = {}
for _os_name, _prefs in _RESOLUTION_PREFERENCES.items():
    _kept = [(res, w) for res, w in _prefs if res in _VALID_RESOLUTIONS]
    if not _kept:  # defensive: validator list changed drastically
        _kept = [(res, 1) for res in _VALID_RESOLUTIONS]
    _RESOLUTION_POOLS[_os_name] = _kept

# Per-OS base font lists. Marker fonts (validator-required) are present in
# each list and are NEVER dropped by the dropout below.
_FONT_BASES: Dict[str, List[str]] = {
    "windows": [
        "Arial", "Arial Black", "Arial Narrow", "Bahnschrift", "Book Antiqua",
        "Calibri", "Cambria", "Candara", "Cascadia Code", "Consolas",
        "Constantia", "Corbel", "Courier New", "Franklin Gothic Medium",
        "Georgia", "Impact", "Leelawadee UI", "Lucida Console",
        "Microsoft Sans Serif", "Microsoft YaHei", "MS Gothic",
        "Palatino Linotype", "Segoe UI", "Segoe UI Light",
        "Segoe UI Semibold", "SimSun", "Tahoma", "Times New Roman",
        "Trebuchet MS", "Verdana",
    ],
    "macos": [
        "American Typewriter", "Andale Mono", "Arial", "Arial Black",
        "Avenir", "Avenir Next", "Chalkboard", "Comic Sans MS", "Copperplate",
        "Courier", "Courier New", "Futura", "Geneva", "Georgia", "Gill Sans",
        "Helvetica", "Helvetica Neue", "Impact", "Lucida Grande", "Menlo",
        "Monaco", "Optima", "Palatino", "Papyrus", "Skia", "Tahoma",
        "Thonburi", "Times", "Times New Roman", "Trebuchet MS", "Verdana",
    ],
    "linux": [
        "Bitstream Vera Sans", "Bitstream Vera Serif", "Cantarell",
        "DejaVu Sans", "DejaVu Sans Mono", "DejaVu Serif", "Droid Sans",
        "FreeMono", "FreeSans", "FreeSerif", "Lato", "Liberation Mono",
        "Liberation Sans", "Liberation Serif", "Noto Sans", "Noto Sans Mono",
        "Noto Serif", "Open Sans", "Roboto", "Ubuntu", "Ubuntu Mono",
        "URW Bookman", "URW Gothic",
    ],
}

# Validator-required marker fonts per OS (imported from the validator so the
# requirement and the check can never drift apart).
_MARKER_FONTS: Dict[str, frozenset] = {
    "windows": _WINDOWS_ONLY_FONTS,
    "macos": _APPLE_ONLY_FONTS,
    "linux": frozenset(),  # linux passes with any non-empty list
}

# Per-OS (vendor, renderer) pools. Windows: Firefox-on-Windows reports an
# ANGLE vendor of "Google Inc." OR a GPU vendor token; "Direct3D" renderers
# are windows-only per the validator. macOS: vendor must contain "Apple".
# Linux: Mesa/Intel/AMD/NVIDIA/X.Org vendors only.
_WEBGL_POOLS: Dict[str, List[Tuple[str, str]]] = {
    "windows": [
        ("Google Inc.", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0)"),
        ("Google Inc.", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0)"),
        ("Google Inc.", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 SUPER Direct3D11 vs_5_0 ps_5_0)"),
        ("Google Inc.", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0)"),
        ("Google Inc.", "ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0)"),
        ("Google Inc.", "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0)"),
        ("Google Inc.", "ANGLE (AMD, AMD Radeon RX 6600 Direct3D11 vs_5_0 ps_5_0)"),
        ("Google Inc.", "ANGLE (AMD, AMD Radeon(TM) Graphics Direct3D11 vs_5_0 ps_5_0)"),
        ("NVIDIA", "NVIDIA GeForce RTX 4070/PCIe/SSE2"),
        ("NVIDIA", "NVIDIA GeForce RTX 3060 Ti/PCIe/SSE2"),
        ("NVIDIA", "NVIDIA GeForce GTX 1650/PCIe/SSE2"),
        ("Intel", "Intel(R) UHD Graphics 770"),
        ("Intel", "Intel(R) Iris(R) Xe Graphics"),
        ("AMD", "AMD Radeon RX 6700 XT"),
        ("AMD", "AMD Radeon(TM) Graphics"),
        ("Qualcomm", "Qualcomm(R) Adreno(TM) X1-85 GPU"),
    ],
    "macos": [
        ("Apple Inc.", "Apple M1"),
        ("Apple Inc.", "Apple M1 Pro"),
        ("Apple Inc.", "Apple M1 Max"),
        ("Apple Inc.", "Apple M2"),
        ("Apple Inc.", "Apple M2 Pro"),
        ("Apple Inc.", "Apple M2 Max"),
        ("Apple Inc.", "Apple M3"),
        ("Apple Inc.", "Apple M3 Pro"),
        ("Apple Inc.", "Apple M4"),
        ("Apple Inc.", "Apple GPU"),
    ],
    "linux": [
        ("Mesa", "Mesa Intel(R) UHD Graphics 620 (KBL GT2)"),
        ("Mesa", "Mesa Intel(R) UHD Graphics 630 (CFL GT2)"),
        ("Mesa", "Mesa Intel(R) UHD Graphics 770 (ADL-S GT1)"),
        ("Intel", "Mesa Intel(R) Iris(R) Xe Graphics (TGL GT2)"),
        ("AMD", "AMD Radeon RX 580 Series"),
        ("AMD", "AMD Radeon RX 6600 (navi23, LLVM 15.0.7, DRM 3.54)"),
        ("AMD", "AMD RAVEN (DRM 3.42.0, LLVM 15.0.7)"),
        ("NVIDIA", "NVIDIA GeForce GTX 1650/PCIe/SSE2"),
        ("NVIDIA", "NVIDIA GeForce RTX 3060/PCIe/SSE2"),
        ("Mesa", "llvmpipe (LLVM 15.0.7, 256 bits)"),
        ("X.Org", "AMD RAVEN (DRM 3.42.0, 5.15.0-91-generic, LLVM 15.0.7)"),
    ],
}


# Phase 2 / A5: engine-aware GPU pools. Real Chrome reports ANGLE
# strings + "Google Inc. (<vendor>)" on EVERY desktop OS; the shared
# pool above is Firefox-format (bare "NVIDIA GeForce RTX 4070/PCIe/
# SSE2", vendor "NVIDIA", macOS "Apple M1"/"Apple Inc.") and ~38% of
# windows-Chromium personas drew strings Chrome cannot produce.
_WEBGL_POOLS_CHROMIUM: Dict[str, List[Tuple[str, str]]] = {
    "windows": [
        ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 (0x00002503) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
        ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 (0x00002882) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
        ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 SUPER (0x00002184) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
        ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 (0x00002786) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
        ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1650 (0x00001F82) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
        ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics 630 (0x00003E9B) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
        ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x000046A6) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
        ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics 770 (0x00004680) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
        ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6600 (0x000073FF) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
        ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon(TM) Graphics (0x00001638) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
        ("Google Inc. (Qualcomm)", "ANGLE (Qualcomm, Qualcomm(R) Adreno(TM) X1-85 GPU Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ],
    "macos": [
        ("Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)"),
        ("Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M1 Pro, Unspecified Version)"),
        ("Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)"),
        ("Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2 Pro, Unspecified Version)"),
        ("Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)"),
        ("Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Pro, Unspecified Version)"),
        ("Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M4, Unspecified Version)"),
    ],
    "linux": [
        ("Google Inc. (Intel)", "ANGLE (Intel, Mesa Intel(R) UHD Graphics 630 (CFL GT2), OpenGL 4.6)"),
        ("Google Inc. (Intel)", "ANGLE (Intel, Mesa Intel(R) Iris(R) Xe Graphics (TGL GT2), OpenGL 4.6)"),
        ("Google Inc. (Intel)", "ANGLE (Intel, Mesa Intel(R) UHD Graphics 770 (ADL-S GT1), OpenGL 4.6)"),
        ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1650/PCIe/SSE2, OpenGL 4.5)"),
        ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060/PCIe/SSE2, OpenGL 4.5)"),
        ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6600 (navi23, LLVM 15.0.7, DRM 3.54), OpenGL 4.6)"),
        ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 580 Series, OpenGL 4.6)"),
    ],
}

_HARDWARE_CONCURRENCY_POOL = (4, 6, 8, 12, 16)
# Phase 2 / A5: Chrome caps navigator.deviceMemory at 8; the old
# (8, 16, 32) pool made ~73% of Chromium personas claim a value no
# Chrome can produce. Capped for both engines so an engine switch
# never creates an impossible value (Firefox has no deviceMemory
# API; the field is display-only there).
_DEVICE_MEMORY_POOL = (4, 8)
_DEVICE_MEMORY_WEIGHTS = (1, 4)

#: Country codes available for timezone/locale SAMPLING: the
#: original 25 proxy-usage countries. geosync's tables grew in
#: Phase 2 (A9, derivation coverage); generation distribution is
#: deliberately unchanged so new personas keep sampling the same
#: country mix as before.
_COUNTRY_CODES = sorted((
    "US", "GB", "DE", "CA", "AU", "FR", "NL", "SG", "AE", "IN",
    "BR", "ES", "IT", "SE", "CH", "AT", "BE", "IE", "NZ", "MX",
    "JP", "KR", "PL", "NO", "DK",
))


_VERSION_CACHE = {}


def _installed_version(kind):
    """Installed binary version, cached per resolver identity (M14).

    Resolving spawned ``chromium --version`` on EVERY generate/
    validate (~50ms+ per persona). Cache 60s; keyed by the resolver
    function object so test monkeypatching still takes effect.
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


def _resolve_ua_version(rng: random.Random,
                       firefox_version: Optional[str] = None) -> Tuple[int, str]:
    """Resolve the Firefox version for a persona UA: ``(major, full)``.

    Priority:

    1. ``firefox_version`` when the caller pins one explicitly.
    2. The installed Camoufox browser's version (via
       :func:`src.browser.launcher.installed_firefox_version`) — this is
       the Phase-8 fix: the persona advertises exactly the binary it will
       run on, so the two can never drift apart.
    3. A narrow recent range (``_FALLBACK_UA_VERSIONS``) when the binary is
       not installed and nothing was pinned.
    """
    if firefox_version is not None:
        full = str(firefox_version).strip()
        return (int(full.split(".")[0]), full)
    try:
        installed = _installed_version("firefox")
    except Exception:
        installed = None
    if installed is not None:
        return installed
    full = rng.choice(_FALLBACK_UA_VERSIONS)
    return (int(full.split(".")[0]), full)


def _resolve_chrome_version(rng: random.Random,
                            chrome_version: Optional[str] = None
                            ) -> Tuple[int, str]:
    """Resolve the Chrome version for a persona UA: ``(major, full)``.

    Priority (mirrors :func:`_resolve_ua_version`):

    1. ``chrome_version`` when the caller pins one explicitly.
    2. The installed Patchright Chromium's version (via
       :func:`src.engines.patchright_engine.installed_chromium_version`) —
       the persona advertises exactly the binary it will run on, so the
       two can never drift apart.
    3. A narrow recent range (``_FALLBACK_CHROME_VERSIONS``) when the
       binary is not installed and nothing was pinned.
    """
    if chrome_version is not None:
        full = str(chrome_version).strip()
        return (int(full.split(".")[0]), full)
    try:
        installed = _installed_version("chromium")
    except Exception:
        installed = None
    if installed is not None:
        return installed
    full = rng.choice(_FALLBACK_CHROME_VERSIONS)
    return (int(full.split(".")[0]), full)


def chrome_user_agent(os_name: str,
                      version_full: Optional[str] = None,
                      rng: Optional[random.Random] = None) -> str:
    """Build a Chrome UA for ``os_name`` (``'windows'``/``'macos'``/``'linux'``).

    :param version_full: explicit dotted Chrome build (e.g.
        ``"153.0.8010.12"``); when omitted the installed Patchright
        Chromium version is used, falling back to a narrow recent range.
    :raises ValueError: on an unknown ``os_name``.
    """
    if os_name not in _VALID_OS:
        raise ValueError("os must be one of %s" % (_VALID_OS,))
    if version_full is None:
        _rng = rng if rng is not None else random.Random()
        _major, version_full = _resolve_chrome_version(_rng)
    # Reduced UA (M2): real Chrome reports Chrome/<major>.0.0.0; the
    # full build belongs in fullVersionList only.
    reduced = "%s.0.0.0" % str(version_full).split(".")[0]
    return _CHROME_UA_TEMPLATES[os_name].format(full=reduced)


def firefox_user_agent(os_name: str,
                       version_full: Optional[str] = None,
                       rng: Optional[random.Random] = None) -> str:
    """Build a Firefox UA for ``os_name`` (mirrors :func:`chrome_user_agent`).

    :param version_full: explicit Firefox build (e.g. ``"156.0.1"``);
        when omitted the installed Camoufox version is used, falling
        back to a narrow recent range. Used by the safe legacy
        fallback so its UA major always matches the installed binary
        instead of a stale hardcoded value.
    :raises ValueError: on an unknown ``os_name``.
    """
    if os_name not in _VALID_OS:
        raise ValueError("os must be one of %s" % (_VALID_OS,))
    if version_full is None:
        _rng = rng if rng is not None else random.Random()
        major, version_full = _resolve_ua_version(_rng)
    else:
        major = int(str(version_full).split(".")[0])
    return _UA_TEMPLATES[os_name].format(rv="%d.0" % major,
                                         full=version_full)


def _sample_fonts(os_name: str, rng: random.Random) -> List[str]:
    """Sample a font list with random dropout, always keeping a marker font.

    Keeps >= 80% of the per-OS base list and guarantees at least one
    validator-required marker font survives (windows/macos). The surviving
    order is shuffled so signatures differ even when the same subset drops.
    """
    base = _FONT_BASES[os_name]
    markers = [f for f in base if f in _MARKER_FONTS[os_name]]
    if markers and os_name != "linux":
        # Pick one marker to pin; every other font (including the other
        # markers) is eligible for dropout.
        pinned = rng.choice(markers)
    else:
        # linux: no marker requirement; pin any font so the list can never
        # empty out entirely.
        pinned = rng.choice(base)
    rest = [f for f in base if f != pinned]
    max_drops = len(base) - -(-len(base) * 8 // 10)  # floor(20%) droppable
    # Bias towards heavier dropout (still keeping >= 80%): light dropout is
    # what makes font signatures cluster.
    drop_choices = list(range(max_drops + 1))
    drop_weights = [1 + i for i in drop_choices]
    n_drops = rng.choices(drop_choices, weights=drop_weights, k=1)[0]
    dropped = set(rng.sample(rest, n_drops)) if n_drops else set()
    kept = [pinned] + [f for f in rest if f not in dropped]
    rng.shuffle(kept)
    return kept


def _sample_resolution(os_name: str, rng: random.Random) -> Tuple[int, int]:
    """Weighted sample of a per-OS screen resolution."""
    pool = _RESOLUTION_POOLS[os_name]
    resolutions = [res for res, _w in pool]
    weights = [w for _res, w in pool]
    return rng.choices(resolutions, weights=weights, k=1)[0]


#: Approximate country-centre coordinates for generated geolocation
#: (M2: geolocation was always None, so browser geo contradicted the
#: exit IP / prompted). Jittered per persona; coarse by design.
_COUNTRY_GEO = {
    # City matching the primary timezone (F24: country centre +
    # capital timezone presented e.g. Kansas geo under New York tz).
    "US": (40.7128, -74.0060), "GB": (51.5074, -0.1278),
    "DE": (52.5200, 13.4050), "CA": (43.6532, -79.3832),
    "AU": (-33.8688, 151.2093), "FR": (48.8566, 2.3522),
    "NL": (52.3676, 4.9041), "SG": (1.3521, 103.8198),
    "AE": (25.2048, 55.2708), "IN": (28.6139, 77.2090),
    "BR": (-23.5505, -46.6333), "ES": (40.4168, -3.7038),
    "IT": (41.9028, 12.4964), "SE": (59.3293, 18.0686),
    "CH": (47.3769, 8.5417), "AT": (48.2082, 16.3738),
    "BE": (50.8503, 4.3517), "IE": (53.3498, -6.2603),
    "NZ": (-36.8485, 174.7633), "MX": (19.4326, -99.1332),
    "JP": (35.6762, 139.6503), "KR": (37.5665, 126.9780),
    "PL": (52.2297, 21.0122), "NO": (59.9139, 10.7522),
    "DK": (55.6761, 12.5683),
}


def _coherent_hardware(os_name, renderer, screen, rng):
    """(cores, device_memory, screen) coherent with the GPU (M2).

    Fields used to sample independently: M4 with 4 cores, Adreno X1
    with !=12 cores, 4K on an iGPU, mac deviceMemory=4. The GPU
    class now constrains the rest.
    """
    r = renderer
    if "Adreno" in r:
        return 12, 8, screen
    if "Apple M" in r or "Apple GPU" in r:
        if "Max" in r:
            cores = rng.choice((12, 16))
        elif "Pro" in r:
            cores = rng.choice((10, 12))
        else:
            cores = rng.choice((8, 10))
        return cores, 8, screen
    igpu = any(t in r for t in ("UHD Graphics", "Iris", "Radeon(TM)",
                                "llvmpipe", "HD Graphics"))
    if igpu:
        cores = rng.choice((4, 6, 8))
        memory = rng.choices((4, 8), weights=(1, 3), k=1)[0]
        if screen == (3840, 2160):
            screen = (1920, 1080)  # 4K + iGPU is a tell
        return cores, memory, screen
    # Discrete GPU desktop.
    return rng.choice((6, 8, 12, 16)), 8, screen


_KNOWN_OVERRIDE_FIELDS = frozenset(PERSONA_KEYS) | {
    "language_mode", "timezone_mode", "location_mode",
    "display_lang_mode", "display_locale", "languages",
    "webrtc_mode", "webgl_mode", "webgpu_mode", "noise_canvas",
    "noise_webgl", "noise_audio", "do_not_track", "humanize",
    "random_fingerprint", "validator_override", "device_pixel_ratio",
    "color_depth", "startup_urls", "notes", "tags", "group",
}



def generate_persona(
    name: str,
    os: str = "windows",
    rng: Optional[random.Random] = None,
    firefox_version: Optional[str] = None,
    chrome_version: Optional[str] = None,
    engine: str = "firefox",
    **overrides: Any,
) -> Dict[str, Any]:
    """Generate a high-entropy, validator-consistent persona dict.

    :param name: profile name (persona ``name`` field).
    :param os: one of ``'windows'``, ``'macos'``, ``'linux'``.
    :param rng: optional ``random.Random`` for seedable sampling; a fresh
        instance is used when omitted. ``secrets`` is used for
        ``canvas_seed`` regardless.
    :param firefox_version: optional pinned Firefox version string for the
        UA (e.g. ``"156.0.1"``). When omitted, the installed Camoufox
        browser's version is used; when no browser is installed, a narrow
        recent range is sampled. Only used when ``engine="firefox"``.
    :param chrome_version: optional pinned Chrome version string for the
        UA (e.g. ``"153.0.8010.12"``). When omitted, the installed
        Patchright Chromium's version is used; when no binary is
        installed, a narrow recent range is sampled. Only used when
        ``engine="chromium"``.
    :param engine: ``"firefox"`` (default, for the camoufox engine) or
        ``"chromium"`` (for the patchright engine). Selects the UA family;
        every other field is generated the same way (OS-consistent).
    :param overrides: fields merged over the generated persona; they win on
        any conflict (including ``proxy``).
    :return: dict with exactly the PERSONA_KEYS contract keys.
    :raises ValueError: on an unknown ``os`` or ``engine`` value.
    """
    os_name = os
    if os_name not in _VALID_OS:
        raise ValueError("os must be one of %s" % (_VALID_OS,))
    if engine not in ("firefox", "chromium"):
        raise ValueError(
            "engine must be 'firefox' or 'chromium', got %r" % (engine,))
    if rng is None:
        rng = random.Random()

    if engine == "chromium":
        _major, chrome_full = _resolve_chrome_version(rng, chrome_version)
        user_agent = _CHROME_UA_TEMPLATES[os_name].format(
            full="%d.0.0.0" % _major)
    else:
        ua_major, ua_full = _resolve_ua_version(rng, firefox_version)
        ua_rv = "%d.0" % ua_major
        user_agent = _UA_TEMPLATES[os_name].format(rv=ua_rv, full=ua_full)
    screen_w, screen_h = _sample_resolution(os_name, rng)
    pools = _WEBGL_POOLS_CHROMIUM if engine == "chromium" else _WEBGL_POOLS
    vendor, renderer = rng.choice(pools[os_name])
    cores, memory, (screen_w, screen_h) = _coherent_hardware(
        os_name, renderer, (screen_w, screen_h), rng)
    if os_name == "macos":
        memory = 8  # no Mac reports deviceMemory 4
    country = rng.choice(_COUNTRY_CODES)
    lat, lon = _COUNTRY_GEO[country]
    geolocation = {
        "latitude": round(lat + rng.uniform(-0.05, 0.05), 4),
        "longitude": round(lon + rng.uniform(-0.05, 0.05), 4),
    }

    persona: Dict[str, Any] = {
        "name": name,
        "os": os_name,
        "user_agent": user_agent,
        "platform": _PLATFORM_FOR_OS[os_name],
        "viewport": _viewport_for((screen_w, screen_h)),
        "screen": {"width": screen_w, "height": screen_h},
        "timezone": COUNTRY_TIMEZONES[country],
        "locale": COUNTRY_LOCALES[country],
        "geolocation": geolocation,
        "webgl_vendor": vendor,
        "webgl_renderer": renderer,
        "fonts": _sample_fonts(os_name, rng),
        "hardware_concurrency": cores,
        "device_memory": memory,
        "touch_points": 0,
        "color_depth": 24,
        "proxy": None,
        "canvas_seed": secrets.token_hex(8),
        "engine": "patchright" if engine == "chromium" else "camoufox",
    }
    assert set(persona) == set(PERSONA_KEYS), "persona key contract drift"
    # Overrides are checked, not blindly merged (M2): unknown keys
    # (typos that would silently do nothing) and ill-typed core
    # fields raise instead of producing an incoherent persona.
    unknown = set(overrides) - _KNOWN_OVERRIDE_FIELDS
    if unknown:
        raise ValueError("unknown persona override field(s): %s"
                         % ", ".join(sorted(unknown)))
    for key in ("screen", "viewport"):
        if key in overrides:
            value = overrides[key]
            if not isinstance(value, dict) or not value.get("width") \
                    or not value.get("height"):
                raise ValueError(
                    "override %s must be {width, height}" % key)
    if "fonts" in overrides and not isinstance(overrides["fonts"], list):
        raise ValueError("override fonts must be a list")
    if "hardware_concurrency" in overrides and (
            isinstance(overrides["hardware_concurrency"], bool)
            or not isinstance(overrides["hardware_concurrency"], int)):
        raise ValueError("override hardware_concurrency must be int")
    persona.update(overrides)
    return persona


def fallback_persona(name: str, os: str = "windows",
                     engine: str = "camoufox") -> Dict[str, Any]:
    """Minimal coherent persona when generation fails (lane3 F10).

    Manager wiring: use instead of its inline fallback dict, which
    carried a Chrome-form WebGL pair for Camoufox and no engine
    key (direct callers gated it as Firefox and hard-blocked).
    Always includes ``engine`` and an engine-form WebGL pair.
    """
    os_name = os if os in _VALID_OS else "windows"
    canonical = {"camoufox": "camoufox", "firefox": "camoufox",
                 "patchright": "patchright",
                 "chromium": "patchright",
                 "chrome": "patchright"}.get(
                     str(engine or "").strip().lower(), "camoufox")
    try:
        return generate_persona(
            name, os=os_name,
            engine="chromium" if canonical == "patchright"
            else "firefox")
    except Exception:
        pools = _WEBGL_POOLS_CHROMIUM if canonical == "patchright" \
            else _WEBGL_POOLS
        vendor, renderer = pools[os_name][0]
        screen = {"windows": (1920, 1080), "macos": (1512, 982),
                  "linux": (1920, 1080)}[os_name]
        return {
            "name": name, "os": os_name,
            "user_agent": (
                chrome_user_agent(os_name, "153.0.0.0")
                if canonical == "patchright" else
                firefox_user_agent(os_name, "156.0")),
            "platform": _PLATFORM_FOR_OS[os_name],
            "viewport": _viewport_for(screen),
            "screen": {"width": screen[0], "height": screen[1]},
            "timezone": "Europe/Berlin", "locale": "de-DE",
            "geolocation": {"latitude": 52.52, "longitude": 13.405},
            "webgl_vendor": vendor, "webgl_renderer": renderer,
            "fonts": _sample_fonts(os_name, random.Random(0)),
            "hardware_concurrency": 8, "device_memory": 8,
            "touch_points": 0, "color_depth": 24, "proxy": None,
            "canvas_seed": secrets.token_hex(8),
            "engine": canonical,
        }
