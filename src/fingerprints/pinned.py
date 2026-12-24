"""Pinned Camoufox identity per profile (improvement plan item #1).

Before this module, the Camoufox launcher passed no ``fingerprint=`` to
the vendored Camoufox, so fpgen drew a fresh identity on every launch:
the same profile presented a different UA/screen/cores/GPU each time,
and the dashboard persona was display-only fiction.

Now the identity is drawn ONCE via the vendored
``camoufox.fingerprints.generate_fingerprint(os=[...])``, persisted as
``fingerprint.json`` inside the profile's user-data dir, and passed
back as ``fingerprint=`` on every launch. The vendored Camoufox then
derives fonts/voices/media-devices/``audio:seed`` deterministically
from that pinned identity (``identity_salt``/``identity_seed`` in
``vendor/camoufox/fingerprints.py``), so two launches of one profile
present the same device.

Geo fields stay dynamic: fpgen's ``location``/``intl``/``languages``
nodes are stripped before persisting, so locale/timezone/geolocation
keep coming from the launch-time geoip/proxy/persona resolution in
:func:`src.browser.launcher.build_launch_kwargs`, never from the pin.
(Only navigator/screen/window/headers are mapped by
``vendor/camoufox/fpgen.yml`` anyway; stripping makes the contract
explicit and keeps the identity salt free of geo data.)

Desktop touch: ``navigator.maxTouchPoints`` is forced to 0 in the pin
(this is a desktop-only product; a drawn touchscreen value contradicts
the persona and was seen live as touch=10).

This module also owns the flat-schema fingerprint regeneration helper
(plan item #20): :func:`regenerate_fingerprint_fields` returns
TOP-LEVEL persona fields (the persona schema is flat — there is no
nested ``fingerprint`` dict) and re-pins ``fingerprint.json`` for
Camoufox profiles. The GUI/v1 handlers (owned by another agent) should
call it instead of writing ``fields["fingerprint"]``.
"""

import src._vendor  # noqa: F401  (must be first: enables vendored imports)

import copy
import json
import logging
import os
import tempfile

log = logging.getLogger("src.fingerprints.pinned")

#: File name of the pinned identity inside the profile user-data dir.
PINNED_FILENAME = "fingerprint.json"

#: fpgen nodes that describe geography/locale. Stripped from the pin so
#: geoip/proxy resolution stays dynamic per launch.
_GEO_KEYS = ("location", "intl", "languages", "voiceLocale")

#: Persona fields a fingerprint regeneration replaces (flat schema).
REGENERATED_FIELDS = (
    "user_agent", "platform", "timezone", "locale", "screen", "viewport",
    "webgl_vendor", "webgl_renderer", "hardware_concurrency",
    "device_memory", "color_depth", "canvas_seed", "fonts",
    "touch_points",
)

_OS_ALIASES = {
    "windows": "windows", "win": "windows",
    "macos": "macos", "mac": "macos", "osx": "macos", "darwin": "macos",
    "linux": "linux", "lin": "linux",
}

# fpgen's own OS names, for validating a pin against the persona OS.
_FPGEN_OS_NAMES = {"windows": "Windows", "macos": "MacOS", "linux": "Linux"}


def _normalize_os(os_name) -> str:
    key = str(os_name or "windows").strip().lower()
    normalized = _OS_ALIASES.get(key)
    if normalized is None:
        raise ValueError("unsupported os %r for pinned identity" % (os_name,))
    return normalized


def pinned_path(profile_dir: str) -> str:
    """Path of the pinned-identity file inside ``profile_dir``."""
    return os.path.join(profile_dir, PINNED_FILENAME)


def sanitize_identity(fingerprint: dict) -> dict:
    """Return a pin-ready copy of a drawn fpgen fingerprint.

    Strips geo/locale nodes (dynamic per launch) and forces desktop
    ``maxTouchPoints=0``. Never mutates the input.

    Phase 2 / A12: also strips the geo residue fpgen leaves inside
    otherwise-kept nodes — ``navigator.language/languages``,
    ``headers.accept-language`` and the drawn ``voices`` list (a
    German voice set under any exit country). fpgen.yml does not map
    those fields (locale/voices are derived at launch), so they
    were inert in the browser, but they fed the identity salt and
    misdescribed the pin. Migration note: healing an existing pin
    changes its salt once, so the derived font/voice/media subsets
    redraw on the next launch; UA/platform/screen/GPU/cores (the
    hardware identity) are byte-identical.
    """
    if not isinstance(fingerprint, dict):
        raise ValueError("fingerprint must be a dict, got %r"
                         % (type(fingerprint).__name__,))
    # Deep copy (M11: shallow copy shared nested nodes with input).
    clean = {k: copy.deepcopy(v) for k, v in fingerprint.items()
             if k not in _GEO_KEYS and k != "voices"}
    nav = dict(clean.get("navigator") or {})
    nav["maxTouchPoints"] = 0
    nav.pop("language", None)
    nav.pop("languages", None)
    clean["navigator"] = nav
    headers = clean.get("headers")
    if isinstance(headers, dict) and "accept-language" in headers:
        headers = dict(headers)
        headers.pop("accept-language", None)
        clean["headers"] = headers
    # Frozen identity seed (Lane A): keep only a valid one; a corrupt
    # value is dropped so ensure re-freezes the legacy seed instead
    # of keying draws from garbage.
    seed = clean.get("_identity_seed")
    if not (isinstance(seed, int) and not isinstance(seed, bool)
            and 0 <= seed <= 0xFFFFFFFF):
        clean.pop("_identity_seed", None)
    _sanitize_plugins_fonts(clean)
    _clamp_window(clean)
    gpu = clean.get("gpu")
    if isinstance(gpu, dict) and isinstance(gpu.get("renderer"), str):
        # fpgen's literal ", or similar" suffix is not a renderer
        # any browser presents (H4); strip it from the pin.
        gpu["renderer"] = gpu["renderer"].removesuffix(
            ", or similar").strip()
    return clean


def _legacy_identity_seed(pin) -> int:
    """Pre-freeze presented seed for ``pin``, verbatim legacy formula.

    salt = sha256(whole pin) and seed = crc(UA|platform|screen|
    cores|salt) with the UA version included -- exactly what the
    vendor computed before Lane A. Freezing THIS value means
    migrating an existing profile redraws nothing; only future
    edits/version refreshes stop churning the seeded values.
    """
    import hashlib
    import zlib

    import orjson
    from camoufox.fingerprints import from_fpgen
    blob = orjson.dumps(
        pin, option=orjson.OPT_SORT_KEYS | orjson.OPT_NON_STR_KEYS,
        default=str)
    salt = int.from_bytes(hashlib.sha256(blob).digest()[:8], "big")
    config = from_fpgen(copy.deepcopy(pin))
    parts = [str(config.get("navigator.userAgent", "")),
             str(config.get("navigator.platform", "")),
             str(config.get("screen.width", "")),
             str(config.get("screen.height", "")),
             str(config.get("navigator.hardwareConcurrency", "")),
             str(salt)]
    return zlib.crc32("|".join(parts).encode("utf-8")) & 0xFFFFFFFF


def _freeze_identity_seed(pin):
    """Store the frozen identity seed in ``pin`` if absent (Lane A).

    The vendor salt hashes the whole pin, so viewport/DPR/
    colorDepth heals, screen/cores edits and Firefox version
    refreshes each redrew fonts/GPU/voices/media/audio. With the
    seed frozen in the pin, the vendor keys every seeded draw from
    it alone (pinned_identity_seed) and an edit presents only the
    edited field. A fresh draw freezes its own legacy seed (the
    draw itself is the entropy); regeneration re-pins, so it gets
    a new seed with the new identity.
    """
    seed = pin.get("_identity_seed")
    if isinstance(seed, int) and not isinstance(seed, bool) \
            and 0 <= seed <= 0xFFFFFFFF:
        return pin
    try:
        pin["_identity_seed"] = _legacy_identity_seed(pin)
    except Exception as exc:
        # Never fail a launch over seed freezing: the vendor falls
        # back to the salt-derived seed (old behaviour).
        log.warning("[PIN] identity seed freeze failed: %s", exc)
    return pin


_APPLE_FONTS = {"Helvetica", "Geneva", "San Francisco", "SF Pro",
                "SF Pro Text", "New York", "Menlo", "Lucida Grande",
                "Apple Chancery"}
_WINDOWS_FONTS = {"Calibri", "Segoe UI", "Agency FB", "Cambria",
                  "Candara", "Consolas", "Constantia", "Corbel"}


def _sanitize_plugins_fonts(pin):
    """Strip Chrome-brand plugins + cross-OS fonts from a pin (F14).

    A Firefox-UA identity presenting Chrome/Chromium/Edge PDF
    Viewer plugins, or Helvetica on Windows, is incoherent.
    """
    os_name = {"Windows": "windows", "MacOS": "macos",
               "Linux": "linux"}.get(pin.get("os"))
    fonts = pin.get("allFonts")
    if isinstance(fonts, list) and os_name:
        drop = _APPLE_FONTS if os_name == "windows" else \
            _WINDOWS_FONTS if os_name == "macos" else \
            {"Segoe UI", "Calibri", "San Francisco", "SF Pro", "Geneva"}
        pin["allFonts"] = [f for f in fonts
                           if str(f).split(" ")[0] not in drop
                           and f not in drop]

    def _clean_plugins(node):
        if isinstance(node, list):
            out = []
            for item in node:
                text = str(item.get("name") or "") \
                    if isinstance(item, dict) else str(item)
                if any(t in text for t in ("Chrome PDF", "Chromium PDF",
                                           "Microsoft Edge PDF",
                                           "Edge PDF")):
                    continue
                out.append(_clean_plugins(item))
            return out
        if isinstance(node, dict):
            return {k: _clean_plugins(v) for k, v in node.items()}
        return node

    if "plugins" in pin:
        pin["plugins"] = _clean_plugins(pin["plugins"])
    return pin


_AVAIL_TRIM = {"windows": 48, "macos": 25, "linux": 0}
_PLATFORM_FOR_OS = {"windows": "Win32", "macos": "MacIntel",
                    "linux": "Linux x86_64"}


def _clamp_window(pin):
    """Deterministic, physically possible pin geometry (F4).

    availWidth = screen width, availHeight = height - OS trim
    (Windows taskbar / macOS menu bar), outer <= avail,
    inner = outer - browser chrome (~80px or the drawn toolbar),
    position on-screen. Recomputed on every heal so a screen edit
    never leaves stale availWidth/window behind.
    """
    screen = pin.get("screen")
    if not isinstance(screen, dict):
        return pin
    width, height = screen.get("width"), screen.get("height")
    if not width or not height:
        return pin
    width, height = int(width), int(height)
    screen["width"], screen["height"] = width, height
    os_name = {"Windows": "windows", "MacOS": "macos",
               "Linux": "linux"}.get(pin.get("os"), "windows")
    trim = _AVAIL_TRIM[os_name]
    screen["availWidth"] = width
    screen["availHeight"] = max(200, height - trim)
    screen["availLeft"] = 0
    screen["availTop"] = trim if os_name == "macos" else 0
    if screen.get("colorDepth") not in (24, 30):
        screen["colorDepth"] = 24
    screen["pixelDepth"] = screen["colorDepth"]
    window = pin.setdefault("window", {})
    if isinstance(window, dict):
        avail_w, avail_h = screen["availWidth"], screen["availHeight"]
        outer_w = int(window.get("outerWidth") or avail_w)
        outer_h = int(window.get("outerHeight") or avail_h)
        # A window drawn for a smaller screen grows with a screen
        # edit instead of staying stale (F3/F4): if outer was the
        # full old avail, _heal sets it explicitly; here just clamp.
        window["outerWidth"] = max(320, min(outer_w, avail_w))
        window["outerHeight"] = max(240, min(outer_h, avail_h))
        # Presented Firefox chrome is 86px (outer720 -> inner634
        # verified live x2); drawn toolbar values do not present.
        chrome = 86
        inner_w = int(window.get("innerWidth")
                      or window["outerWidth"])
        window["innerWidth"] = max(
            200, min(inner_w, window["outerWidth"]))
        window["innerHeight"] = max(
            200, window["outerHeight"] - chrome)
        window["screenX"] = max(0, min(
            int(window.get("screenX") or 0),
            width - window["outerWidth"]))
        window["screenY"] = max(0, min(
            int(window.get("screenY") or 0),
            avail_h - window["outerHeight"]))
    match = pin.get("matchMedia")
    if isinstance(match, dict) and isinstance(
            match.get("screenQuery"), dict):
        match["screenQuery"] = {"width": width, "height": height}
    return pin


def _heal_pin_to_persona(pin, persona):
    """Align pin with persona edits (F3): screen, cores, colorDepth,
    viewport, DPR, UA. (DNT excluded: see below.)

    GPU/fonts are NOT healed into the pin: fpgen.yml does not map
    pin gpu/allFonts to the presented identity (vendor samples GPU
    + font subset seeded by the pin salt), so writing them would
    only churn the salt. Display/gate read the sampled presented
    values (pinned_display_fields); launcher wiring passes
    camoufox_webgl_config(persona) as webgl_config to apply a
    persona GPU edit. OS/platform contradiction is not healed --
    _is_valid_pin rejects it and the pin redraws.
    """
    if not persona:
        return _clamp_window(pin)
    screen = persona.get("screen") or {}
    pin_screen = pin.setdefault("screen", {})
    old_w, old_h = pin_screen.get("width"), pin_screen.get("height")
    if screen.get("width") and screen.get("height"):
        pin_screen["width"] = int(screen["width"])
        pin_screen["height"] = int(screen["height"])
        if (old_w, old_h) != (pin_screen["width"],
                              pin_screen["height"]):
            # Screen grew/shrank: window follows to full avail
            # instead of keeping stale dims (F4).
            window = pin.setdefault("window", {})
            window.pop("outerWidth", None)
            window.pop("outerHeight", None)
            window.pop("innerWidth", None)
            window.pop("innerHeight", None)
    if persona.get("color_depth") in (24, 30):
        pin_screen["colorDepth"] = int(persona["color_depth"])
    cores = persona.get("hardware_concurrency")
    if isinstance(cores, int) and not isinstance(cores, bool) and cores:
        pin.setdefault("navigator", {})["hardwareConcurrency"] = \
            max(2, min(32, cores))
    viewport = persona.get("viewport") or {}
    if viewport.get("width") and viewport.get("height"):
        window = pin.setdefault("window", {})
        window["innerWidth"] = int(viewport["width"])
        window["outerWidth"] = int(viewport["width"])
        # outerHeight derived in clamp from inner+chrome: seed it
        window["outerHeight"] = int(viewport["height"]) + 86
    dpr = persona.get("device_pixel_ratio")
    if isinstance(dpr, (int, float)) and not isinstance(dpr, bool) \
            and 0.5 <= float(dpr) <= 3:
        pin.setdefault("window", {})["devicePixelRatio"] = float(dpr)
    ua = str(persona.get("user_agent") or "")
    os_name = str(persona.get("os") or "").lower()
    os_token = {"windows": "Windows", "macos": "Macintosh",
                "linux": "Linux"}.get(os_name)
    if "Firefox/" in ua and (not os_token or os_token in ua):
        nav = pin.setdefault("navigator", {})
        if nav.get("userAgent") != ua:
            nav["userAgent"] = ua
            headers = pin.get("headers")
            if isinstance(headers, dict) \
                    and isinstance(headers.get("user-agent"), list):
                headers["user-agent"] = [ua]
    # DNT is deliberately NOT healed into the pin: fpgen.yml does
    # not map navigator.doNotTrack (the launcher presents it via
    # Camoufox config + pref), but the vendor identity salt hashes
    # the WHOLE pin, so writing the toggle here redrew the sampled
    # GPU/fonts/audio seed on a DNT flip. An existing pin value is
    # frozen byte-identical; a pin without one stays without.
    _sanitize_plugins_fonts(pin)
    return _clamp_window(pin)


def _is_valid_pin(fingerprint, os_name: str, persona=None) -> bool:
    """True when ``fingerprint`` is a coherent pin for ``os_name``.

    Strict (F22): sparse/corrupt pins (9999x9999 screen, Apple GPU
    on Windows, touch>0, headers-UA mismatch, impossible window)
    are rejected and redrawn instead of presented while the
    validator gates the persona.
    """
    if not isinstance(fingerprint, dict):
        return False
    nav = fingerprint.get("navigator") or {}
    ua = nav.get("userAgent") or ""
    if "Firefox/" not in ua:
        return False
    drawn_os = fingerprint.get("os")
    if drawn_os and drawn_os != _FPGEN_OS_NAMES[os_name]:
        return False
    platform = nav.get("platform")
    if platform and platform != _PLATFORM_FOR_OS[os_name]:
        return False
    os_token = {"windows": "Windows", "macos": "Macintosh",
                "linux": "Linux"}[os_name]
    if os_token not in ua:
        return False
    if nav.get("maxTouchPoints") not in (0, None):
        return False
    cores = nav.get("hardwareConcurrency")
    if cores is not None and (isinstance(cores, bool)
                              or not isinstance(cores, int)
                              or not 2 <= cores <= 32):
        return False
    headers = fingerprint.get("headers") or {}
    header_uas = headers.get("user-agent") if isinstance(
        headers, dict) else None
    if isinstance(header_uas, list) and header_uas \
            and ua not in header_uas:
        return False
    screen = fingerprint.get("screen") or {}
    width, height = screen.get("width"), screen.get("height")
    if not isinstance(width, int) or not isinstance(height, int):
        return False
    if not (800 <= width <= 7680 and 600 <= height <= 4320):
        return False
    if not 1.2 <= width / height <= 3.6:
        return False
    if screen.get("colorDepth") not in (24, 30, None):
        return False
    window = fingerprint.get("window") or {}
    if isinstance(window, dict):
        outer_w, outer_h = window.get("outerWidth"), \
            window.get("outerHeight")
        inner_w, inner_h = window.get("innerWidth"), \
            window.get("innerHeight")
        if outer_w and outer_w > width:
            return False
        if outer_h and outer_h > height:
            return False
        if inner_w and outer_w and inner_w > outer_w:
            return False
        if inner_h and outer_h and inner_h > outer_h:
            return False
    gpu = fingerprint.get("gpu") or {}
    renderer = str(gpu.get("renderer") or "") if isinstance(
        gpu, dict) else ""
    if renderer:
        if os_name == "macos" and any(
                t in renderer for t in ("NVIDIA", "Adreno",
                                        "Direct3D")):
            return False
        if os_name in ("windows", "linux") and "Apple" in renderer:
            return False
        if os_name == "linux" and ("Direct3D" in renderer
                                   or "Metal" in renderer):
            return False
        if os_name == "windows" and "Metal" in renderer:
            return False
    return True


def draw_identity(os_name: str = "windows", persona: dict = None) -> dict:
    """Draw a fresh Camoufox identity for ``os_name`` (sanitized).

    Uses the vendored fpgen generator — the same draw the vendored
    Camoufox would make unpinned at launch, except we keep it.
    Phase 2 / A12: when a persona is given, the draw is constrained
    to the persona screen (exact bound) and core count where fpgen
    allows, so dashboard, pin and browser start in agreement
    instead of diverging by construction (A6). Constraints are
    best-effort: an unsatisfiable draw falls back unconstrained
    rather than failing the launch.
    """
    from camoufox.fingerprints import Screen, generate_fingerprint
    normalized = _normalize_os(os_name)
    screen = (persona or {}).get("screen") or {}
    kwargs = {}
    if screen.get("width") and screen.get("height"):
        kwargs["screen"] = Screen(
            min_width=int(screen["width"]),
            max_width=int(screen["width"]),
            min_height=int(screen["height"]),
            max_height=int(screen["height"]))
    cores = (persona or {}).get("hardware_concurrency")
    # fpgen's Screen bound is probabilistic, not hard (observed
    # 1/10 draws at 2560 wide under an exact 1920 bound), so retry
    # until the drawn screen actually matches the persona; keep
    # the best-scoring draw if none does.
    want_w = int(screen["width"]) if screen.get("width") else None
    want_h = int(screen["height"]) if screen.get("height") else None

    def score(candidate):
        scr = candidate.get("screen") or {}
        nav = candidate.get("navigator") or {}
        points = 0
        if want_w and scr.get("width") == want_w:
            points += 2
        if want_h and scr.get("height") == want_h:
            points += 2
        if cores and nav.get("hardwareConcurrency") == int(cores):
            points += 1
        return points

    best = None
    for _attempt in range(12):
        drawn = None
        if cores:
            try:
                drawn = generate_fingerprint(
                    os=[normalized],
                    **dict(kwargs,
                           **{"navigator.hardwareConcurrency":
                              lambda v, c=int(cores): v == c}))
            except Exception:
                drawn = None
        if drawn is None:
            drawn = generate_fingerprint(os=[normalized], **kwargs)
        if best is None or score(drawn) > score(best):
            best = drawn
        if score(best) >= (4 if want_w else 0) + (1 if cores else 0):
            break
    drawn = sanitize_identity(best)
    if persona and score(best) < (4 if want_w else 0) + (1 if cores else 0):
        log.warning("[PIN] fpgen draw missed persona constraints "
                    "(screen=%sx%s cores=%s); healing pin to persona",
                    want_w, want_h, cores)
    return _freeze_identity_seed(_heal_pin_to_persona(drawn, persona))


def load_pinned_identity(profile_dir: str):
    """Load the pinned identity from ``profile_dir``, or None.

    Never raises: a missing/corrupt file means "not pinned yet".
    """
    try:
        with open(pinned_path(profile_dir), encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def save_pinned_identity(profile_dir: str, fingerprint: dict) -> str:
    """Persist ``fingerprint`` as the profile's pin (atomic write).

    Returns the file path. The identity carries no credentials, but
    the file is still written 0600 like other profile state.
    """
    os.makedirs(profile_dir, exist_ok=True)
    path = pinned_path(profile_dir)
    fd, tmp = tempfile.mkstemp(dir=profile_dir, prefix=".fingerprint-",
                               suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(fingerprint, fh)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    return path


def refresh_pin_version(profile_dir: str, major=None) -> dict:
    """Refresh ONLY the browser-version fields of a pin (Lane F).

    After a Camoufox update the pinned UA trails the installed binary
    and the validator blocks launch; the old remedies were override
    or regenerate (a whole new machine). A real PC just updates its
    browser: rewrite the ``rv:<major>.0`` / ``Firefox/<major>.0``
    tokens in the known version-bearing fields (navigator.userAgent,
    platformInfo, headers.user-agent) and keep every hardware
    identity field byte-identical.

    ``major`` defaults to the installed Camoufox major. Returns
    ``{"refreshed": bool, "from_major": int|None, "to_major": ...,
    "changed_fields": [...]}``; never raises for a missing pin or
    unknown installed version (refreshed=False with a reason).
    """
    import re
    pin = load_pinned_identity(profile_dir)
    if not pin:
        return {"refreshed": False, "reason": "no pinned identity"}
    if major is None:
        try:
            from src.browser.launcher import installed_firefox_version
            installed = installed_firefox_version()
        except Exception:
            installed = None
        if not installed:
            return {"refreshed": False,
                    "reason": "installed browser version unknown"}
        major = installed[0]
    major = int(major)
    nav = pin.get("navigator") or {}
    match = re.search(r"Firefox/(\d+)(?:\.\d+)*",
                      nav.get("userAgent") or "")
    from_major = int(match.group(1)) if match else None
    if from_major == major:
        return {"refreshed": False, "from_major": from_major,
                "to_major": major, "reason": "already current"}

    def _rewrite(text):
        # Full token (M11: Firefox/156.0.1 became Firefox/<new>.0.1).
        text = re.sub(r"Firefox/\d+(?:\.\d+)*",
                      "Firefox/%d.0" % major, text)
        return re.sub(r"rv:\d+(?:\.\d+)*", "rv:%d.0" % major, text)

    changed = []
    if isinstance(nav.get("userAgent"), str):
        new_ua = _rewrite(nav["userAgent"])
        if new_ua != nav["userAgent"]:
            nav = dict(nav)
            nav["userAgent"] = new_ua
            pin["navigator"] = nav
            changed.append("navigator.userAgent")
    if isinstance(pin.get("platformInfo"), str):
        new_info = _rewrite(pin["platformInfo"])
        if new_info != pin["platformInfo"]:
            pin["platformInfo"] = new_info
            changed.append("platformInfo")
    headers = pin.get("headers")
    if isinstance(headers, dict) \
            and isinstance(headers.get("user-agent"), list):
        new_agents = [_rewrite(a) if isinstance(a, str) else a
                      for a in headers["user-agent"]]
        if new_agents != headers["user-agent"]:
            headers = dict(headers)
            headers["user-agent"] = new_agents
            pin["headers"] = headers
            changed.append("headers.user-agent")
    if not changed:
        return {"refreshed": False, "from_major": from_major,
                "to_major": major, "reason": "no version fields found"}
    save_pinned_identity(profile_dir, pin)
    return {"refreshed": True, "from_major": from_major,
            "to_major": major, "changed_fields": changed}


def ensure_pinned_identity(profile_dir: str, os_name: str = "windows",
                           persona: dict = None) -> dict:
    """Return the profile's pinned identity, drawing+persisting if needed.

    An existing valid pin for the same OS is reused (healed to the
    persona screen/cores and clamped to possible geometry). A
    missing/corrupt/OS-mismatched pin is redrawn; a corrupt file is
    backed up and logged first (M11: silent redraw = silent new
    identity).
    """
    normalized = _normalize_os(os_name)
    existing = load_pinned_identity(profile_dir)
    if existing is not None and _is_valid_pin(existing, normalized,
                                              persona):
        healed = _freeze_identity_seed(_heal_pin_to_persona(
            sanitize_identity(existing), persona))
        if healed != existing:
            save_pinned_identity(profile_dir, healed)
        return _refresh_version_and_reload(profile_dir, normalized,
                                           healed)
    if existing is None and os.path.isfile(pinned_path(profile_dir)):
        try:
            import time
            backup = "%s.corrupt-%d" % (pinned_path(profile_dir),
                                        int(time.time()))
            os.replace(pinned_path(profile_dir), backup)
            log.warning("[PIN] corrupt pinned identity in %s; backed "
                        "up to %s and redrawing", profile_dir, backup)
        except OSError as exc:
            log.warning("[PIN] corrupt pin backup failed: %s", exc)
    elif existing is not None:
        log.warning("[PIN] pinned identity contradicts persona/OS "
                    "in %s; redrawing", profile_dir)
    fresh = draw_identity(normalized, persona=persona)
    save_pinned_identity(profile_dir, fresh)
    return _refresh_version_and_reload(profile_dir, normalized, fresh)


def _refresh_version_and_reload(profile_dir, normalized_os, fallback):
    """Browser-version refresh (Lane F) + reload, or ``fallback``.

    Keep the hardware identity, move only version fields to the
    installed binary so a Camoufox update (or a fresh fpgen draw
    trailing releases) never forces block/regenerate. Applied on
    fresh draws too, so first and subsequent ensures agree verbatim.
    """
    try:
        result = refresh_pin_version(profile_dir)
        if result.get("refreshed"):
            refreshed = load_pinned_identity(profile_dir)
            if refreshed is not None \
                    and _is_valid_pin(refreshed, normalized_os):
                return sanitize_identity(refreshed)
    except Exception:
        pass
    return fallback


def repin_identity(profile_dir: str, os_name: str = "windows",
                   persona: dict = None) -> dict:
    """Force a fresh identity draw and persist it (regeneration)."""
    normalized = _normalize_os(os_name)
    fresh = draw_identity(normalized, persona=persona)
    save_pinned_identity(profile_dir, fresh)
    return _refresh_version_and_reload(profile_dir, normalized, fresh)


def _presented_gpu_fonts(pin):
    """(vendor, renderer, fonts) the vendor will actually present.

    fpgen.yml does not map pin gpu/allFonts; launch_options samples
    GPU + font subset seeded by the pin's frozen identity seed
    (Lane A; legacy salt-derived seed for an unmigrated pin).
    Recompute that draw so dashboard/gate/health compare the
    presented device, not pin fiction (F3/F14). (None,None,None)
    on any failure; callers fall back to pin fields.
    """
    try:
        from camoufox.fingerprints import (
            _generate_random_font_subset, from_fpgen,
            pinned_identity_seed)
        from camoufox.webgl import sample_webgl_for_screen
        config = from_fpgen(copy.deepcopy(pin))
        seed = pinned_identity_seed(pin)
        if seed is None:
            seed = _legacy_identity_seed(pin)
        plat = config.get("navigator.platform") or ""
        os_key = "mac" if plat == "MacIntel" else \
            "win" if plat == "Win32" else "lin"
        os_name = {"mac": "macos", "win": "windows",
                   "lin": "linux"}[os_key]
        webgl_fp = sample_webgl_for_screen(
            os_key, config.get("screen.width"),
            config.get("screen.height"), seed=seed,
            cores=config.get("navigator.hardwareConcurrency"))
        fonts = _generate_random_font_subset(os_name, seed=seed)
        return (webgl_fp.get("webGl:vendor"),
                webgl_fp.get("webGl:renderer"), fonts)
    except Exception as exc:
        log.debug("[PIN] presented GPU/fonts recompute failed: %s", exc)
        return None, None, None


def pinned_display_fields(profile_dir: str):
    """Flat display fields for the pinned identity, or None if unpinned.

    Display = applied (F3/F14): cores are the pin value (launcher
    sets pin_cpu_cores=True; the old host-snap estimate caused
    permanent false drift), GPU/fonts are the vendor-sampled
    presented values recomputed from the pin salt. Geo fields stay
    dynamic and are absent.
    """
    pin = load_pinned_identity(profile_dir)
    if not pin:
        return None
    pin = _clamp_window(_sanitize_plugins_fonts(copy.deepcopy(pin)))
    nav = pin.get("navigator") or {}
    screen = pin.get("screen") or {}
    fields = {}
    if nav.get("userAgent"):
        ua = nav["userAgent"]
        try:
            from src.browser.launcher import installed_firefox_version
            installed = installed_firefox_version()
        except Exception:
            installed = None
        if installed:
            import re
            full = str(installed[1]) if len(installed) > 1 \
                and installed[1] else "%d.0" % installed[0]
            ua = re.sub(r"Firefox/\d+(?:\.\d+)*",
                        "Firefox/%s" % full, ua)
            ua = re.sub(r"rv:\d+(?:\.\d+)*",
                        "rv:%d.0" % installed[0], ua)
        fields["user_agent"] = ua
    if nav.get("platform"):
        fields["platform"] = nav["platform"]
    if nav.get("hardwareConcurrency") is not None:
        pin_cores = nav["hardwareConcurrency"]
        fields["pinned_hardware_concurrency"] = pin_cores
        # Presented cores = vendor formula (F14): snap
        # min(pin, host affinity count) down into plausible counts
        # (pin_cpu_cores on). Old estimate used os.cpu_count and a
        # different table -> permanent false drift (pin 6 shown 4,
        # presented 6); pin alone overstates on small hosts
        # (pin 16 presented 4 on a 4-core host, verified live).
        try:
            host = len(os.sched_getaffinity(0))
        except Exception:
            host = os.cpu_count() or pin_cores
        plausible = (4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 28, 32)
        target = min(int(pin_cores), int(host))
        allowed = [c for c in plausible if c <= target]
        fields["hardware_concurrency"] = \
            allowed[-1] if allowed else plausible[0]
    fields["touch_points"] = 0
    fields["do_not_track"] = nav.get("doNotTrack") == "1"
    if screen.get("width") and screen.get("height"):
        fields["screen"] = {"width": screen["width"],
                            "height": screen["height"]}
        fields["screen_avail"] = {
            "width": screen.get("availWidth") or screen["width"],
            "height": screen.get("availHeight") or screen["height"]}
    if screen.get("colorDepth") is not None:
        fields["color_depth"] = screen["colorDepth"]
    vendor, renderer, fonts = _presented_gpu_fonts(pin)
    gpu = pin.get("gpu") or {}
    fields["webgl_vendor"] = vendor or gpu.get("vendor")
    if renderer:
        renderer = str(renderer).removesuffix(", or similar").strip()
    fields["webgl_renderer"] = renderer or (
        str(gpu["renderer"]).removesuffix(", or similar").strip()
        if gpu.get("renderer") else None)
    if fields["webgl_vendor"] is None:
        del fields["webgl_vendor"]
    if fields["webgl_renderer"] is None:
        del fields["webgl_renderer"]
    window = pin.get("window") or {}
    if window.get("innerWidth") and window.get("innerHeight"):
        fields["viewport"] = {"width": window["innerWidth"],
                              "height": window["innerHeight"]}
    if window.get("outerWidth") and window.get("outerHeight"):
        fields["window_outer"] = {"width": window["outerWidth"],
                                  "height": window["outerHeight"]}
    # fpgen.yml does not map DPR; presented DPR is 1 on Camoufox
    # regardless of the drawn pin value (F14/F17).
    fields["device_pixel_ratio"] = 1
    plugins = pin.get("plugins")
    if isinstance(plugins, dict) and isinstance(
            plugins.get("plugins"), list):
        fields["plugins"] = [
            str(x.get("name") or x) if isinstance(x, dict) else str(x)
            for x in plugins["plugins"]]
    fields["device_memory"] = None
    fields["fonts"] = fonts
    fields["canvas_seed"] = None
    return fields or None


def pin_gate_persona(persona: dict, profile_dir: str = None,
                     pin: dict = None) -> dict:
    """Persona merged with presented pin fields, for the gate (F3).

    Launcher wiring (one line, after ensure_pinned_identity):
    ``enforce_launch_gate(pin_gate_persona(effective, user_data_dir))``
    instead of gating the stored persona. Geo/mode fields come
    from ``persona`` (pass the effective copy); hardware identity
    comes from the pin display. None display fields never erase
    persona values the validator needs (device_memory/canvas_seed).
    """
    merged = copy.deepcopy(persona or {})
    if pin is not None:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            save_pinned_identity(tmp, pin)
            display = pinned_display_fields(tmp) or {}
    elif profile_dir:
        display = pinned_display_fields(profile_dir) or {}
    else:
        display = {}
    for key in ("user_agent", "platform", "hardware_concurrency",
                "touch_points", "screen", "color_depth",
                "webgl_vendor", "webgl_renderer", "viewport",
                "device_pixel_ratio", "fonts"):
        if display.get(key) is not None:
            merged[key] = display[key]
    return merged


def camoufox_webgl_config(persona: dict):
    """Recorded (vendor, renderer) pair for the persona GPU, or None.

    Launcher wiring: pass as ``webgl_config=`` to Camoufox launch
    kwargs so a persona GPU edit is applied instead of the
    salt-sampled GPU (F3). None when the persona model has no
    recorded Firefox pair on this OS (sampled GPU then presents
    and display shows it truthfully).
    """
    try:
        from camoufox.webgl import firefox_gpus
    except Exception:
        return None
    os_key = {"windows": "win", "macos": "mac",
              "linux": "lin"}.get(
                  str((persona or {}).get("os") or "").lower())
    if not os_key:
        return None
    want_vendor = str(persona.get("webgl_vendor") or "")
    want_renderer = str(persona.get("webgl_renderer") or "")
    if not want_renderer:
        return None
    try:
        pairs = firefox_gpus(os_key)
    except Exception:
        return None
    if (want_vendor, want_renderer) in pairs:
        return want_vendor, want_renderer
    # Match by GPU model token inside recorded renderer strings.
    import re
    model = re.sub(r"^ANGLE \([^,]+,\s*(ANGLE Metal Renderer:\s*)?",
                   "", want_renderer)
    model = re.sub(r"( Direct3D11.*|, OpenGL.*|, Unspecified.*|"
                   r"/PCIe/SSE2|\))$", "", model).strip()
    if not model:
        return None
    for vendor, renderer in sorted(pairs):
        if model in renderer:
            return vendor, renderer
    return None


def regenerate_fingerprint_fields(persona: dict, profile_dir: str = None,
                                  rng=None) -> dict:
    """Flat-schema fingerprint regeneration (plan item #20).

    Returns a dict of TOP-LEVEL persona fields to merge into the
    stored persona (``manager.update(name, **fields)``). The old GUI/v1
    code wrote a nested ``fields["fingerprint"]`` dict that flat
    personas never read, so rotation silently did nothing.

    For Camoufox personas with a ``profile_dir``, the pinned identity
    is also redrawn (``fingerprint.json`` re-pinned) and the returned
    display fields reflect the new pin, so persona, dashboard and
    browser agree after regeneration.

    Timezone/locale/geolocation are preserved when a proxy is attached
    (geosync owns them; a random redraw would contradict the exit IP).
    Name/OS/engine/proxy/startup fields are never touched.
    """
    from src.fingerprints.generator import generate_persona

    engine = str(persona.get("engine") or "camoufox").strip().lower()
    gen_engine = {"camoufox": "firefox", "patchright": "chromium"}.get(
        engine, "firefox")
    os_name = _normalize_os(persona.get("os") or "windows")
    fresh = generate_persona(persona.get("name") or "profile", os=os_name,
                             engine=gen_engine, rng=rng)
    fields = {key: fresh[key] for key in REGENERATED_FIELDS if key in fresh}
    fields["touch_points"] = 0
    if persona.get("proxy"):
        # Geosync owns geo under a proxy: preserve the whole trio
        # (H6: geolocation was preserved while tz/locale redrew).
        for key in ("timezone", "locale", "geolocation"):
            if persona.get(key) is not None:
                fields[key] = persona[key]
    else:
        # No proxy: fresh tz/locale AND matching geolocation.
        fields["geolocation"] = fresh.get("geolocation")
    if engine == "camoufox" and profile_dir:
        repin_identity(profile_dir, os_name,
                       persona=dict(persona, **fields))
        display = pinned_display_fields(profile_dir)
        if display:
            # Display labels are NOT persona data (H6): None
            # fonts/canvas_seed/device_memory, the host-snapped
            # cores estimate, screen_avail/window_outer and the
            # pinned_* annotations must never be persisted. Only
            # presented-truth fields merge; fresh fonts/seed/memory
            # and pin cores stand.
            for key in ("user_agent", "platform", "screen",
                        "color_depth", "webgl_vendor",
                        "webgl_renderer"):
                if display.get(key) is not None:
                    fields[key] = display[key]
            screen = fields.get("screen")
            if screen:
                fields["viewport"] = {
                    "width": screen["width"],
                    "height": max(400, screen["height"] - 86),
                }
    # Explicit languages must not go stale vs the regenerated
    # locale: the stored list was written for the old language,
    # and merging these fields would otherwise keep it verbatim
    # (validator-incoherent, old language presented as fallback).
    # A list already headed by the new locale is left untouched.
    explicit = persona.get("languages")
    if explicit and fields.get("locale") \
            and str(explicit[0]).strip() != fields["locale"]:
        from src.fingerprint.client_hints import derive_languages
        fields["languages"] = derive_languages(
            {"locale": fields["locale"], "language_mode": "custom"})
    # Belt-and-braces: regeneration never persists None identity.
    return {k: v for k, v in fields.items() if v is not None}


def _persona_dnt(persona) -> bool:
    try:
        from src.fingerprint.client_hints import parse_bool
        return bool(parse_bool((persona or {}).get("do_not_track")))
    except Exception:
        return bool((persona or {}).get("do_not_track"))


def pin_health_expected(persona: dict, profile_dir: str) -> dict:
    """Expected presented identity for Camoufox health (F14).

    Launcher wiring: _identity_health compares observed against
    this (GPU/fonts/DPR/viewport/avail/colorDepth + effective
    locale/timezone/languages) instead of UA/platform/screen/
    cores only, and random_fingerprint passes its drawn pin via
    pin_gate_persona(persona, pin=drawn) to gate the drawn
    identity instead of comparing nothing.
    """
    display = pinned_display_fields(profile_dir) or {}
    try:
        from src.fingerprint.effective import (
            is_effective_persona, resolve_effective_persona)
        eff = persona if is_effective_persona(persona) else \
            resolve_effective_persona(persona)
    except Exception:
        eff = persona or {}
    screen = display.get("screen") or {}
    avail = display.get("screen_avail") or {}
    viewport = display.get("viewport") or {}
    return {
        "userAgent": display.get("user_agent"),
        "platform": display.get("platform"),
        "hardwareConcurrency": display.get("hardware_concurrency"),
        "maxTouchPoints": 0,
        "screenWidth": screen.get("width"),
        "screenHeight": screen.get("height"),
        "screenAvailWidth": avail.get("width"),
        "screenAvailHeight": avail.get("height"),
        "colorDepth": display.get("color_depth"),
        "devicePixelRatio": display.get("device_pixel_ratio"),
        # innerWidth/innerHeight deliberately NOT expected:
        # actual window size (maximized/restored/user resize)
        # is noise, not identity drift (Dec 20 log). Screen
        # and avail dimensions above still pin the display.
        "webglVendor": display.get("webgl_vendor"),
        "webglRenderer": display.get("webgl_renderer"),
        "fonts": display.get("fonts"),
        # Presented geo wins: exit-derived de-DE/Berlin is the
        # intentional identity, stored en-IE/Dublin is stale
        # (Dec 20 drift alarm). Re-baseline, don't alarm.
        "language": (persona or {}).get("_presented_locale")
                    or eff.get("locale"),
        "languages": (persona or {}).get("_presented_languages")
                     or eff.get("languages"),
        "timezone": None if eff.get("_timezone_real")
                    else (persona or {}).get(
                        "_presented_timezone")
                    or eff.get("timezone"),
        # DNT presents from the persona toggle (launcher config),
        # never from the pin -- the pin value is frozen/inert.
        "doNotTrack": "1" if _persona_dnt(persona)
                      else "unspecified",
    }
