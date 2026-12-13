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
    _clamp_window(clean)
    gpu = clean.get("gpu")
    if isinstance(gpu, dict) and isinstance(gpu.get("renderer"), str):
        # fpgen's literal ", or similar" suffix is not a renderer
        # any browser presents (H4); strip it from the pin.
        gpu["renderer"] = gpu["renderer"].removesuffix(
            ", or similar").strip()
    return clean


_AVAIL_TRIM = {"windows": 48, "macos": 25, "linux": 0}
_PLATFORM_FOR_OS = {"windows": "Win32", "macos": "MacIntel",
                    "linux": "Linux x86_64"}


def _clamp_window(pin):
    """Make pin screen/window geometry physically possible (H4).

    fpgen draws outerHeight > screen height with screenY pushing
    the window off-screen (1751x1100 on 1920x1080, y=112), and
    availHeight varies between draws of one screen. Clamp outer to
    avail, inner to outer minus chrome, position on-screen, and
    pin availHeight deterministically per OS. Deterministic
    geometry also stabilizes the vendor identity seed (screen is
    a seed input; varying geometry redraws fonts/canvas per launch).
    """
    screen = pin.get("screen")
    if not isinstance(screen, dict):
        return pin
    width, height = screen.get("width"), screen.get("height")
    if not width or not height:
        return pin
    os_name = {"Windows": "windows", "MacOS": "macos",
               "Linux": "linux"}.get(pin.get("os"), "windows")
    if not screen.get("availWidth") or screen["availWidth"] > width:
        screen["availWidth"] = width
    avail_h = screen.get("availHeight")
    if not avail_h or avail_h > height or avail_h < height - 120:
        screen["availHeight"] = height - _AVAIL_TRIM[os_name]
    screen["availLeft"] = 0
    screen["availTop"] = _AVAIL_TRIM[os_name] \
        if os_name == "macos" else 0
    window = pin.get("window")
    if isinstance(window, dict):
        avail_w, avail_h = screen["availWidth"], screen["availHeight"]
        if window.get("outerWidth"):
            window["outerWidth"] = min(int(window["outerWidth"]), avail_w)
        if window.get("outerHeight"):
            window["outerHeight"] = min(int(window["outerHeight"]),
                                         avail_h)
        if window.get("innerWidth") and window.get("outerWidth"):
            window["innerWidth"] = min(int(window["innerWidth"]),
                                        int(window["outerWidth"]))
        if window.get("innerHeight") and window.get("outerHeight"):
            chrome = max(40, int(window["outerHeight"])
                         - int(window["innerHeight"]))
            window["innerHeight"] = max(
                200, int(window["outerHeight"]) - chrome)
        if window.get("outerWidth"):
            window["screenX"] = max(0, min(
                int(window.get("screenX") or 0),
                width - int(window["outerWidth"])))
        if window.get("outerHeight"):
            window["screenY"] = max(0, min(
                int(window.get("screenY") or 0),
                avail_h - int(window["outerHeight"])))
    match = pin.get("matchMedia")
    if isinstance(match, dict) and isinstance(
            match.get("screenQuery"), dict):
        match["screenQuery"] = {"width": width, "height": height}
    return pin


def _heal_pin_to_persona(pin, persona):
    """Align pin screen/cores/platform with the persona (M11).

    The validator gates the persona while the browser presents the
    pin; after a persona edit the two must not contradict. Screen
    and cores are healed in place (hardware identity otherwise
    byte-identical); an OS/platform contradiction is NOT healed
    here -- _is_valid_pin rejects it and the pin redraws.
    """
    if not persona:
        return pin
    screen = persona.get("screen") or {}
    if screen.get("width") and screen.get("height"):
        pin_screen = pin.setdefault("screen", {})
        pin_screen["width"] = int(screen["width"])
        pin_screen["height"] = int(screen["height"])
    cores = persona.get("hardware_concurrency")
    if cores:
        pin.setdefault("navigator", {})["hardwareConcurrency"] = int(cores)
    return _clamp_window(pin)


def _is_valid_pin(fingerprint, os_name: str, persona=None) -> bool:
    """True when ``fingerprint`` is a usable pin for ``os_name``.

    Persona-aware (M11): a pin whose platform contradicts the
    persona OS is rejected (redraw), not presented verbatim while
    the validator gates a different device.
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
    screen = fingerprint.get("screen") or {}
    return bool(screen.get("width") and screen.get("height"))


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
    return _heal_pin_to_persona(drawn, persona)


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
        healed = _heal_pin_to_persona(sanitize_identity(existing),
                                      persona)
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


def pinned_display_fields(profile_dir: str):
    """Flat display fields for the pinned identity, or None if unpinned.

    For the dashboard/persona view (``src/gui/server.py`` integration):
    merge these over the persona's stored fingerprint fields so what
    the dashboard shows is the identity the browser actually presents.
    Geo fields (timezone/locale) are deliberately absent — they stay
    dynamic and belong to the persona/geoip resolution.
    """
    pin = load_pinned_identity(profile_dir)
    if not pin:
        return None
    nav = pin.get("navigator") or {}
    screen = pin.get("screen") or {}
    fields = {}
    if nav.get("userAgent"):
        ua = nav["userAgent"]
        # Camoufox rewrites the drawn UA's Firefox major to the
        # installed binary's at launch (fpgen draws trail releases);
        # display the UA the browser will actually present.
        try:
            from src.browser.launcher import installed_firefox_version
            installed = installed_firefox_version()
        except Exception:
            installed = None
        if installed:
            import re
            ua = re.sub(r"Firefox/\d+(?:\.\d+)*",
                        "Firefox/%d.0" % installed[0], ua)
            ua = re.sub(r"rv:\d+(?:\.\d+)*",
                        "rv:%d.0" % installed[0], ua)
        fields["user_agent"] = ua
    if nav.get("platform"):
        fields["platform"] = nav["platform"]
    if nav.get("hardwareConcurrency") is not None:
        # Presented cores: Camoufox keeps the pin value only when
        # the host can pin that many cores (pin_cpu_cores on);
        # otherwise it reports the host count snapped down to a
        # plausible desktop value (observed pin 8 -> presented 4 on
        # a 4-core VM). Display the presented estimate so
        # dashboard = browser; keep the pin value alongside.
        pin_cores = nav["hardwareConcurrency"]
        fields["pinned_hardware_concurrency"] = pin_cores
        try:
            from camoufox.fingerprints import PLAUSIBLE_CORE_COUNTS
            plausible = tuple(PLAUSIBLE_CORE_COUNTS)
        except Exception:
            plausible = (2, 4, 6, 8, 12, 16, 20)
        host = os.cpu_count() or pin_cores
        target = min(int(pin_cores), int(host))
        allowed = [c for c in plausible if c <= target]
        fields["hardware_concurrency"] = (
            allowed[-1] if allowed else plausible[0])
    fields["touch_points"] = 0
    if screen.get("width") and screen.get("height"):
        fields["screen"] = {"width": screen["width"],
                            "height": screen["height"]}
    if screen.get("colorDepth") is not None:
        fields["color_depth"] = screen["colorDepth"]
    # Phase 2 / A6: GPU + viewport from the pin too — these rows
    # previously showed persona values the browser never presented.
    gpu = pin.get("gpu") or {}
    if gpu.get("vendor"):
        fields["webgl_vendor"] = gpu["vendor"]
    if gpu.get("renderer"):
        fields["webgl_renderer"] = str(gpu["renderer"]).removesuffix(
            ", or similar").strip()
    window = pin.get("window") or {}
    # Viewport is the INNER size (H4/M11: outer dims were labelled
    # viewport and could exceed the screen). Outer stays available
    # under its own name; both are clamped to possible geometry.
    clamped = _clamp_window(copy.deepcopy(pin))
    cwindow = clamped.get("window") or {}
    if cwindow.get("innerWidth") and cwindow.get("innerHeight"):
        fields["viewport"] = {"width": cwindow["innerWidth"],
                              "height": cwindow["innerHeight"]}
    elif cwindow.get("outerWidth") and cwindow.get("outerHeight"):
        fields["viewport"] = {"width": cwindow["outerWidth"],
                              "height": cwindow["outerHeight"]}
    if cwindow.get("outerWidth") and cwindow.get("outerHeight"):
        fields["window_outer"] = {"width": cwindow["outerWidth"],
                                  "height": cwindow["outerHeight"]}
    if screen.get("availWidth") and screen.get("availHeight"):
        fields["screen_avail"] = {"width": screen["availWidth"],
                                  "height": screen["availHeight"]}
    # Fields the pin governs but does not enumerate: presented
    # values are derived from the pin salt at launch (fonts,
    # voices, canvas/audio seeds); Firefox has no deviceMemory.
    # The dashboard labels these instead of showing persona fiction.
    fields["device_memory"] = None
    fields["fonts"] = None
    fields["canvas_seed"] = None
    return fields or None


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
                    "height": max(400, screen["height"] - 80),
                }
    # Belt-and-braces: regeneration never persists None identity.
    return {k: v for k, v in fields.items() if v is not None}
