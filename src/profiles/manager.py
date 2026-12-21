"""Profile management for the anti-detect browser.

Stores browser "personas" (fingerprints + settings) in a local SQLite database
at ``~/.antidetect-browser/profiles.db``.

Storage layout
--------------
The ``profiles`` table is:

    name TEXT PRIMARY KEY
    os TEXT
    timezone TEXT
    locale TEXT
    created_at TEXT          -- UTC ISO-8601 timestamp
    fingerprint_json TEXT    -- the persona dict serialized as JSON
    client_tag TEXT          -- agency client label (added via migration)
    template TEXT            -- template name the profile was built from
    engine TEXT              -- browser engine: 'camoufox' (default) or
                             -- 'patchright' (added via migration)

``name``, ``os``, ``timezone``, ``locale``, ``client_tag``, ``template``
and ``engine``
exist as real columns so personas are queryable by those attributes without
parsing JSON.  Everything else lives inside ``fingerprint_json`` (the three
meta keys are deliberately kept OUT of the JSON blob to avoid duplication).
``get()``/``list()`` rebuild the full persona dict from ``fingerprint_json``
(overlaid with the authoritative ``name`` column, plus ``client_tag``,
``template`` and ``engine`` restored from their columns), so the returned
dict always
contains every contract key.
"""

import src._vendor  # noqa: F401  -- enables vendored imports

import datetime
import json
import logging
import os
import secrets
import shutil
import sqlite3

from src import paths as _paths

_VALID_OS = ("windows", "macos", "linux")

#: Browser engines a profile may use. ``'camoufox'`` (Firefox-based) is
#: the default; ``'patchright'`` selects the Chromium engine.
_VALID_ENGINES = ("camoufox", "patchright")

#: profile engine value -> persona generator engine family.
_ENGINE_GENERATOR_MAP = {"camoufox": "firefox", "patchright": "chromium"}

_DEFAULT_TIMEZONES = {
    "windows": "America/New_York",
    "macos": "America/Los_Angeles",
    "linux": "America/New_York",  # en-US default locale -> keep region consistent
}

_CHROME_HEIGHT = 80  # pixels reserved for browser chrome (viewport < screen)

_log = logging.getLogger(__name__)


def _ua_os_family(user_agent):
    """OS family named by a UA string, or None when unrecognised."""
    ua = user_agent or ""
    if "Windows NT" in ua:
        return "windows"
    if "Macintosh" in ua or "Mac OS X" in ua:
        return "macos"
    if "Linux" in ua or "X11" in ua:
        return "linux"
    return None


def _ua_browser_family(user_agent):
    """Browser family named by a UA string, or None."""
    ua = user_agent or ""
    if "Firefox/" in ua:
        return "firefox"
    if "Chrome/" in ua or "Chromium/" in ua:
        return "chromium"
    return None


def _ua_is_sane(user_agent, want_family):
    """True when the UA passes the validator's family sanity tier.

    Mirrors ``ua_firefox_sane`` / ``ua_chrome_sane`` (major >= 100,
    rv: agrees with Firefox/, no HeadlessChrome leak token) so a
    stored UA our own generator could never have produced is
    repaired instead of hard-blocking the launch.
    """
    import re
    ua = user_agent or ""
    if want_family == "chromium":
        if "HeadlessChrome" in ua:
            return False
        m = re.search(r"Chrome/(\d+)", ua)
        return bool(m) and int(m.group(1)) >= 100
    m = re.search(r"Firefox/(\d+)", ua)
    if not m or int(m.group(1)) < 100:
        return False
    rv = re.search(r"rv:(\d+)\.0", ua)
    return not rv or int(rv.group(1)) == int(m.group(1))


def _coerce_ua_coherence(persona, engine):
    """Regenerate a UA that contradicts the persona OS / engine.

    The create form auto-filled a Linux UA, then the OS pill was
    switched to Windows without regenerating — the mismatched UA was
    persisted verbatim (overrides win) and presented at launch.
    A UA whose OS token or browser family contradicts the persona
    can never be a deliberate identity, so replace it with a fresh
    coherent one and log loudly. Matching custom UAs are untouched.
    Returns True when the persona was changed.
    """
    ua = persona.get("user_agent")
    os_name = persona.get("os")
    if os_name not in _VALID_OS:
        return False
    want_family = _ENGINE_GENERATOR_MAP.get(engine, "firefox")
    # An unrecognised UA (no OS/browser family at all, e.g. a
    # deliberate custom string) is left verbatim — clone/copy must
    # round-trip it; the launch gate + override own that case.
    # Repair only recognised contradictions and recognised-family
    # UAs that fail sanity (stale major, rv mismatch, headless leak).
    if (ua and _ua_os_family(ua) in (None, os_name)
            and _ua_browser_family(ua) in (None, want_family)
            and (_ua_browser_family(ua) is None
                 or _ua_is_sane(ua, want_family))):
        return False
    from src.fingerprints.generator import (chrome_user_agent,
                                            firefox_user_agent)
    persona["user_agent"] = (
        chrome_user_agent(os_name) if want_family == "chromium"
        else firefox_user_agent(os_name))
    _log.warning(
        "[UA] repaired profile %r: user_agent contradicted os=%s "
        "engine=%s; regenerated coherent UA %r",
        persona.get("name"), os_name, engine, persona["user_agent"])
    return True


_GPU_FAMILIES = ("NVIDIA", "Intel", "AMD", "Apple", "Qualcomm")


def _gpu_family(text):
    for fam in _GPU_FAMILIES:
        if fam.lower() in (text or "").lower():
            return fam
    return None


def _coerce_webgl_coherence(persona, engine):
    """Repair a vendor/renderer pair that contradicts itself/engine.

    The create form always sent its default vendor dropdown value
    ("Google Inc. (Intel)") even with an empty renderer, so the
    generated renderer (e.g. NVIDIA GTX 1650) paired with an Intel
    Chrome-form vendor on a Firefox profile. On family mismatch or
    wrong engine form, replace the pair from the generator pool
    for this OS+engine, preferring the renderer's GPU family.
    """
    vendor = persona.get("webgl_vendor") or ""
    renderer = persona.get("webgl_renderer") or ""
    os_name = persona.get("os")
    if not vendor or not renderer or os_name not in _VALID_OS:
        return False
    vfam, rfam = _gpu_family(vendor), _gpu_family(renderer)
    chrome_form = vendor.startswith("Google Inc. (")
    family_bad = vfam and rfam and vfam != rfam
    form_bad = chrome_form if engine != "patchright" else (
        not chrome_form and os_name != "linux")
    if not family_bad and not form_bad:
        return False
    from src.fingerprints.generator import (_WEBGL_POOLS,
                                            _WEBGL_POOLS_CHROMIUM)
    pool = (_WEBGL_POOLS_CHROMIUM if engine == "patchright"
            else _WEBGL_POOLS)[os_name]
    pair = next((p for p in pool if _gpu_family(p[1]) == rfam), pool[0])
    persona["webgl_vendor"], persona["webgl_renderer"] = pair
    _log.warning(
        "[WEBGL] repaired profile %r: vendor/renderer contradicted "
        "(%r / %r, engine=%s); replaced with coherent pair %r",
        persona.get("name"), vendor, renderer, engine, pair)
    return True


_PLATFORM_FOR_OS = {
    "windows": "Win32",
    "macos": "MacIntel",
    "linux": "Linux x86_64",
}


def _coerce_platform_coherence(persona):
    """Repair navigator.platform contradicting the persona OS.

    Platform is fully determined by the OS pill, so a mismatch is
    always our own stale write, never a deliberate identity.
    Returns True when changed.
    """
    os_name = persona.get("os")
    if os_name not in _VALID_OS:
        return False
    expected = _PLATFORM_FOR_OS[os_name]
    if persona.get("platform") == expected:
        return False
    _log.warning(
        "[PLATFORM] repaired profile %r: platform %r contradicted "
        "os=%s; set to %r", persona.get("name"),
        persona.get("platform"), os_name, expected)
    persona["platform"] = expected
    return True


def repair_persona_coherence(persona, engine=None):
    """Repair self-contradictions our own software can create.

    Mutates ``persona`` in place and returns ``{field: new_value}``
    for every field changed (empty dict when already coherent).
    Covers UA vs OS/engine/sanity, WebGL vendor/renderer pair, and
    platform vs OS — all fully determined by the persona's own
    OS/engine, so repairing never guesses user intent. Coherent
    custom values are untouched. Contradictions that DO need user
    intent (timezone/locale region, viewport vs screen, proxy
    shape, invalid OS/name) are left for the launch gate.
    """
    if not isinstance(persona, dict):
        return {}
    engine = engine or persona.get("engine") or "camoufox"
    before = {k: persona.get(k) for k in
              ("user_agent", "platform",
               "webgl_vendor", "webgl_renderer")}
    _coerce_ua_coherence(persona, engine)
    _coerce_webgl_coherence(persona, engine)
    _coerce_platform_coherence(persona)
    return {k: persona[k] for k, old in before.items()
            if persona.get(k) != old}


def repair_and_persist(persona, engine=None):
    """Launch-time repair: fix ``persona`` and persist to the store.

    Existing profiles created before the create/update coercion
    landed carry the old contradictory UA/WebGL pair and would
    hard-block forever without a manual Edit. Repair the in-memory
    persona (so this launch proceeds coherent) and write the same
    repair back through the profile store so the next launch is
    clean. Persistence is best-effort: a store failure logs loudly
    but never blocks the launch — the in-memory persona is already
    repaired and the next launch repairs again. Returns the
    changed-fields dict.
    """
    changed = repair_persona_coherence(persona, engine)
    # Lane3 wiring: stored-persona identity repair (WebGL pair,
    # touch, fonts, color_depth, DPR, device_memory, canvas_seed).
    try:
        from src.fingerprints.repair import repair_identity_fields
        identity = repair_identity_fields(
            dict(persona, engine=engine or persona.get("engine")))
        for key, value in identity.items():
            if persona.get(key) != value:
                persona[key] = value
                changed[key] = value
    except Exception as exc:
        _log.warning("[UA] identity repair failed for %r: %s",
                     persona.get("name"), exc)
    try:
        from src.fingerprint.client_hints import ensure_canvas_seed
        if ensure_canvas_seed(persona):
            changed["canvas_seed"] = persona["canvas_seed"]
    except Exception:
        pass
    if not changed:
        return changed
    name = persona.get("name") if isinstance(persona, dict) else None
    if not name:
        return changed
    try:
        manager = ProfileManager()
        if manager.get(name) is not None:
            manager.update(name, **changed)
            _log.warning(
                "[UA] repaired profile %r persisted fields %s",
                name, sorted(changed))
    except Exception as exc:  # noqa: BLE001 - never block launch
        _log.warning(
            "[UA] repaired profile %r in memory but persist failed: "
            "%s (next launch will repair again)", name, exc)
    return changed

# Fallback fingerprints used when high-entropy generation raises (or the
# legacy generator="browserforge" alias is requested). One realistic entry
# per supported OS. The user_agent values below are placeholders only:
# _generate_persona always re-templates the UA from the installed binary
# version, because a stale UA major is hard-blocked by the launch gate
# (the BrowserForge data ceiling, Chrome 149 / Firefox 151 vs installed
# 153 / 156, is exactly why that generator was retired in round 2).
_FALLBACK_FINGERPRINTS = {
    "windows": {
        "user_agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:150.0) "
            "Gecko/20100101 Firefox/150.0"
        ),
        "platform": "Win32",
        "screen": {"width": 1920, "height": 1080},
        "webgl_vendor": "Google Inc. (NVIDIA)",
        "webgl_renderer": (
            "ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 6GB Direct3D11 "
            "vs_5_0 ps_5_0)"
        ),
        "fonts": [
            "Arial", "Arial Black", "Calibri", "Cambria", "Consolas",
            "Georgia", "Impact", "Segoe UI", "Tahoma", "Times New Roman",
            "Trebuchet MS", "Verdana",
        ],
        "hardware_concurrency": 8,
        "device_memory": 8,
        "touch_points": 0,
    },
    "macos": {
        "user_agent": (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:150.0) "
            "Gecko/20100101 Firefox/150.0"
        ),
        "platform": "MacIntel",
        "screen": {"width": 2560, "height": 1440},
        "webgl_vendor": "Apple Inc.",
        "webgl_renderer": "Apple M1",
        "fonts": [
            "Arial", "Arial Black", "Courier", "Geneva", "Helvetica",
            "Helvetica Neue", "Menlo", "Monaco", "Palatino",
            "Times New Roman", "Verdana",
        ],
        "hardware_concurrency": 8,
        "device_memory": 8,
        "touch_points": 0,
    },
    "linux": {
        "user_agent": (
            "Mozilla/5.0 (X11; Linux x86_64; rv:150.0) "
            "Gecko/20100101 Firefox/150.0"
        ),
        "platform": "Linux x86_64",
        "screen": {"width": 1920, "height": 1080},
        "webgl_vendor": "Mesa",
        "webgl_renderer": (
            "Mesa Intel(R) UHD Graphics 620 (KBL GT2)"
        ),
        "fonts": [
            "DejaVu Sans", "DejaVu Serif", "Liberation Mono",
            "Liberation Sans", "Liberation Serif", "Noto Sans",
            "Ubuntu", "Ubuntu Mono",
        ],
        "hardware_concurrency": 4,
        "device_memory": 8,
        "touch_points": 0,
    },
}


# Persona keys that live in dedicated DB columns instead of fingerprint_json,
# so they are never duplicated inside the JSON blob.
_META_KEYS = ("client_tag", "template", "engine", "tags",
              "remark", "group_name", "platform_acct", "startup_urls",
              "cookie_json", "deleted_at",
              # Transient read-time flags: never persisted (H1 — a
              # stale flag outlived the unreadable condition).
              "proxy_secret_unreadable", "cookie_json_unreadable",
              "cookie_quarantine_unreadable",
              "fingerprint_unreadable")

#: Persona keys backed by dedicated columns (Phase 4 / C6). create()
#: and update() write these columns and strip them from
#: fingerprint_json — one source of truth in the manager, so no
#: caller needs the old GUI direct-SQL workaround (which silently
#: lost the fields for every other caller).
_COLUMN_KEYS = ("remark", "group_name", "platform_acct",
                "startup_urls", "cookie_json")

#: Settings keys whose values are secrets: encrypted at rest on
#: write, decrypted on read (Phase 4 / D5). ``backup_password_enc``
#: already arrives enc:-prefixed; encrypt_value is idempotent.
_SECRET_SETTING_MARKERS = ("password", "api_key", "secret", "token")


def _is_secret_setting(key):
    # Word-part matching (L8): "auth_token"/"api_key" are secrets,
    # "tokenizer_model" is not; substring matching over-encrypted.
    import re as _re
    parts = [p for p in _re.split(r"[^a-z0-9]+", str(key or "").lower())
             if p]
    joined = "_".join(parts)
    return (any(p in ("password", "passwd", "secret", "token",
                      "credential", "credentials") for p in parts)
            or joined.endswith("_api_key") or joined == "api_key"
            or "private_key" in joined)


def _validate_column_value(key, value):
    """Type-check a column-backed persona field (C11/C17 mangling).

    A string startup_urls/tags used to become a list of single
    characters; that is now a loud ValueError at the manager door.
    """
    if key == "startup_urls":
        if value is None:
            return []
        if isinstance(value, str) or not isinstance(value, (list, tuple)):
            raise ValueError("startup_urls must be a list of URL strings")
        out = []
        for url in value:
            if not isinstance(url, str):
                raise ValueError("startup_urls must be a list of URL strings")
            if url.strip():
                out.append(url.strip())
        return out
    if key in ("remark", "group_name", "platform_acct", "cookie_json"):
        if value is not None and not isinstance(value, str):
            raise ValueError("%s must be a string or None" % key)
        return value
    return value


def _encrypt_persona_secrets(persona):
    """Copy of persona with proxy secrets enc:-encrypted (D5/C19).

    The persona dict handed around in memory keeps plaintext (launch
    paths need it); only the serialized fingerprint_json form is
    encrypted. Idempotent.
    """
    import copy as _copy
    from src.security.crypto import encrypt_value
    out = _copy.deepcopy(persona)
    proxy = out.get("proxy")
    if isinstance(proxy, dict):
        for field in ("password", "change_ip_url"):
            if proxy.get(field):
                proxy[field] = encrypt_value(proxy[field])
    # Quarantined invalid cookie entries may carry cookie values:
    # same at-rest encryption as the pending cookie_json column.
    if out.get("cookie_json_quarantine"):
        out["cookie_json_quarantine"] = encrypt_value(
            out["cookie_json_quarantine"])
    return out


def _decrypt_persona_secrets(persona):
    """In-place decrypt of enc: proxy secrets; unreadable -> None.

    A value that does not decrypt (wrong/rotated master key) is
    NEVER presented as if it were the password: it becomes None and
    ``proxy_secret_unreadable`` flags it so surfaces can say so.
    """
    from src.security.crypto import decrypt_value, is_encrypted
    proxy = persona.get("proxy")
    if isinstance(proxy, dict):
        for field in ("password", "change_ip_url"):
            value = proxy.get(field)
            if is_encrypted(value):
                try:
                    proxy[field] = decrypt_value(value)
                except Exception:
                    proxy[field] = None
                    persona["proxy_secret_unreadable"] = True
    quarantine = persona.get("cookie_json_quarantine")
    if is_encrypted(quarantine):
        try:
            persona["cookie_json_quarantine"] = decrypt_value(quarantine)
        except Exception:
            persona["cookie_json_quarantine"] = None
            persona["cookie_quarantine_unreadable"] = True
    return persona

#: Stored persona "mode" fields and what actually consumes them
#: (improvement #28 dead-surface labelling). These fields round-trip
#: through the editor for AdsPower parity; the scope notes keep the
#: UI honest about which engine applies each one today instead of
#: implying every toggle is live. Wiring ``webrtc_mode`` and a noise
#: master switch belongs to the engines/launcher lane.
MODE_FIELD_SCOPES = {
    # Phase 2 / E4: every scope note states what actually consumes
    # the field today. The dashboard renders these next to the
    # controls; "not applied" fields are labelled, never presented
    # as fact. Wired in Phase 2: location/display-lang/screen/
    # fonts-check/webgl/webgpu/noise canvas+webgl+audio/ext-none/
    # random-fingerprint. Labelled not-applied: noise mediadevice/
    # clientrects/speech, sync_mode, bsettings_mode.
    "timezone_mode": "applied: ip derives timezone from the exit "
                     "IP (both engines; unset = ip), custom uses "
                     "the stored timezone, real presents the host zone",
    "language_mode": "applied: ip derives language from the exit "
                     "country (both engines; unset = ip), custom "
                     "uses the stored locale",
    "display_lang_mode": "applied on Chromium (Intl/display locale; "
                         "real = host locale); on Camoufox the UI "
                         "language follows the language locale and "
                         "cannot be split from it",
    "location_mode": "applied: ip = exit coordinates, custom = "
                     "stored coordinates, block = no coordinates",
    "location_perm": "applied: allow pre-grants geolocation "
                     "permission, ask leaves the browser prompt",
    "webrtc_mode": "applied: proxy/forward/replace all confine "
                   "WebRTC to the proxy path (no AdsPower-style "
                   "forward/replace distinction exists), disabled "
                   "blocks WebRTC, real leaves the browser default "
                   "and can leak the real IP behind a proxy",
    "screen_mode": "applied: the stored screen size is presented "
                   "(Chromium injection / Camoufox pinned identity); "
                   "predefined picks a preset size, custom is free-form",
    "fonts_mode": "partly applied: Chromium font-check answers use "
                  "the persona font list (glyph rendering is host "
                  "fonts — cross-OS personas belong on Camoufox, "
                  "whose pinned font set applies fully); there is "
                  "no custom font-list editor yet",
    "webgl_mode": "applied: custom presents the stored GPU "
                  "(Chromium) / pinned GPU (Camoufox), real presents "
                  "the host GPU on Chromium",
    "webgpu_mode": "applied on Chromium: based = adapter info "
                   "follows the WebGL GPU, disabled hides "
                   "navigator.gpu, real = host adapter; Camoufox "
                   "WebGPU follows its pinned identity",
    "noise_canvas": "applied on Chromium (seeded canvas noise; "
                    "unset = on); Camoufox canvas noise is pin-driven",
    "noise_webgl": "applied on Chromium when on (seeded readPixels "
                   "noise; unset = off); Camoufox is pin-driven",
    "noise_audio": "applied on Chromium when on (seeded audio "
                   "render noise; unset = off); Camoufox is pin-driven",
    "noise_mediadevice": "not applied: media-device labels/ids are "
                         "the browser's own on both engines",
    "noise_clientrects": "not applied: element geometry is the "
                         "browser's own on both engines",
    "noise_speech": "not applied on Chromium (host voices); "
                    "Camoufox voices follow its pinned identity",
    "ext_mode": "applied: none loads no extensions; team/custom "
                "load this profile's enabled extensions (there is "
                "no separate team extension set)",
    "sync_mode": "not applied: synchronizer sessions are started "
                 "explicitly; no global sync settings exist",
    "bsettings_mode": "not applied: no global browser-settings "
                      "store exists; per-profile settings apply",
    "restore_tabs": "applied: off opens only the Platform tab "
                    "URLs on launch; on also restores the previous "
                    "session's saved tabs (both engines)",
    "hardware_acceleration": "applied: off launches Chromium with "
                             "--disable-gpu and Camoufox with "
                             "layers acceleration disabled",
    "display_locale": "applied on Chromium when display language "
                      "is Custom (Intl/display locale); Camoufox UI "
                      "language follows the language locale",
    "dns_mode": "applied: auto/doh resolves hostnames via a "
                "country-matched DoH provider through the proxy "
                "inside the local relay (upstream resolver never "
                "sees visited hostnames; fail-closed); proxy keeps "
                "the proxy provider's resolver; no proxy = no "
                "interception",
    "random_fingerprint": "applied: a fresh fingerprint is drawn "
                          "in memory on each launch (stored profile, "
                          "cookies and logins untouched); the "
                          "overview shows the stored base fingerprint",
}

# Sentinel distinguishing "field not passed" from "field passed as None"
# in update().
_UNSET = object()


def _default_db_path():
    """Return the default SQLite path, creating the parent directory.

    Honors ``ANTIDETECT_HOME`` via :mod:`src.paths` (falls back to the
    legacy ``~/.antidetect-browser`` location when it already exists).
    """
    db_path = _paths.profiles_db()
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    return db_path


def _viewport_for(screen_width, screen_height):
    """Return a viewport slightly smaller than the screen (browser chrome)."""
    height = max(400, screen_height - _CHROME_HEIGHT)
    return {"width": screen_width, "height": min(height, screen_height)}


def _generate_persona(name, os_name, proxy, overrides, generator="high_entropy",
                      engine="camoufox"):
    """Build a persona dict, preferring the requested generator.

    :param generator: ``"high_entropy"`` (default) uses
        :func:`src.fingerprints.generator.generate_persona`. The legacy
        ``"browserforge"`` value is accepted for API compatibility but
        no longer runs BrowserForge: its Bayesian data tops out at
        Chrome 149 / Firefox 151 while the installed binaries are
        newer, so every persona it produced was hard-blocked by the
        launch gate (0/200 validator pass, round 2 experiment), and
        its unforced ``maxTouchPoints`` broke the desktop touch=0
        rule. It now maps to the safe hardcoded fallback below, whose
        UA is templated from the installed binary and touch forced 0,
        so it can never silently create an unlaunchable profile. The
        same fallback applies when high-entropy generation raises.
    :param engine: ``"camoufox"`` (default) or ``"patchright"``; selects
        the persona UA family (``"firefox"`` vs ``"chromium"``).
    Returns a dict containing exactly the persona contract keys, overlaid with
    ``overrides`` (which win on any conflict).
    """
    gen_engine = _ENGINE_GENERATOR_MAP.get(engine, "firefox")
    if generator == "high_entropy":
        try:
            from src.fingerprints.generator import generate_persona
            persona = generate_persona(name, os=os_name, proxy=proxy,
                                       engine=gen_engine)
            persona.update(overrides)
            return persona
        except Exception:
            pass  # fall through to the safe fallback below
    # Lane3 wiring: fallback_persona() carries engine + engine-form
    # WebGL pair (the inline dict carried a Chrome-form pair for
    # Camoufox and no engine key). UA re-templated from installed
    # binary so the fallback never hard-blocks on version.
    from src.fingerprints.generator import fallback_persona
    persona = fallback_persona(name, os=os_name, engine=engine)
    if engine == "patchright":
        from src.fingerprints.generator import chrome_user_agent
        persona["user_agent"] = chrome_user_agent(os_name)
    else:
        from src.fingerprints.generator import firefox_user_agent
        persona["user_agent"] = firefox_user_agent(os_name)
    persona["proxy"] = proxy
    persona["geolocation"] = None
    persona["locale"] = "en-US"
    persona["timezone"] = _DEFAULT_TIMEZONES[os_name]
    persona.update(overrides)
    return persona


class ProfileManager:
    """Create, read, update and delete browser personas backed by SQLite."""

    def __init__(self, db_path=None):
        """Open (creating if needed) the profiles database.

        :param db_path: path to the SQLite file; defaults to
            ``~/.antidetect-browser/profiles.db``.
        """
        self.db_path = db_path or _default_db_path()
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._init_db()

    def _connect(self):
        """Return a fresh SQLite connection to the database.

        WAL + busy_timeout (C19): the backup scheduler and GUI write
        concurrently; without them that surfaces as "database is
        locked". The DB file is tightened to 0600 (it holds persona
        secrets, now encrypted, plus account labels).
        """
        conn = sqlite3.connect(self.db_path, timeout=30)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=30000")
            conn.execute("PRAGMA foreign_keys=ON")
        except sqlite3.Error:
            pass
        return conn

    def _init_db(self):
        """Create the ``profiles`` table if it does not exist.

        Also migrates databases created before the ``client_tag``/
        ``template``/``engine`` columns existed: any missing column is
        added via ``ALTER TABLE``, and pre-existing rows get
        ``engine='camoufox'`` (the historical default).
        """
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS profiles (
                    name TEXT PRIMARY KEY,
                    os TEXT,
                    timezone TEXT,
                    locale TEXT,
                    created_at TEXT,
                    fingerprint_json TEXT
                )
                """
            )
            existing = {r["name"]
                        for r in conn.execute("PRAGMA table_info(profiles)")}
            if "client_tag" not in existing:
                conn.execute("ALTER TABLE profiles ADD COLUMN client_tag TEXT")
            if "template" not in existing:
                conn.execute("ALTER TABLE profiles ADD COLUMN template TEXT")
            if "engine" not in existing:
                conn.execute("ALTER TABLE profiles ADD COLUMN engine TEXT")
            if "group_name" not in existing:
                conn.execute("ALTER TABLE profiles ADD COLUMN group_name TEXT")
            if "deleted_at" not in existing:
                conn.execute("ALTER TABLE profiles ADD COLUMN deleted_at REAL")
            if "platform_acct" not in existing:
                conn.execute("ALTER TABLE profiles ADD COLUMN platform_acct TEXT")
            if "startup_urls" not in existing:
                conn.execute("ALTER TABLE profiles ADD COLUMN startup_urls TEXT")
            if "remark" not in existing:
                conn.execute("ALTER TABLE profiles ADD COLUMN remark TEXT")
            if "cookie_json" not in existing:
                conn.execute("ALTER TABLE profiles ADD COLUMN cookie_json TEXT")
            # Legacy rows predate the engine column: they were all
            # camoufox profiles.
            conn.execute(
                "UPDATE profiles SET engine = 'camoufox' "
                "WHERE engine IS NULL OR engine = ''"
            )
            # Groups table (AdsPower-style profile organization).
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS groups (
                    name TEXT PRIMARY KEY,
                    remark TEXT,
                    created_at TEXT,
                    created_by TEXT
                )
                """
            )
            # Multi-tag model (improvement #17): many tags per profile,
            # separate from the single-valued client_tag dimension.
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS profile_tags (
                    profile_name TEXT NOT NULL,
                    tag TEXT NOT NULL,
                    created_at TEXT,
                    PRIMARY KEY (profile_name, tag)
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_profile_tags_tag "
                "ON profile_tags(tag)")
            # Global preferences / default values for new profiles.
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT
                )
                """
            )

        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass
        self._migrate_secrets_at_rest()

    def _migrate_secrets_at_rest(self):
        """Encrypt legacy plaintext persona secrets in place (D5).

        Lossless + reversible-read: plaintext proxy password /
        change_ip_url inside fingerprint_json and plaintext
        cookie_json become enc: values; reads decrypt transparently
        (and still accept plaintext, so an old build can read a
        not-yet-migrated row, and this build reads either form).
        Column-backed keys duplicated inside fingerprint_json by the
        pre-C6 manager are dropped from the JSON (the column wins,
        exactly as reads already behaved). Secret settings likewise.
        Runs on every open; already-encrypted rows are untouched, so
        it is a no-op after the first pass. A row whose JSON does not
        parse is left exactly as found.

        Lane A lost-update guard: every write is conditional on the
        exact values this pass read (``... IS ?``). A concurrent
        writer committing between the read and the write wins; the
        stale migration write matches zero rows and the next open
        re-migrates whatever plaintext remains. (BEGIN IMMEDIATE for
        the whole scan was rejected: it would hold the DB write lock
        across every row's encryption on every open.)
        """
        from src.security.crypto import encrypt_value, is_encrypted
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT name, fingerprint_json, cookie_json "
                    "FROM profiles").fetchall()
                for row in rows:
                    new_cookie = row["cookie_json"]
                    if new_cookie:
                        new_cookie = encrypt_value(new_cookie)
                    new_blob = row["fingerprint_json"]
                    try:
                        persona = json.loads(new_blob) if new_blob else {}
                    except ValueError:
                        persona = None
                    if isinstance(persona, dict):
                        changed = False
                        for key in _COLUMN_KEYS + ("deleted_at",):
                            if key in persona:
                                # Preserve a JSON-only value into an
                                # empty column rather than losing it:
                                # pre-C6 writes buried remark etc. in
                                # JSON while the column stayed NULL.
                                if key in _COLUMN_KEYS and persona.get(key):
                                    col = conn.execute(
                                        "SELECT %s FROM profiles "
                                        "WHERE name = ?" % key,
                                        (row["name"],)).fetchone()
                                    if col is not None and not col[0]:
                                        value = persona[key]
                                        if key == "startup_urls":
                                            value = json.dumps(
                                                value if isinstance(
                                                    value, list) else [])
                                        elif key == "cookie_json":
                                            value = encrypt_value(value)
                                            new_cookie = value
                                        conn.execute(
                                            "UPDATE profiles SET %s = ? "
                                            "WHERE name = ? AND "
                                            "(%s IS NULL OR %s = '')"
                                            % (key, key, key),
                                            (value, row["name"]))
                                persona.pop(key, None)
                                changed = True
                        for flag in ("proxy_secret_unreadable",
                                     "cookie_json_unreadable",
                                     "cookie_quarantine_unreadable",
                                     "fingerprint_unreadable"):
                            if persona.pop(flag, None) is not None:
                                changed = True
                        proxy = persona.get("proxy")
                        if isinstance(proxy, dict):
                            for field in ("password", "change_ip_url"):
                                value = proxy.get(field)
                                if value:
                                    enc = encrypt_value(value)
                                    if enc != value:
                                        proxy[field] = enc
                                        changed = True
                        if persona.get("cookie_json_quarantine"):
                            enc = encrypt_value(
                                persona["cookie_json_quarantine"])
                            if enc != persona["cookie_json_quarantine"]:
                                persona["cookie_json_quarantine"] = enc
                                changed = True
                        if changed:
                            new_blob = json.dumps(persona)
                    if new_blob != row["fingerprint_json"] \
                            or new_cookie != row["cookie_json"]:
                        # Conditional on the read values: never
                        # clobber a concurrent writer's commit.
                        conn.execute(
                            "UPDATE profiles SET fingerprint_json = ?, "
                            "cookie_json = ? WHERE name = ? "
                            "AND fingerprint_json IS ? "
                            "AND cookie_json IS ?",
                            (new_blob, new_cookie, row["name"],
                             row["fingerprint_json"],
                             row["cookie_json"]))
                for row in conn.execute(
                        "SELECT key, value FROM settings").fetchall():
                    if _is_secret_setting(row["key"]) and row["value"]:
                        conn.execute(
                            "UPDATE settings SET value = ? "
                            "WHERE key = ? AND value IS ?",
                            (encrypt_value(row["value"]), row["key"],
                             row["value"]))
        except Exception:
            # Migration must never block opening the DB; plaintext
            # remains readable and the next open retries.
            pass

    # -- global settings -------------------------------------------------
    def get_setting(self, key, default=None):
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?",
                               (key,)).fetchone()
        if not row:
            return default
        value = row["value"]
        if _is_secret_setting(key) and value:
            from src.security.crypto import decrypt_value, is_encrypted
            if is_encrypted(value):
                # backup_password_enc keeps its enc: form for its
                # fail-closed reader (C4); other secret settings
                # decrypt transparently here.
                if key == "backup_password_enc":
                    return value
                try:
                    return decrypt_value(value)
                except Exception:
                    return default
        return value

    def set_setting(self, key, value):
        if _is_secret_setting(key) and value:
            from src.security.crypto import encrypt_value
            value = encrypt_value(str(value))
        with self._connect() as conn:
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
                         (key, value))

    def all_settings(self, include_secrets=False):
        with self._connect() as conn:
            raw = {r["key"]: r["value"] for r in
                   conn.execute("SELECT key, value FROM settings")}
        # L8: never decrypt every secret for a generic caller.
        # Secret values are redacted unless explicitly requested;
        # single-key reads go through get_setting.
        return {k: (self.get_setting(k, v)
                    if _is_secret_setting(k) and include_secrets
                    else (None if _is_secret_setting(k) and v else v))
                for k, v in raw.items()}

    def _owns_profile_dirs(self):
        """True when this manager's DB lives in the data home, i.e.
        ``profiles/<name>/`` dirs belong to its profiles. A manager
        pointed at a foreign DB file (tests, tooling) must never
        delete or block on dirs under the real data home."""
        return (os.path.dirname(os.path.abspath(self.db_path))
                == os.path.abspath(_paths.data_dir()))

    def _assert_not_locked(self, name, action,
                           allow_own_rollback=False):
        """Refuse ``action`` while a non-stale lock holds ``name``.

        L6-01: permanent delete checked the lock (L10) but soft
        delete + trash-recreate purge did not, so trash+recreate
        rmtree'd a RUNNING profile's live session + TOTP. Every
        destructive/trashing path goes through here now.
        """
        if not self._owns_profile_dirs():
            return
        try:
            from src.profiles.locks import lock_is_stale, read_lock
            info = read_lock(name)
        except Exception:
            info = None
        if info and not lock_is_stale(info):
            if allow_own_rollback and info.get("pid") == os.getpid() \
                    and str(info.get("owner") or "").startswith(
                        ("restore", "backup", "mutation")):
                return
            raise ValueError(
                "profile '%s' is in use (%s); stop it before %s"
                % (name, info.get("owner") or "locked", action))

    def _purge_profile_data(self, name):
        """Remove ONE profile's on-disk + name-keyed data (Phase 1/C1).

        Deletes exactly ``profiles/<name>/`` (session dir incl. its
        ``extensions/`` subtree) after verifying the resolved path is
        a direct child of the profiles root, plus that name's
        ``profile_tags`` and TOTP secret rows. Never touches any other
        profile's dir/rows. A grandfathered legacy name whose dir
        would escape the root (e.g. ``../x`` created before C2
        validation) is NOT followed — only its DB rows are cleared.
        Returns True when a session dir was removed.
        """
        removed_dir = False
        if not self._owns_profile_dirs():
            with self._connect() as conn:
                conn.execute(
                    "DELETE FROM profile_tags WHERE profile_name = ?",
                    (name,))
            try:
                from src.security.totp import TotpStore
                TotpStore(db_path=self.db_path).delete_secret(name)
            except Exception:
                pass
            return False
        root = os.path.realpath(_paths.profiles_dir())
        target = os.path.realpath(_paths.profile_dir(name))
        if os.path.dirname(target) == root and os.path.isdir(target) \
                and not os.path.islink(_paths.profile_dir(name)):
            shutil.rmtree(target)
            removed_dir = True
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM profile_tags WHERE profile_name = ?",
                (name,))
        try:
            from src.security.totp import TotpStore
            TotpStore(db_path=self.db_path).delete_secret(name)
        except Exception:
            pass
        return removed_dir

    def _insert(self, persona, allow_existing_dir=False,
                purge_trashed=False):
        """Persist a persona; raise ValueError if the name already exists.

        Phase 1 / C2: the name is validated (path separators, Windows
        device names, trailing dots/spaces, ...) and case-variant
        collisions with ANY existing profile (live or trashed) are
        refused — on NTFS ``Alpha``/``alpha`` share one session dir.
        Lane A: if a soft-deleted profile holds the exact name, a
        plain create REFUSES — it used to silently purge the trashed
        profile (row + session dir/extensions + tags + TOTP secret),
        destroying data the user only soft-deleted. Purge-recreate
        happens only with explicit ``purge_trashed=True`` opt-in
        (a caller that has confirmed permanent deletion with the
        user), and then the reused name inherits nothing. An
        orphan session dir with no DB row likewise blocks reuse
        (legacy pre-fix delete) unless ``allow_existing_dir`` — only
        backup restore passes that, after exclusively creating and
        filling the dir itself.

        ``client_tag``/``template``/``engine`` are stored in their own
        columns and are stripped from ``fingerprint_json`` so the data is
        not duplicated.
        """
        name = _paths.validate_profile_name(persona["name"])
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT name, deleted_at FROM profiles").fetchall()
        folded = name.casefold()
        trashed_exact = False
        for row in rows:
            if row["name"] == name:
                if row["deleted_at"] is None:
                    raise ValueError(
                        "profile '%s' already exists" % name)
                trashed_exact = True
            elif row["name"].casefold() == folded:
                raise ValueError(
                    "profile name '%s' collides with existing profile "
                    "'%s' (names differing only by case share one "
                    "session dir on Windows)" % (name, row["name"]))
        if trashed_exact and not purge_trashed:
            raise ValueError(
                "profile '%s' is in trash; restore it or purge it "
                "permanently before recreating the name" % name)
        if trashed_exact:
            # L6-01: never purge a trashed name a live browser
            # still holds (trash+recreate bypassed the L10 check).
            self._assert_not_locked(name, "recreating the name")
            # Free the name completely: row + dir + tags + TOTP.
            self._purge_profile_data(name)
            with self._connect() as conn:
                conn.execute(
                    "DELETE FROM profiles WHERE name = ? "
                    "AND deleted_at IS NOT NULL", (name,))
        elif not allow_existing_dir and self._owns_profile_dirs():
            root = os.path.realpath(_paths.profiles_dir())
            target = os.path.realpath(_paths.profile_dir(name))
            if os.path.dirname(target) == root \
                    and os.path.exists(target):
                raise ValueError(
                    "a session folder for '%s' already exists with no "
                    "matching profile (leftover from a deleted "
                    "profile); refusing to reuse the name until that "
                    "folder is removed" % name)
        for key in _COLUMN_KEYS:
            if key in persona:
                persona[key] = _validate_column_value(key, persona[key])
        clean = {k: v for k, v in persona.items() if k not in _META_KEYS}
        from src.security.crypto import encrypt_value
        cookie_json = persona.get("cookie_json")
        row = {
            "name": persona["name"],
            "os": persona["os"],
            "timezone": persona.get("timezone"),
            "locale": persona.get("locale"),
            "created_at": datetime.datetime.now(datetime.timezone.utc)
            .isoformat(),
            "fingerprint_json": json.dumps(
                _encrypt_persona_secrets(clean)),
            "client_tag": persona.get("client_tag"),
            "template": persona.get("template"),
            "engine": persona.get("engine") or "camoufox",
            "group_name": persona.get("group_name"),
            "platform_acct": persona.get("platform_acct"),
            "remark": persona.get("remark"),
            "startup_urls": json.dumps(
                persona.get("startup_urls") or []),
            "cookie_json": (encrypt_value(cookie_json)
                            if cookie_json else None),
        }
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO profiles
                        (name, os, timezone, locale, created_at,
                         fingerprint_json, client_tag, template, engine,
                         group_name, platform_acct, remark,
                         startup_urls, cookie_json)
                    VALUES
                        (:name, :os, :timezone, :locale, :created_at,
                         :fingerprint_json, :client_tag, :template, :engine,
                         :group_name, :platform_acct, :remark,
                         :startup_urls, :cookie_json)
                    """,
                    row,
                )
        except sqlite3.IntegrityError:
            raise ValueError(
                "profile '%s' already exists" % persona["name"]
            )

    def _row_to_persona(self, row):
        """Rebuild the full persona dict from a database row.

        One corrupt/non-dict blob must not break list()/get() for
        the whole fleet (L8): it degrades to a flagged minimal
        persona; update() refuses to overwrite the unreadable blob.
        """
        try:
            persona = json.loads(row["fingerprint_json"])
        except (ValueError, TypeError):
            persona = None
        if not isinstance(persona, dict):
            persona = {"fingerprint_unreadable": True}
        for flag in ("proxy_secret_unreadable",
                     "cookie_json_unreadable",
                     "cookie_quarantine_unreadable"):
            persona.pop(flag, None)  # recomputed below, never stale
        persona["name"] = row["name"]  # PK is authoritative
        # Columns are authoritative for meta keys; fall back to defaults
        # when the row predates the migration (defensive: _init_db always
        # migrates, and backfills engine='camoufox').
        keys = row.keys()
        persona["client_tag"] = (row["client_tag"]
                                 if "client_tag" in keys else None)
        persona["template"] = (row["template"]
                               if "template" in keys else None)
        persona["engine"] = (row["engine"]
                             if "engine" in keys and row["engine"]
                             else "camoufox")
        persona["group_name"] = (row["group_name"]
                                 if "group_name" in keys else None)
        persona["platform_acct"] = (row["platform_acct"]
                                    if "platform_acct" in keys else None)
        persona["remark"] = (row["remark"]
                             if "remark" in keys else None)
        _cookie = row["cookie_json"] if "cookie_json" in keys else None
        if _cookie:
            from src.security.crypto import decrypt_value, is_encrypted
            if is_encrypted(_cookie):
                try:
                    _cookie = decrypt_value(_cookie)
                except Exception:
                    _cookie = None
                    persona["cookie_json_unreadable"] = True
        persona["cookie_json"] = _cookie
        _decrypt_persona_secrets(persona)
        if "startup_urls" in keys and row["startup_urls"]:
            try:
                persona["startup_urls"] = json.loads(row["startup_urls"])
            except (ValueError, TypeError):
                persona["startup_urls"] = []
        else:
            persona["startup_urls"] = []
        persona["deleted_at"] = (row["deleted_at"]
                                 if "deleted_at" in keys else None)
        persona.setdefault("tags", [])
        return persona

    def create(self, name, os="windows", proxy=None, client_tag=None,
               template=None, generator="high_entropy", engine="camoufox",
               tags=None, _allow_existing_dir=False,
               _purge_trashed=False, **overrides):
        """Create and persist a new persona.

        :param name: unique profile name; must be a non-empty string.
        :param os: one of ``'windows'``, ``'macos'``, ``'linux'``.
        :param proxy: proxy dict (host/port/username/password/type) or None.
        :param client_tag: agency client label, stored in its own column.
        :param template: template name the profile was built from, stored in
            its own column.  Neither is duplicated inside ``fingerprint_json``.
        :param generator: ``"high_entropy"`` (default) uses
            :func:`src.fingerprints.generator.generate_persona`;
            ``"browserforge"`` is a legacy alias for the safe hardcoded
            fallback (UA templated from the installed binary, touch=0);
            BrowserForge generation itself was retired in round 2
            because its data ceiling made every persona launch-gate
            blocked.
        :param engine: ``"camoufox"`` (default) or ``"patchright"``; stored
            in its own column and selects the persona UA family
            (Firefox vs Chromium).
        :param _purge_trashed: explicit opt-in ONLY — permanently
            purge a trashed profile holding this exact name before
            recreating it. Default False: a plain create over a
            trashed name refuses and leaves trash untouched.
        :param overrides: extra fields merged into the persona (win).
        :return: the persona dict (including ``client_tag``/``template``/
            ``engine``).
        :raises ValueError: on duplicate name, empty name, unknown os or
            unknown engine.
        """
        # Phase 1 / C2: reject traversal/device/trailing-dot names
        # before any generation or DB write (also re-checked in
        # _insert, which owns the case-collision check).
        _paths.validate_profile_name(name)
        if os not in _VALID_OS:
            raise ValueError("os must be one of %s" % (_VALID_OS,))
        if engine not in _VALID_ENGINES:
            raise ValueError("engine must be one of %s" % (_VALID_ENGINES,))
        # Belt and braces: the named params above already bind these, but a
        # caller could not reach here with them inside overrides otherwise.
        # Overrides carrying these are honoured, never silently
        # dropped (C6 class): explicit named params win.
        if client_tag is None:
            client_tag = overrides.pop("client_tag", None)
        else:
            overrides.pop("client_tag", None)
        if template is None:
            template = overrides.pop("template", None)
        else:
            overrides.pop("template", None)
        overrides.pop("generator", None)
        _override_engine = overrides.pop("engine", None)
        if _override_engine and engine == "camoufox":
            if _override_engine not in _VALID_ENGINES:
                raise ValueError(
                    "engine must be one of %s" % (_VALID_ENGINES,))
            engine = _override_engine
        if tags is None:
            tags = overrides.pop("tags", None)
        else:
            overrides.pop("tags", None)
        # Validate tags BEFORE insert: a bad tag must not leave a
        # created profile reported as skipped (C17).
        normalized_tags = (self._normalize_tags(tags)
                           if tags is not None else None)
        for key in _COLUMN_KEYS:
            if key in overrides:
                overrides[key] = _validate_column_value(key, overrides[key])
        persona = _generate_persona(name, os, proxy, overrides,
                                    generator=generator, engine=engine)
        try:
            from src.fingerprint.client_hints import ensure_canvas_seed
            ensure_canvas_seed(persona)
        except Exception:
            pass
        _coerce_ua_coherence(persona, engine)
        _coerce_webgl_coherence(persona, engine)
        persona["client_tag"] = client_tag
        persona["template"] = template
        persona["engine"] = engine
        self._enforce_strong_uniqueness(
            persona, seed_explicit="canvas_seed" in overrides)
        self._insert(persona,
                     allow_existing_dir=_allow_existing_dir,
                     purge_trashed=_purge_trashed)
        if normalized_tags:
            self.set_tags(name, normalized_tags)
        # Re-read: the returned persona is exactly what is stored
        # (columns applied, secrets decrypted for in-memory use).
        return self.get(name)

    def _enforce_strong_uniqueness(self, persona, seed_explicit=False):
        """Wire fingerprints.uniqueness into creation (#28).

        Strong identity signals must not repeat across profiles: a
        generated ``canvas_seed`` colliding with an existing profile
        is re-minted (checked via ``find_collisions``). An explicitly
        overridden seed (profile copy / backup import, which must
        round-trip faithfully) is left alone. Weak signals
        (timezone, viewport, fonts) legitimately repeat across a
        fleet and are reported, not enforced — see
        :meth:`uniqueness_report`.
        """
        if seed_explicit:
            return
        try:
            from src.fingerprints.uniqueness import find_collisions
            # Fast path: only canvas seeds are needed, and bulk
            # creation must not re-parse every persona per insert.
            with self._connect() as conn:
                existing = [
                    {"name": r["name"],
                     "canvas_seed": r["seed"]}
                    for r in conn.execute(
                        "SELECT name, json_extract(fingerprint_json, "
                        "'$.canvas_seed') AS seed FROM profiles "
                        "WHERE deleted_at IS NULL")]
        except Exception:
            return
        for _ in range(10):
            collisions = [c for c in find_collisions(persona, existing)
                          if c["field"] == "canvas_seed"]
            if not collisions:
                return
            persona["canvas_seed"] = secrets.token_hex(8)

    def uniqueness_report(self, name_or_persona):
        """All fingerprint-signal collisions for a profile (#28).

        Returns ``find_collisions`` output against every other
        stored profile: ``[{field, value, with}, ...]``.
        """
        from src.fingerprints.uniqueness import find_collisions
        if isinstance(name_or_persona, dict):
            persona = name_or_persona
        else:
            persona = self.get(name_or_persona)
        existing = [p for p in self.list()
                    if p.get("name") != persona.get("name")]
        return find_collisions(persona, existing)

    def get(self, name):
        """Return the persona dict for ``name``.

        :raises KeyError: if no profile with ``name`` exists.
        """
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM profiles WHERE name = ?", (name,)
            ).fetchone()
        if row is None:
            raise KeyError(name)
        persona = self._row_to_persona(row)
        persona["tags"] = self.get_tags(name)
        return persona

    def list(self, include_deleted=False):
        """Return all stored personas as a list of dicts.

        Excludes soft-deleted (trashed) profiles unless
        ``include_deleted`` is True.
        """
        with self._connect() as conn:
            if include_deleted:
                rows = conn.execute(
                    "SELECT * FROM profiles ORDER BY name"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM profiles WHERE deleted_at IS NULL"
                    " ORDER BY name"
                ).fetchall()
            tag_map = {}
            for r in conn.execute(
                    "SELECT profile_name, tag FROM profile_tags "
                    "ORDER BY tag"):
                tag_map.setdefault(r["profile_name"], []).append(r["tag"])
        personas = [self._row_to_persona(row) for row in rows]
        for persona in personas:
            persona["tags"] = tag_map.get(persona["name"], [])
        return personas

    def delete(self, name, permanent=False):
        """Delete the profile ``name``.

        By default this is a soft delete (moves to trash, ``deleted_at``
        timestamp; session dir/tags/TOTP are retained so restore is
        faithful). Pass ``permanent=True`` to remove immediately AND
        purge that profile's session dir (incl. extensions), tags and
        TOTP secret (Phase 1 / C1) — a recreated same-name profile
        must inherit nothing. Only the named profile's data is
        touched. If the dir cannot be removed (e.g. a browser still
        holds files open on Windows) the error propagates and the DB
        row is left in place, so the name stays blocked rather than
        silently reusable over a live session.

        :return: True if a profile was deleted, False if not found.
        """
        import time
        if permanent:
            # L10: never rmtree a running profile's dir under the
            # browser, whoever calls. Our own restore/backup lock
            # (rollback path, same process) is the only exception.
            self._assert_not_locked(
                name, "permanent delete", allow_own_rollback=True)
            with self._connect() as conn:
                exists = conn.execute(
                    "SELECT 1 FROM profiles WHERE name = ?",
                    (name,)).fetchone()
            if exists is None:
                return False
            self._purge_profile_data(name)
            with self._connect() as conn:
                cursor = conn.execute(
                    "DELETE FROM profiles WHERE name = ?", (name,))
            return cursor.rowcount > 0
        # L6-01: trashing a running profile armed the recreate
        # purge under its live session. Refuse while locked.
        # Own mutation lock (dashboard delete endpoint) is not a
        # live browser; permanent path already allows it.
        self._assert_not_locked(name, "deleting it",
                                allow_own_rollback=True)
        with self._connect() as conn:
            cursor = conn.execute(
                "UPDATE profiles SET deleted_at = ?"
                " WHERE name = ? AND deleted_at IS NULL",
                (time.time(), name),
            )
        return cursor.rowcount > 0

    def restore(self, name):
        """Restore a trashed profile.

        :return: True if restored, False if not found in trash.
        """
        with self._connect() as conn:
            cursor = conn.execute(
                "UPDATE profiles SET deleted_at = NULL"
                " WHERE name = ? AND deleted_at IS NOT NULL",
                (name,),
            )
        return cursor.rowcount > 0

    def list_trash(self):
        """Return trashed profiles (soft-deleted), newest first."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM profiles WHERE deleted_at IS NOT NULL"
                " ORDER BY deleted_at DESC"
            ).fetchall()
        personas = [self._row_to_persona(row) for row in rows]
        for persona in personas:
            persona["tags"] = self.get_tags(persona["name"])
        return personas

    def purge_trash(self, older_than_days=30):
        """Permanently delete trash older than N days. Returns count.

        Each purged profile's session dir/extensions, tags and TOTP
        secret are removed too (Phase 1 / C1) — the old row-only
        purge let a recreated name inherit all three.
        """
        import time
        if older_than_days is None or older_than_days < 0:
            # L6-23: a negative window put the cutoff in the
            # future and purged ALL trash, incl. just-trashed.
            raise ValueError("older_than_days must be >= 0")
        cutoff = time.time() - older_than_days * 86400
        with self._connect() as conn:
            names = [r["name"] for r in conn.execute(
                "SELECT name FROM profiles WHERE deleted_at IS NOT NULL"
                " AND deleted_at < ?", (cutoff,))]
        purged = 0
        for name in names:
            if self.delete(name, permanent=True):
                purged += 1
        return purged

    def update(self, name, **fields):
        """Merge ``fields`` into the stored persona and persist it.

        The ``name`` primary key cannot be changed: attempting to pass
        ``name=...`` raises ``TypeError`` (duplicate argument binding), which
        guarantees the stored name always matches the row key.  Fields may
        also introduce new keys.  ``client_tag``/``template``/``engine`` are
        stored in their dedicated columns (kept out of
        ``fingerprint_json``); every
        other field lands in the JSON blob.

        :return: the updated persona dict.
        :raises KeyError: if no profile with ``name`` exists.
        :raises ValueError: on an unknown ``engine`` value.
        """
        client_tag = fields.pop("client_tag", _UNSET)
        template = fields.pop("template", _UNSET)
        engine = fields.pop("engine", _UNSET)
        tags = fields.pop("tags", _UNSET)
        fields.pop("deleted_at", None)  # trash state is not editable
        if engine is not _UNSET and engine not in _VALID_ENGINES:
            raise ValueError("engine must be one of %s" % (_VALID_ENGINES,))
        # Validate EVERYTHING before any write (C20 partial edits).
        for key in _COLUMN_KEYS:
            if key in fields:
                fields[key] = _validate_column_value(key, fields[key])
        normalized_tags = (self._normalize_tags(tags or [])
                           if tags is not _UNSET else _UNSET)
        # Lane5 lost-update race: the read-merge-write of the whole
        # persona blob ran unlocked, so two concurrent edits to
        # different fields silently lost one. BEGIN IMMEDIATE
        # takes the DB write lock BEFORE the read; the second
        # editor waits (busy_timeout) and then merges over the
        # first editor's committed row. Tags ride the same txn.
        _conn = self._connect()
        try:
            _conn.execute("BEGIN IMMEDIATE")
            _row = _conn.execute(
                "SELECT * FROM profiles WHERE name = ?",
                (name,)).fetchone()
            if _row is None:
                raise KeyError(name)
            persona = self._row_to_persona(_row)
            for _col in ("os", "timezone", "locale"):
                if not persona.get(_col) and _row[_col]:
                    persona[_col] = _row[_col]
            if persona.get("deleted_at") is not None:
                raise ValueError(
                    "profile '%s' is in trash; restore it before editing"
                    % name)
            if persona.get("fingerprint_unreadable"):
                raise ValueError(
                    "profile '%s' fingerprint data is unreadable; "
                    "refusing to overwrite it with an edit" % name)
            # H1: raw ciphertext for secrets that cannot decrypt under
            # the current key. An unrelated edit must never wipe it —
            # a recovered old key could still read it.
            _raw_cookie = _raw_proxy_secrets = None
            _raw_quarantine = None
            if persona.get("cookie_json_unreadable") or \
                    persona.get("cookie_quarantine_unreadable") or \
                    persona.get("proxy_secret_unreadable"):
                _raw = _row
                if _raw is not None:
                    _raw_cookie = _raw["cookie_json"]
                    try:
                        _blob = json.loads(_raw["fingerprint_json"] or "{}")
                    except ValueError:
                        _blob = {}
                    _rp = _blob.get("proxy") if isinstance(_blob, dict) \
                        else None
                    if isinstance(_rp, dict):
                        _raw_proxy_secrets = {
                            f: _rp.get(f)
                            for f in ("password", "change_ip_url")}
                    if isinstance(_blob, dict):
                        _raw_quarantine = _blob.get(
                            "cookie_json_quarantine")
            _cookie_unreadable = bool(persona.get("cookie_json_unreadable"))
            persona.update(fields)
            if client_tag is not _UNSET:
                persona["client_tag"] = client_tag
            if template is not _UNSET:
                persona["template"] = template
            if engine is not _UNSET:
                persona["engine"] = engine
            _coerce_ua_coherence(persona, persona.get("engine") or "camoufox")
            _coerce_webgl_coherence(persona,
                                    persona.get("engine") or "camoufox")
            clean = {k: v for k, v in persona.items() if k not in _META_KEYS}
            from src.security.crypto import encrypt_value
            _clean_enc = _encrypt_persona_secrets(clean)
            if _raw_proxy_secrets and isinstance(
                    _clean_enc.get("proxy"), dict):
                # Restore unreadable ciphertext where the edit left the
                # secret empty (None from the read path); an explicit
                # new secret value wins.
                for _f, _raw_v in _raw_proxy_secrets.items():
                    if _raw_v and not _clean_enc["proxy"].get(_f):
                        _clean_enc["proxy"][_f] = _raw_v
            if _raw_quarantine and not _clean_enc.get(
                    "cookie_json_quarantine"):
                # Same H1 rule for unreadable quarantine ciphertext.
                _clean_enc["cookie_json_quarantine"] = _raw_quarantine
            set_clause = ("os = :os, timezone = :timezone, locale = :locale, "
                          "fingerprint_json = :fingerprint_json, "
                          "group_name = :group_name, "
                          "platform_acct = :platform_acct, "
                          "remark = :remark, startup_urls = :startup_urls, "
                          "cookie_json = :cookie_json")
            _cookie = persona.get("cookie_json")
            params = {
                "name": persona["name"],
                "os": persona["os"],
                "timezone": persona.get("timezone"),
                "locale": persona.get("locale"),
                "fingerprint_json": json.dumps(_clean_enc),
                "group_name": persona.get("group_name"),
                "platform_acct": persona.get("platform_acct"),
                "remark": persona.get("remark"),
                "startup_urls": json.dumps(
                    persona.get("startup_urls") or []),
                # Unreadable pending cookies: keep the raw ciphertext
                # unless a NEW payload was supplied.
                "cookie_json": (_raw_cookie if _cookie_unreadable
                                and not _cookie else
                                (encrypt_value(_cookie)
                                 if _cookie else None)),
            }
            if client_tag is not _UNSET:
                set_clause += ", client_tag = :client_tag"
                params["client_tag"] = client_tag
            if template is not _UNSET:
                set_clause += ", template = :template"
                params["template"] = template
            if engine is not _UNSET:
                set_clause += ", engine = :engine"
                params["engine"] = engine
            _cur = _conn.execute(
                "UPDATE profiles SET %s WHERE name = :name" % set_clause,
                params,
            )
            if _cur.rowcount == 0:
                raise KeyError(name)
            if normalized_tags is not _UNSET:
                _now = datetime.datetime.now(
                    datetime.timezone.utc).isoformat()
                _conn.execute(
                    "DELETE FROM profile_tags WHERE profile_name = ?",
                    (name,))
                _conn.executemany(
                    "INSERT OR IGNORE INTO profile_tags "
                    "(profile_name, tag, created_at) VALUES (?, ?, ?)",
                    [(name, tag, _now) for tag in normalized_tags])
            _conn.commit()
        except BaseException:
            try:
                _conn.rollback()
            except Exception:
                pass
            raise
        finally:
            _conn.close()
        return self.get(name)

    def rename(self, name, new_name):
        """Rename a profile everywhere its name is a key (E3).

        The edit dialog's Name field used to be editable but silently
        ignored. Rename moves: the profiles row (PK + fingerprint
        blob name), profile_tags, the TOTP secret row, and the
        session dir ``profiles/<name>/`` (cookies/extensions/login
        state travel with it). Refuses: invalid new name, existing
        or case-variant-colliding name, trashed profile, an orphan
        session dir already sitting at the target. Lane5: rename
        itself takes the profile lock(s) — a running/locked profile
        (or a locked target name) is refused here, whoever calls,
        and no launch can start mid-move. Returns the persona.
        """
        new_name = _paths.validate_profile_name(new_name)
        if new_name == name:
            return self.get(name)
        persona = self.get(name)  # KeyError when missing
        if persona.get("deleted_at") is not None:
            raise ValueError(
                "profile '%s' is in trash; restore it before renaming"
                % name)
        _locks = []
        if self._owns_profile_dirs():
            from src.profiles.locks import (
                ProfileLockedError, acquire_profile_lock,
                lock_is_stale, read_lock)
            try:
                for _held_name in (
                        [name] if name.casefold()
                        == new_name.casefold()
                        else [name, new_name]):
                    _info = read_lock(_held_name)
                    if _info and not lock_is_stale(_info):
                        # The GUI edit route already holds the
                        # mutation lock across update+rename (same
                        # process): that IS the protective lock,
                        # proceed under it. A running browser
                        # (owner gui/drive/…) or another process
                        # refuses.
                        if _info.get("pid") == os.getpid() and \
                                str(_info.get("owner") or "") \
                                .startswith(("mutation", "restore",
                                             "backup", "rename")):
                            continue
                        raise ValueError(
                            "profile '%s' is in use (%s); stop it "
                            "before renaming it"
                            % (_held_name,
                               _info.get("owner") or "locked"))
                    _locks.append(acquire_profile_lock(
                        _held_name, owner="rename"))
            except ProfileLockedError as exc:
                for _lk in _locks:
                    _lk.release()
                raise ValueError(
                    "profile '%s' is in use; stop it before "
                    "renaming it (%s)" % (name, exc))
            except BaseException:
                for _lk in _locks:
                    _lk.release()
                raise
        try:
            with self._connect() as conn:
                rows = conn.execute("SELECT name FROM profiles").fetchall()
            folded = new_name.casefold()
            for row in rows:
                if row["name"] == name:
                    continue
                if row["name"] == new_name or \
                        row["name"].casefold() == folded:
                    raise ValueError(
                        "profile name '%s' collides with existing "
                        "profile '%s'" % (new_name, row["name"]))
            # Session dir move first (fail before touching the DB); a
            # case-only rename on a case-insensitive FS is a no-op move.
            moved_dir = False
            if self._owns_profile_dirs() and \
                    name.casefold() != new_name.casefold():
                root = os.path.realpath(_paths.profiles_dir())
                src = _paths.profile_dir(name)
                dst = _paths.profile_dir(new_name)
                if os.path.dirname(os.path.realpath(dst)) != root:
                    raise ValueError("invalid target session folder")
                if os.path.exists(dst):
                    raise ValueError(
                        "a session folder for '%s' already exists; "
                        "refusing to overwrite it" % new_name)
                if os.path.isdir(src) and not os.path.islink(src):
                    os.rename(src, dst)
                    moved_dir = True
            try:
                with self._connect() as conn:
                    blob_row = conn.execute(
                        "SELECT fingerprint_json FROM profiles "
                        "WHERE name = ?", (name,)).fetchone()
                    blob = None
                    try:
                        blob = json.loads(blob_row["fingerprint_json"]) \
                            if blob_row else None
                    except ValueError:
                        blob = None
                    if isinstance(blob, dict):
                        blob["name"] = new_name
                        conn.execute(
                            "UPDATE profiles SET name = ?, "
                            "fingerprint_json = ? WHERE name = ?",
                            (new_name, json.dumps(blob), name))
                    else:
                        # L6-04: unreadable blob — move only the PK
                        # (which overlays name on read); the raw blob
                        # bytes stay untouched for later recovery,
                        # never replaced by {"name": new}.
                        conn.execute(
                            "UPDATE profiles SET name = ? WHERE name = ?",
                            (new_name, name))
                    conn.execute(
                        "UPDATE profile_tags SET profile_name = ? "
                        "WHERE profile_name = ?", (new_name, name))
                    try:
                        conn.execute(
                            "UPDATE profile_totp SET profile_name = ? "
                            "WHERE profile_name = ?", (new_name, name))
                    except Exception:
                        pass  # TOTP table may not exist yet
            except Exception:
                if moved_dir:
                    try:
                        os.rename(_paths.profile_dir(new_name),
                                  _paths.profile_dir(name))
                    except OSError:
                        pass
                raise
            return self.get(new_name)
        finally:
            for _lk in reversed(_locks):
                _lk.release()

    def bulk_create(self, items):
        """Create many profiles, never raising on per-item failures.

        :param items: list of dicts, each of the form
            ``{'name': ..., 'os': ..., 'proxy': ..., 'client_tag': ...,
            'template': ..., 'engine': ..., **overrides}``.  Only ``name`` is
            required; ``os`` defaults to ``'windows'``, ``engine`` to
            ``'camoufox'`` and the rest default to None.
        :return: ``{'created': int, 'skipped': list, 'errors': list}`` where
            ``skipped`` holds names that already existed (duplicates do not
            raise) and ``errors`` holds ``{'name': ..., 'error': str}`` dicts
            for every other failure (empty name, unknown os, ...).  The
            caller's ``items`` dicts are not mutated.
        """
        result = {"created": 0, "skipped": [], "errors": []}
        for item in items:
            item = dict(item)
            # Private create() kwargs are not importable fields.
            item.pop("_allow_existing_dir", None)
            item.pop("_purge_trashed", None)
            name = item.pop("name", None)
            # Duplicate classification by PRE-check, not by re-reading
            # after a failure (a profile created then failing on tags
            # was reported skipped — C17).
            _pre_existing = False
            if isinstance(name, str):
                try:
                    _found = self.get(name)
                    if _found.get("deleted_at") is not None:
                        # H4: bulk import must not purge trash.
                        result["skipped"].append(name)
                        continue
                    _pre_existing = True
                except (KeyError, TypeError):
                    _pre_existing = False
            try:
                self.create(
                    name,
                    os=item.pop("os", "windows"),
                    proxy=item.pop("proxy", None),
                    client_tag=item.pop("client_tag", None),
                    template=item.pop("template", None),
                    engine=item.pop("engine", "camoufox"),
                    tags=item.pop("tags", None),
                    **item,
                )
                result["created"] += 1
            except ValueError as exc:
                if _pre_existing and "already exists" in str(exc):
                    result["skipped"].append(name)
                else:
                    result["errors"].append(
                        {"name": name, "error": str(exc)})
            except Exception as exc:  # never let one bad row stop the batch
                result["errors"].append({"name": name, "error": str(exc)})
        return result

    def list_by_tag(self, tag):
        """Return all personas whose ``client_tag`` equals ``tag``.

        :param tag: client label to filter by (exact match).
        :return: list of persona dicts, ordered by name.
        """
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM profiles WHERE client_tag = ? "
                "AND deleted_at IS NULL ORDER BY name",
                (tag,),
            ).fetchall()
        personas = [self._row_to_persona(row) for row in rows]
        for persona in personas:
            persona["tags"] = self.get_tags(persona["name"])
        return personas

    # ------------------------------------------------------------------
    # Multi-tags (improvement #17) — profile_tags join table.
    # client_tag stays as the separate single-valued client dimension.
    # ------------------------------------------------------------------
    @staticmethod
    def _normalize_tags(tags):
        if isinstance(tags, str):
            raise ValueError("tags must be a list of strings")
        out = []
        for tag in tags or []:
            tag = str(tag).strip()
            if tag and tag not in out:
                if len(tag) > 64:
                    raise ValueError("tag is too long (max 64 characters)")
                out.append(tag)
        return out

    def get_tags(self, name):
        """Sorted tag list for a profile ([] when none/unknown)."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT tag FROM profile_tags WHERE profile_name = ? "
                "ORDER BY tag", (name,)).fetchall()
        return [r["tag"] for r in rows]

    def _write_tags_locked(self, conn, name, normalized):
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn.execute(
            "DELETE FROM profile_tags WHERE profile_name = ?", (name,))
        conn.executemany(
            "INSERT OR IGNORE INTO profile_tags "
            "(profile_name, tag, created_at) VALUES (?, ?, ?)",
            [(name, tag, now) for tag in normalized])
        return sorted(normalized)

    def _tags_txn(self, name, compute):
        """Read-modify-write tags under BEGIN IMMEDIATE (Lane5:
        concurrent add_tags calls used to lose one another)."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT deleted_at FROM profiles WHERE name = ?",
                (name,)).fetchone()
            if row is None:
                raise KeyError(name)
            if row["deleted_at"] is not None:
                raise ValueError(
                    "profile '%s' is in trash; restore it before "
                    "editing" % name)
            current = [r["tag"] for r in conn.execute(
                "SELECT tag FROM profile_tags WHERE profile_name = ? "
                "ORDER BY tag", (name,))]
            result = self._write_tags_locked(
                conn, name, compute(current))
            conn.commit()
            return result
        except BaseException:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        finally:
            conn.close()

    def set_tags(self, name, tags):
        """Replace a profile's tag set. Returns the stored list.

        Raises KeyError when the profile does not exist.
        """
        normalized = self._normalize_tags(tags)
        return self._tags_txn(name, lambda _cur: normalized)

    def add_tags(self, name, tags):
        """Add tags to a profile (keeping existing). Returns full list."""
        extra = self._normalize_tags(tags)
        return self._tags_txn(
            name, lambda cur: self._normalize_tags(cur + extra))

    def remove_tags(self, name, tags):
        """Remove tags from a profile. Returns the remaining list."""
        drop = set(self._normalize_tags(tags))
        return self._tags_txn(
            name, lambda cur: [t for t in cur if t not in drop])

    def list_all_tags(self):
        """``[{tag, profile_count}]`` across all live profiles."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT pt.tag AS tag, COUNT(*) AS profile_count
                FROM profile_tags pt
                JOIN profiles p ON p.name = pt.profile_name
                WHERE p.deleted_at IS NULL
                GROUP BY pt.tag ORDER BY pt.tag
                """).fetchall()
        return [dict(r) for r in rows]

    def list_by_multi_tag(self, tag):
        """Personas carrying ``tag`` in the multi-tag model."""
        return [p for p in self.list() if tag in (p.get("tags") or [])]

    # ------------------------------------------------------------------
    # Groups (AdsPower-style profile organization)
    # ------------------------------------------------------------------

    def create_group(self, name, remark=None, created_by=None):
        """Create a new profile group."""
        if not name or not name.strip():
            raise ValueError("group name must be a non-empty string")
        name = name.strip()
        # L6-24: case-variant groups ('grp'/'Grp') split
        # assignment/filtering; profile names already casefold.
        with self._connect() as conn:
            for row in conn.execute("SELECT name FROM groups"):
                if row["name"].casefold() == name.casefold():
                    raise ValueError(
                        "group '%s' already exists" % row["name"])
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO groups (name, remark, created_at, created_by)"
                    " VALUES (?, ?, ?, ?)",
                    (name, remark,
                     datetime.datetime.now(datetime.timezone.utc).isoformat(),
                     created_by),
                )
        except sqlite3.IntegrityError:
            raise ValueError("group '%s' already exists" % name)
        return {"name": name, "remark": remark}

    def list_groups(self):
        """Return all groups with profile counts, ordered by name."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT g.name, g.remark, g.created_at, g.created_by,
                       COUNT(p.name) AS profile_count
                FROM groups g
                LEFT JOIN profiles p ON p.group_name = g.name
                    AND p.deleted_at IS NULL
                GROUP BY g.name
                ORDER BY g.name
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def update_group(self, name, remark=None):
        """Update a group's remark."""
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE groups SET remark = ? WHERE name = ?",
                (remark, name),
            )
            if cur.rowcount == 0:
                raise ValueError("group '%s' not found" % name)

    def delete_group(self, name):
        """Delete a group; profiles in it become ungrouped."""
        with self._connect() as conn:
            conn.execute(
                "UPDATE profiles SET group_name = NULL WHERE group_name = ?",
                (name,),
            )
            cur = conn.execute("DELETE FROM groups WHERE name = ?", (name,))
            if cur.rowcount == 0:
                raise ValueError("group '%s' not found" % name)

    def assign_group(self, profile_name, group_name):
        """Assign a profile to a group (None to ungroup)."""
        if group_name is not None:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT name FROM groups").fetchall()
            canonical = next(
                (r["name"] for r in rows
                 if r["name"].casefold() == str(group_name).casefold()),
                None)
            if canonical is None:
                raise ValueError("group '%s' not found" % group_name)
            group_name = canonical
        _persona = self.get(profile_name)
        if _persona.get("deleted_at") is not None:
            raise ValueError(
                "profile '%s' is in trash; restore it before editing"
                % profile_name)
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE profiles SET group_name = ? WHERE name = ?",
                (group_name, profile_name),
            )
            if cur.rowcount == 0:
                raise ValueError("profile '%s' not found" % profile_name)

    def list_by_group(self, group_name):
        """Return all personas in a group, ordered by name."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM profiles WHERE group_name = ? "
                "AND deleted_at IS NULL ORDER BY name",
                (group_name,),
            ).fetchall()
        personas = [self._row_to_persona(row) for row in rows]
        for persona in personas:
            persona["tags"] = self.get_tags(persona["name"])
        return personas
