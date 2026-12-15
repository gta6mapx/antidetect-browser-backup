"""Persona identity injection script builder (round 2, lane E).

Builds the single JS script installed on Patchright contexts from a
flat persona dict. The script is, in one IIFE scope:

1. ``vendor/fingerprint-suite/utils.js`` — adapted subset of Apify
   fingerprint-suite's injector utils (Apache-2.0, see
   ``vendor/fingerprint-suite/NOTICE``): prototype-level Proxy
   getters, descriptor copy, native-``toString`` redirection,
   error-stack sanitising, WebGL/codecs/userAgentData/Intl overrides.
2. ``src/fingerprint/identity.js`` — our persona layer on top:
   navigator/screen completeness, Client Hints, battery, codec
   coherence (canPlayType + isTypeSupported + mediaCapabilities),
   Intl locale/timezone, seeded stable canvas noise.
3. ``__adApplyIdentity(<config json>)`` with :func:`build_config`.

Replaces the vendored browser-fingerprint-spoofer core, whose
``hasOwnProperty`` guards made navigator/screen spoofing a silent
no-op (WebIDL attributes live on prototypes), whose ``.bind(this)``
broke ``Intl.DateTimeFormat().resolvedOptions()`` outright, and whose
canvas noise used per-call ``Math.random`` while mutating the page
canvas — all verified live on Chromium 153 before this rewrite. The
old vendor tree is retained for attribution/history but no longer
executed.
"""

import hashlib
import json
import os
import re

from src.fingerprint.client_hints import (
    derive_languages,
    derive_user_agent_data,
    parse_bool,
    persona_os,
)

_ROOT = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))
_UTILS_JS = os.path.join(_ROOT, "vendor", "fingerprint-suite", "utils.js")
_IDENTITY_JS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "identity.js")

#: Chrome desktop codec answers (deterministic per UA in the
#: fingerprint-suite datapoints). Keys are MIME subtypes; the utils
#: ``overrideCodecs`` prefixes audio/ and video/.
_AUDIO_CODECS = {
    "ogg": "probably",
    "mpeg": "probably",
    "wav": "probably",
    "x-wav": "probably",
    "mp4": "probably",
    "aac": "maybe",
    "webm": "probably",
    "flac": "probably",
}
_VIDEO_CODECS = {
    "mp4": "probably",
    "webm": "probably",
    "ogg": "probably",
}

#: Retina/scaled-display DPR by (os, screen). Conservative: only
#: sizes whose overwhelmingly common real DPR differs from 1.
_DPR_BY_SCREEN = {
    ("macos", 1512, 982): 2,
    ("macos", 1728, 1117): 2,
    ("macos", 1440, 900): 2,
    ("macos", 2560, 1600): 2,
    ("macos", 1280, 800): 2,
    ("macos", 1920, 1200): 2,
    ("macos", 2560, 1440): 2,
    ("macos", 3840, 2160): 2,
    ("windows", 1536, 864): 1.25,
    ("windows", 1280, 720): 1.25,
}

#: Taskbar/menu-bar height subtracted for availHeight per OS.
_AVAIL_HEIGHT_TRIM = {"windows": 40, "macos": 25, "linux": 0}

_ANGLE_VENDOR_RE = re.compile(r"^ANGLE \(([^,]+),")


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _seed_int(persona, salt):
    # Never the profile name (L1): rename must not change identity.
    from src.fingerprint.client_hints import _seed_material
    digest = hashlib.sha256(
        (salt + ":" + _seed_material(persona)).encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big")


#: Coherent desktop ANGLE renderers for personas with no pinned
#: WebGL identity, per OS (Phase 2 / A11: the seed draw previously
#: covered Windows only, so an empty macOS/Linux renderer leaked the
#: host GPU). Drawn deterministically from the profile seed so the
#: same profile presents the same GPU on every launch. Pools are the
#: generator's Chromium pools — one source for Chrome-format strings.
def _renderer_pool(os_name):
    from src.fingerprints.generator import _WEBGL_POOLS_CHROMIUM
    return _WEBGL_POOLS_CHROMIUM[os_name]


def _gpu_token(gpu, persona):
    vendor_token = str(persona.get("webgl_vendor") or "")
    for token in ("NVIDIA", "Intel", "AMD", "Qualcomm", "Apple"):
        if token in gpu or token in vendor_token:
            return token
    return "Intel"


def _normalize_renderer(persona, renderer):
    """Chrome-format (ANGLE) form of a stored renderer, OS-coherent.

    Personas generated before Phase 2 carry Firefox-format strings
    ("NVIDIA GeForce RTX 4070/PCIe/SSE2", "Apple M2", Mesa strings,
    Camoufox pin strings with a literal ", or similar" suffix) that
    real Chrome never reports (A5/H4). The stored persona is NOT
    rewritten; the presented string is repaired deterministically
    here, keeping the same GPU model. Repair is OS-aware (M1): a
    macOS Intel GPU becomes an ANGLE Metal renderer (never
    Direct3D/NVIDIA), a Linux Intel/AMD GPU gains its Mesa prefix,
    and an ANGLE string drawn for another OS is re-based.
    """
    renderer = str(renderer).strip()
    _os0 = persona_os(persona)
    _impossible = (
        (_os0 == "macos" and any(t in renderer for t in
                                 ("NVIDIA", "Adreno", "Direct3D",
                                  "GeForce", "Radeon RX")))
        or (_os0 in ("windows", "linux") and "Apple" in renderer)
        or (_os0 == "linux" and ("Direct3D" in renderer
                                 or "Metal" in renderer))
        or (_os0 == "windows" and "Metal" in renderer))
    if _impossible:
        # Presented identity must be OS-possible even when the
        # stored persona is not (repair persists the same fix).
        pool = _renderer_pool(_os0)
        return pool[_seed_int(persona, "webgl") % len(pool)][1]
    if renderer.endswith(", or similar"):
        renderer = renderer[: -len(", or similar")].strip()
    os_name = persona_os(persona)
    gpu = renderer
    match = re.match(r"^ANGLE \(([^,]+),\s*(.*)\)$", renderer)
    angle_token = match.group(1).strip() if match else None
    if match:
        inner = match.group(2)
        # Strip backend tails to recover the bare GPU model.
        inner = re.sub(r"\s+Direct3D11.*$", "", inner)
        inner = re.sub(r",\s*OpenGL [\d.]+$", "", inner)
        inner = re.sub(r"^ANGLE Metal Renderer:\s*", "", inner)
        inner = re.sub(r",\s*Unspecified Version$", "", inner)
        gpu = inner.strip()
        # ANGLE strings pass through verbatim (stored renderer
        # wins; device-id pool forms included) unless the backend
        # is impossible on this OS or Linux Mesa prefix is missing.
        if os_name == "windows" and "Metal" not in renderer:
            return renderer
        if os_name == "macos" and "Direct3D" not in renderer:
            return renderer
        if os_name == "linux" and "Direct3D" not in renderer \
                and "Metal" not in renderer:
            if ("Intel" in gpu or "AMD" in gpu) and "Mesa" not in gpu:
                pass  # fall through to add the Mesa prefix
            else:
                return renderer
    gpu = gpu.replace("/PCIe/SSE2", "").strip() \
        if os_name != "linux" else gpu.strip()
    if os_name == "macos":
        token = angle_token if angle_token in (
            "NVIDIA", "Intel", "AMD", "Qualcomm", "Apple") \
            else _gpu_token(gpu, persona)
        if gpu.startswith("Apple"):
            token = "Apple"
        return ("ANGLE (%s, ANGLE Metal Renderer: %s, "
                "Unspecified Version)" % (token, gpu))
    if os_name == "linux":
        token = angle_token if angle_token in (
            "NVIDIA", "Intel", "AMD", "Qualcomm", "Apple") \
            else _gpu_token(gpu, persona)
        if token in ("Intel", "AMD") and not gpu.startswith("Mesa"):
            gpu = "Mesa " + gpu
        if token == "NVIDIA" and "/PCIe/SSE2" not in gpu:
            gpu = gpu + "/PCIe/SSE2"
        return "ANGLE (%s, %s, OpenGL 4.6)" % (token, gpu)
    token = angle_token if angle_token in (
        "NVIDIA", "Intel", "AMD", "Qualcomm", "Apple") \
        else _gpu_token(gpu, persona)
    return ("ANGLE (%s, %s Direct3D11 vs_5_0 ps_5_0, D3D11)"
            % (token, gpu))


def _webgl_renderer(persona):
    """Presented renderer: stored (format-repaired) or seed draw."""
    if str(persona.get("webgl_mode") or "").strip().lower() == "real":
        return ""  # user chose Real: host GPU presents, no override
    renderer = str(persona.get("webgl_renderer") or "")
    if renderer:
        return _normalize_renderer(persona, renderer)
    pool = _renderer_pool(persona_os(persona))
    return pool[_seed_int(persona, "webgl") % len(pool)][1]


def _webgl_vendor(persona):
    """UNMASKED_VENDOR_WEBGL coherent with the presented renderer.

    Real Chrome reports ``Google Inc. (<GPU vendor>)`` for ANGLE
    renderers; a stored bare ``Google Inc.`` / Firefox vendor token
    is repaired to match the presented renderer.
    """
    renderer = _webgl_renderer(persona)
    match = _ANGLE_VENDOR_RE.match(renderer)
    if match:
        return "Google Inc. (%s)" % match.group(1).strip()
    return str(persona.get("webgl_vendor") or "") or "Google Inc. (Intel)"


#: Chrome deviceMemory buckets (spec; cap 8).
_DEVICE_MEMORY_BUCKETS = (0.25, 0.5, 1, 2, 4, 8)


def _device_memory(persona):
    """Presented deviceMemory: bucket-snapped, capped at 8 (A5).

    Existing personas storing 16/32 present 8 — the value real
    Chrome would report on that hardware — without rewriting the
    stored field.
    """
    try:
        dm = float(persona.get("device_memory") or 8)
    except (TypeError, ValueError):
        dm = 8.0
    snapped = _DEVICE_MEMORY_BUCKETS[0]
    for bucket in _DEVICE_MEMORY_BUCKETS:
        if dm >= bucket:
            snapped = bucket
    return int(snapped) if float(snapped).is_integer() else snapped


def _noise(persona, key, default):
    """Noise toggle: explicit bool wins, unset uses ``default``.

    Defaults preserve the pre-Phase-2 presented identity (canvas
    noise was always on; webgl/audio noise did not exist) while
    making the toggles real: explicit False/True now takes effect.
    """
    value = persona.get(key)
    return parse_bool(value, default)


def _battery(persona):
    """Pinned plausible desktop battery state, seeded per profile.

    ``dischargingTime: None`` encodes Infinity across JSON (identity.js
    converts back). Optional flat persona overrides:
    ``battery_level`` / ``battery_charging``.
    """
    level = persona.get("battery_level")
    if level is None:
        level = (1.0, 1.0, 1.0, 0.98, 0.95, 0.92, 0.89)[
            _seed_int(persona, "battery") % 7]
    try:
        level = float(level)
    except (TypeError, ValueError):
        level = 1.0
    if isinstance(persona.get("battery_level"), bool):
        level = 1.0
    level = max(0.0, min(1.0, level))
    charging = persona.get("battery_charging")
    charging = parse_bool(charging, True)
    if charging:
        charging_time = 0 if level >= 1.0 else 600 + (
            _seed_int(persona, "battery-charge") % 3000)
        discharging_time = None  # Infinity while charging
    else:
        charging_time = None  # Infinity while discharging
        discharging_time = 3600 + (_seed_int(persona, "battery-dis") % 7200)
    return {
        "charging": charging,
        "level": level,
        "chargingTime": charging_time,
        "dischargingTime": discharging_time,
    }


def _presented_fonts(persona, os_name):
    """Persona fonts minus cross-OS markers (F5/F14)."""
    fonts = [str(f) for f in (persona.get("fonts") or [])]
    apple = {"Helvetica", "Geneva", "San Francisco", "SF Pro",
             "SF Pro Text", "New York", "Menlo", "Lucida Grande",
             "Apple Chancery"}
    windows = {"Calibri", "Segoe UI", "Agency FB", "Cambria",
               "Candara", "Consolas", "Constantia", "Corbel"}
    drop = apple if os_name == "windows" else \
        windows if os_name == "macos" else \
        {"Segoe UI", "Calibri", "San Francisco", "SF Pro", "Geneva"}
    return [f for f in fonts if f not in drop]


def context_identity_kwargs(persona):
    """Playwright context kwargs for presented geometry (F17).

    Engine wiring: merge into build_context_kwargs so DPR/screen
    are native (matchMedia/visualViewport/layout agree with the
    JS devicePixelRatio) instead of JS-only.
    """
    cfg = build_config(persona)
    return {
        "device_scale_factor": cfg["devicePixelRatio"],
        "screen": {"width": cfg["screenWidth"],
                   "height": cfg["screenHeight"]},
        "viewport": {"width": cfg["viewportWidth"],
                     "height": cfg["viewportHeight"]},
    }


def randomized_persona_fields(persona, fresh):
    """Fields a random_fingerprint launch must rotate (F21).

    Includes DPR/languages/battery/DNT/noise toggles the old
    fresh-keys list missed (stale DPR vs fresh screen). Engine
    wiring: apply over a copy, gate the result, surface failure
    in health instead of silently launching stored identity.
    """
    fields = {}
    for key in ("user_agent", "platform", "screen", "viewport",
                "webgl_vendor", "webgl_renderer",
                "hardware_concurrency", "device_memory",
                "color_depth", "canvas_seed", "fonts",
                "touch_points", "device_pixel_ratio"):
        if fresh.get(key) is not None:
            fields[key] = fresh[key]
    fields["languages"] = []
    fields["battery_level"] = None
    fields["battery_charging"] = None
    fields["do_not_track"] = parse_bool(persona.get("do_not_track"))
    return fields


_PLATFORM_FOR_OS = {"windows": "Win32", "macos": "MacIntel",
                    "linux": "Linux x86_64"}


def build_config(persona):
    """Map a flat persona dict to the identity-layer config.

    Everything is derived deterministically from persona fields that
    already exist (UA/os/locale/screen/canvas_seed/...), so existing
    profiles gain coherence without a schema migration.

    Phase 2 / A11: a missing UA or screen raises instead of
    fabricating a plausible identity (Win32/1920x1080/New_York)
    from an empty persona — a launch that cannot present the
    persona must fail loud, not present a invented device.
    """
    fp = persona or {}
    user_agent = str(fp.get("user_agent") or "")
    if not user_agent:
        raise ValueError(
            "persona has no user_agent; refusing to fabricate an "
            "identity for injection")
    screen = fp.get("screen") or {}
    if not screen.get("width") or not screen.get("height"):
        raise ValueError(
            "persona has no screen width/height; refusing to "
            "fabricate an identity for injection")
    os_name = persona_os(fp)
    width = int(screen["width"])
    height = int(screen["height"])
    is_chrome = "Chrome/" in user_agent
    languages = derive_languages(fp)
    dpr = fp.get("device_pixel_ratio")
    if dpr is None or isinstance(dpr, bool):
        dpr = _DPR_BY_SCREEN.get((os_name, width, height), 1)
    try:
        dpr = float(dpr)
    except (TypeError, ValueError):
        dpr = 1
    _allowed_dpr = (1, 1.25, 1.5, 1.75, 2, 2.25, 2.5, 3)
    dpr = min(_allowed_dpr, key=lambda a: abs(a - dpr)) \
        if 0.5 <= dpr <= 3 else 1
    if float(dpr).is_integer():
        dpr = int(dpr)
    color_depth = fp.get("color_depth")
    if color_depth not in (24, 30):
        color_depth = 24
    if color_depth == 30 and os_name != "macos":
        color_depth = 24
    if os_name == "macos" and dpr == 2 and color_depth == 24:
        color_depth = 30  # retina mac presents 30 (F17)
    cores = fp.get("hardware_concurrency")
    if isinstance(cores, bool):
        cores = 8
    elif not isinstance(cores, int):
        try:
            cores = int(cores)
        except (TypeError, ValueError):
            cores = 8
    cores = max(2, min(32, cores))
    # Display language (E4 wiring): effective copies carry
    # _display_locale (None = Real, leave host Intl alone); a raw
    # persona derives it from display_lang_mode the same way.
    if "_display_locale" in fp:
        display_locale = fp["_display_locale"]
    elif str(fp.get("display_lang_mode") or "").lower() == "real":
        display_locale = None
    elif str(fp.get("display_lang_mode") or "").lower() == "custom":
        display_locale = (fp.get("display_locale")
                          or fp.get("locale") or languages[0])
    else:
        display_locale = languages[0]
    webgpu_mode = str(fp.get("webgpu_mode") or "based").strip().lower()
    if webgpu_mode not in ("based", "real", "disabled"):
        webgpu_mode = "based"
    renderer = _webgl_renderer(fp)
    viewport = fp.get("viewport") or {}
    try:
        vp_w = int(viewport.get("width") or width)
        vp_h = int(viewport.get("height") or max(200, height - 80))
    except (TypeError, ValueError):
        vp_w, vp_h = width, max(200, height - 80)
    vp_w = max(200, min(vp_w, width))
    vp_h = max(200, min(vp_h, height))
    avail_h = height - _AVAIL_HEIGHT_TRIM.get(os_name, 0)
    # Window chrome: outer = inner width, inner height + browser UI
    # (~80px), capped at the available screen (M8: outer==inner is a
    # headless tell; outer > avail is impossible, H4).
    outer_w = vp_w
    outer_h = min(avail_h, vp_h + 80)
    if outer_h <= vp_h:
        outer_h = min(height, vp_h + 40)
    return {
        "userAgent": user_agent,
        "appVersion": user_agent[8:] if user_agent.startswith("Mozilla/")
                      else user_agent,
        "vendor": "Google Inc." if is_chrome else "",
        "platform": fp.get("platform") or _PLATFORM_FOR_OS[os_name],
        "language": languages[0],
        "languages": languages,
        "displayLocale": display_locale,
        "hardwareConcurrency": cores,
        "deviceMemory": _device_memory(fp),
        "doNotTrack": parse_bool(fp.get("do_not_track")),
        "screenWidth": width,
        "screenHeight": height,
        "availWidth": width,
        "availHeight": avail_h,
        "availTop": _AVAIL_HEIGHT_TRIM.get(os_name, 0)
                    if os_name == "macos" else 0,
        "availLeft": 0,
        "colorDepth": color_depth,
        "pixelDepth": color_depth,
        "devicePixelRatio": dpr,
        # Architecture derives from the PRESENTED renderer (M1).
        "userAgentData": derive_user_agent_data(
            fp, presented_renderer=renderer),
        "webglVendor": _webgl_vendor(fp),
        "webglRenderer": renderer,
        "viewportWidth": vp_w,
        "viewportHeight": vp_h,
        "outerWidth": outer_w,
        "outerHeight": outer_h,
        # Stable per-profile network/storage surface (M8: host
        # connection estimate differed between tabs; quota was
        # exactly 10 GiB). Seeded, non-round, plausible desktop.
        "connection": {
            "effectiveType": "4g",
            "downlink": (10, 10, 9.5, 8.6, 7.4)[
                _seed_int(fp, "downlink") % 5],
            "rtt": (50, 50, 75, 100)[
                _seed_int(fp, "rtt") % 4],
            "saveData": False,
        },
        "storageQuota": int((180 + _seed_int(fp, "quota") % 420)
                            * 1024 ** 3
                            + _seed_int(fp, "quota-bytes") % 10 ** 8),
        "webgpuMode": webgpu_mode,
        "webrtcDisabled": str(fp.get("webrtc_mode") or "")
            .strip().lower() == "disabled",
        # Persona font list for FontFaceSet.check (A4): the check
        # surface presents the persona list; glyph rendering remains
        # host fonts (labelled in the dashboard).
        "fonts": _presented_fonts(fp, os_name),
        "noiseCanvas": _noise(fp, "noise_canvas", True),
        "noiseWebgl": _noise(fp, "noise_webgl", False),
        "noiseAudio": _noise(fp, "noise_audio", False),
        "audioCodecs": dict(_AUDIO_CODECS),
        "videoCodecs": dict(_VIDEO_CODECS),
        "codecMimes": sorted(
            ["audio/" + key for key in _AUDIO_CODECS]
            + ["video/" + key for key in _VIDEO_CODECS]),
        "battery": _battery(fp),
        "timezone": fp.get("timezone") or "America/New_York",
        "canvasSeedInt": _seed_int(fp, "canvas") & 0xFFFFFFFF,
    }



#: Placeholder in the worker prelude replaced per-construction by
#: the JS wrap with the worker's original URL (location/importScripts
#: resolution). The CDP auto-attach path needs no replacement: the
#: worker keeps its real URL natively.
WORKER_URL_PLACEHOLDER = "__AD_WORKER_URL__"


def build_worker_prelude(persona, config=None):
    """Persona prelude for worker realms (dedicated/shared/SW).

    Phase 2 / A2 + deep10 H2/H5. Two delivery paths share this
    prelude: (1) CDP ``Target.setAutoAttach`` pauses the worker
    before its script runs and evaluates the prelude in its realm
    (native semantics fully preserved -- real URL, shared state,
    importScripts, CSP); (2) the JS constructor wrap (standalone
    script use) prepends it to a blob copy. It pins WorkerNavigator
    identity, Client Hints high-entropy values (CDP metadata alone
    left ``uaFullVersion`` as the real binary build), Intl default
    locale for every constructor (only DateTimeFormat was pinned;
    NumberFormat leaked host locale), and DNT. Getters are
    native-shaped: ``Function.prototype.toString`` is redirected
    for our functions exactly like the main-frame utils do.
    """
    cfg = config if config is not None else build_config(persona)
    values = {
        "userAgent": cfg["userAgent"],
        "appVersion": cfg["appVersion"],
        "platform": cfg["platform"],
        "language": cfg["language"],
        "languages": cfg["languages"],
        "hardwareConcurrency": cfg["hardwareConcurrency"],
        "deviceMemory": cfg["deviceMemory"],
        "vendor": cfg["vendor"],
        "doNotTrack": "1" if cfg["doNotTrack"] else None,
        "timezone": cfg["timezone"],
        "displayLocale": cfg["displayLocale"],
        "fonts": cfg["fonts"],
        "userAgentData": cfg["userAgentData"],
        "webglVendor": cfg["webglVendor"],
        "webglRenderer": cfg["webglRenderer"],
        "noiseCanvas": cfg["noiseCanvas"],
        "canvasSeedInt": cfg["canvasSeedInt"],
        "identityHash": hashlib.sha256(
            (cfg["userAgent"] + "|" + cfg["webglRenderer"] + "|"
             + ",".join(cfg["languages"]) + "|"
             + str(cfg["canvasSeedInt"])).encode()).hexdigest()[:16],
        "workerUrl": WORKER_URL_PLACEHOLDER,
    }
    return (
        "(function(){'use strict';"
        "var cfg=" + json.dumps(values) + ";"
        "try{var _syms=Object.getOwnPropertySymbols(self);"
        "for(var _i=0;_i<_syms.length;_i++){"
        "if(String(_syms[_i].description||'').indexOf('ad.identity')===0"
        "&&self[_syms[_i]]===cfg.identityHash)return;}"
        "Object.defineProperty(self,Symbol('ad.identity'),"
        "{value:cfg.identityHash});}catch(e){}"
        # Native-shaped toString for our getters/functions.
        "var nativeFns=new WeakSet();"
        # Proxy, not a plain function (F13): native toString has
        # no prototype own property and descriptor keys length,name.
        "try{var origToString=Function.prototype.toString;"
        "var toStringProxy=new Proxy(origToString,{"
        "apply:function(target,ctx){"
        "if(nativeFns.has(ctx)){"
        "return 'function '+(ctx.name||'')+'() { [native code] }';}"
        "return origToString.call(ctx);},"
        "setPrototypeOf:function(target,newProto){"
        "var node=newProto;var seen=new Set();"
        "while(node){if(node===target||seen.has(node)){"
        "throw new TypeError('Cyclic __proto__ value');}"
        "seen.add(node);node=Object.getPrototypeOf(node);}"
        "return Reflect.setPrototypeOf(target,newProto);}});"
        "Object.defineProperty(Function.prototype,'toString',"
        "{value:toStringProxy,writable:true,configurable:true});"
        "}catch(e){}"
        "function getter(v,name,orig){"
        "var check=function(ctx){"
        "if(ctx!==navigator&&!(typeof WorkerNavigator!=='undefined'"
        "&&ctx instanceof WorkerNavigator)"
        "&&!(typeof NavigatorUAData!=='undefined'"
        "&&ctx instanceof NavigatorUAData)"
        "&&!(navigator.userAgentData&&ctx===navigator.userAgentData)"
        "&&!(self.location&&ctx===self.location)){"
        "throw new TypeError('Illegal invocation');}};"
        "if(orig){var proxy;proxy=new Proxy(orig,{"
        "apply:function(target,ctx){check(ctx);return v;},"
        "setPrototypeOf:function(target,newProto){"
        "var node=newProto;var seen=new Set();"
        "while(node){if(node===target||node===proxy||seen.has(node)){"
        "throw new TypeError('Cyclic __proto__ value');}"
        "seen.add(node);node=Object.getPrototypeOf(node);}"
        "return Reflect.setPrototypeOf(target,newProto);}});"
        "nativeFns.add(proxy);return proxy;}"
        "var g=function(){check(this);return v;};"
        "try{Object.defineProperty(g,'name',"
        "{value:name?('get '+name):''});}catch(e){}"
        "nativeFns.add(g);return g;}"
        "try{var proto=Object.getPrototypeOf(navigator);"
        "var nav={userAgent:cfg.userAgent,appVersion:cfg.appVersion,"
        "platform:cfg.platform,language:cfg.language,"
        "languages:Object.freeze(cfg.languages.slice()),"
        "hardwareConcurrency:cfg.hardwareConcurrency,"
        "vendor:cfg.vendor,webdriver:false,maxTouchPoints:0};"
        "if('deviceMemory' in navigator){"
        "nav.deviceMemory=cfg.deviceMemory;}"
        "if(cfg.doNotTrack&&'doNotTrack' in navigator){"
        "nav.doNotTrack=cfg.doNotTrack;}"
        "Object.keys(nav).forEach(function(k){"
        "try{var d=Object.getOwnPropertyDescriptor(proto,k);"
        "Object.defineProperty(proto,k,"
        "{get:getter(nav[k],k,d&&d.get),"
        "enumerable:true,configurable:true});}catch(e){}});"
        "}catch(e){}"
        # Client Hints: brands/mobile/platform + high-entropy pin.
        "try{var uad=cfg.userAgentData;"
        "if(uad&&navigator.userAgentData){"
        "var uproto=Object.getPrototypeOf(navigator.userAgentData);"
        "var brands=Object.freeze(uad.brands.map(function(b){"
        "return Object.freeze({brand:b.brand,version:b.version});}));"
        "[['brands',brands],['mobile',uad.mobile],"
        "['platform',uad.platform]].forEach(function(pair){"
        "try{var d=Object.getOwnPropertyDescriptor(uproto,pair[0]);"
        "Object.defineProperty(uproto,pair[0],"
        "{get:getter(pair[1],pair[0],d&&d.get),enumerable:true,"
        "configurable:true});"
        "}catch(e){}});"
        "var origGHEV=uproto.getHighEntropyValues;"
        "var ghev=function(hints){"
        "var self2=this;"
        "return Promise.resolve(origGHEV.call(self2,hints))"
        ".then(function(data){"
        "var out={brands:brands,mobile:uad.mobile,"
        "platform:uad.platform};"
        "(hints||[]).forEach(function(h){"
        "if(h in uad){out[h]=uad[h];}"
        "else if(data&&h in data){out[h]=data[h];}});"
        "return out;});};"
        "nativeFns.add(ghev);"
        "Object.defineProperty(uproto,'getHighEntropyValues',"
        "{value:ghev,writable:true,configurable:true});"
        "}}catch(e){}"
        # Intl: pin ONLY omitted locale/timezone (F16: explicit
        # Intl.DateTimeFormat('fr-FR',{timeZone:'UTC'}) must keep
        # fr-FR/UTC in resolvedOptions and formatting).
        "try{var intlFlags=new WeakMap();"
        "['DateTimeFormat','NumberFormat','Collator','PluralRules',"
        "'RelativeTimeFormat','ListFormat','DisplayNames',"
        "'Segmenter'].forEach(function(name){"
        "var Orig=Intl[name];if(!Orig)return;"
        "var Wrapped=function(locales,options){"
        "var defaultedLocale=(locales===undefined||locales===null);"
        "if(defaultedLocale&&cfg.displayLocale){"
        "locales=cfg.displayLocale;}"
        "var inst=new Orig(locales,options);"
        "intlFlags.set(inst,{locale:defaultedLocale,"
        "tz:!(options&&options.timeZone)});"
        "return inst;};"
        "Wrapped.prototype=Orig.prototype;"
        "if(Orig.supportedLocalesOf){"
        "Wrapped.supportedLocalesOf="
        "Orig.supportedLocalesOf.bind(Orig);}"
        "nativeFns.add(Wrapped);"
        "try{Object.defineProperty(Intl,name,"
        "{value:Wrapped,writable:true,configurable:true});"
        "}catch(e){}});"
        "['DateTimeFormat','NumberFormat'].forEach(function(n){"
        "var orig=Intl[n].prototype.resolvedOptions;"
        "var ro=function(){var o=orig.call(this);"
        "var f=intlFlags.get(this);"
        "if(f&&f.locale&&cfg.displayLocale){"
        "o.locale=cfg.displayLocale;}"
        "if(f&&f.tz&&n==='DateTimeFormat'&&cfg.timezone){"
        "o.timeZone=cfg.timezone;}"
        "return o;};nativeFns.add(ro);"
        "Object.defineProperty(Intl[n].prototype,'resolvedOptions',"
        "{value:ro,writable:true,configurable:true});});"
        "}catch(e){}"
        # Worker WebGL (F12): OffscreenCanvas contexts leaked host
        # SwiftShader while main tab was spoofed. Pin unmasked
        # vendor/renderer + caps on both WebGL prototypes.
        "try{if(cfg.webglRenderer){"
        "[self.WebGLRenderingContext,self.WebGL2RenderingContext]"
        ".forEach(function(Ctor){"
        "if(!Ctor||!Ctor.prototype.getParameter)return;"
        "var origGP=Ctor.prototype.getParameter;"
        "var gp=function(param){"
        "if(!(this instanceof Ctor)){"
        "throw new TypeError('Illegal invocation');}"
        "if(param===37445)return cfg.webglVendor;"
        "if(param===37446)return cfg.webglRenderer;"
        "if(param===0x0D33||param===0x851C||param===0x84E8){"
        "var nat=origGP.call(this,param);"
        "return Math.max(nat||0,16384);}"
        "if(param===0x0D3A)return new Int32Array([16384,16384]);"
        "return origGP.call(this,param);};"
        "nativeFns.add(gp);"
        "Object.defineProperty(Ctor.prototype,'getParameter',"
        "{value:gp,writable:true,configurable:true});});"
        "}}catch(e){}"
        # Worker canvas noise parity scheme (matches identity.js).
        "try{if(cfg.noiseCanvas&&self.OffscreenCanvasRenderingContext2D){"
        "var seed=cfg.canvasSeedInt>>>0;"
        "var proto2=self.OffscreenCanvasRenderingContext2D.prototype;"
        "var origGID=proto2.getImageData;"
        "var gid=function(){"
        "var img=origGID.apply(this,arguments);"
        "try{var sx=Math.max(0,Math.floor(arguments[0]||0));"
        "var sy=Math.max(0,Math.floor(arguments[1]||0));"
        "var fw=this.canvas?this.canvas.width:img.width;"
        "var data=img.data;"
        "for(var y=0;y<img.height;y++){"
        "for(var x=0;x<img.width;x++){"
        "var pp=(sy+y)*fw+(sx+x);"
        "var h=(Math.imul(pp+1,2654435761)^seed)>>>0;"
        "if(h%997>=3)continue;"
        "var i=(y*img.width+x)*4+((h>>>8)%3);"
        "var want=(h>>>16)&1;"
        "if((data[i]&1)!==want){"
        "data[i]+=data[i]<255?1:-1;}}}}catch(e){}"
        "return img;};"
        "nativeFns.add(gid);"
        "Object.defineProperty(proto2,'getImageData',"
        "{value:gid,writable:true,configurable:true});"
        "}}catch(e){}"
        # Blob-wrap path only: present the original URL and resolve
        # relative importScripts against it. On the CDP path
        # workerUrl stays the placeholder and this is inert.
        "try{if(cfg.workerUrl&&cfg.workerUrl.indexOf('__AD_')!==0){"
        "var wurl=cfg.workerUrl;"
        "try{var lproto=Object.getPrototypeOf(self.location);"
        "var hd=Object.getOwnPropertyDescriptor(lproto,'href');"
        "Object.defineProperty(lproto,'href',"
        "{get:getter(wurl,'href',hd&&hd.get),enumerable:true,"
        "configurable:true});"
        "var u=new URL(wurl);"
        "[['origin',u.origin],['protocol',u.protocol],"
        "['host',u.host],['hostname',u.hostname],['port',u.port],"
        "['pathname',u.pathname],['search',u.search],"
        "['hash',u.hash]].forEach(function(pair){"
        "try{Object.defineProperty(lproto,pair[0],"
        "{get:getter(pair[1]),enumerable:true,configurable:true});}"
        "catch(e){}});}catch(e){}"
        "if(typeof self.importScripts==='function'){"
        "var origImport=self.importScripts;"
        "var wrappedImport=function(){"
        "var urls=Array.prototype.map.call(arguments,"
        "function(u2){try{return new URL(u2,wurl).href;}"
        "catch(e){return u2;}});"
        "return origImport.apply(self,urls);};"
        "nativeFns.add(wrappedImport);"
        "try{Object.defineProperty(self,'importScripts',"
        "{value:wrappedImport,writable:true,configurable:true});}"
        "catch(e){}}"
        "}}catch(e){}"
        "try{if(self.fonts&&self.fonts.check&&cfg.fonts.length){"
        "var pf=new Set(cfg.fonts.map(function(f){"
        "return String(f).toLowerCase();}));"
        "var origCheck=self.fonts.check.bind(self.fonts);"
        "var checkFn=function(font){"
        "var head=String(font||'').split(',')[0].trim();"
        "var q=head.match(/\"([^\"]+)\"|'([^']+)'/);"
        "var name=q?(q[1]||q[2]):head.split(/\\s+/).filter("
        "function(w){return !/^(italic|oblique|normal|bold|"
        "bolder|lighter|small-caps|\\d+(\\.\\d+)?(px|pt|em|rem|%)"
        "(\\/\\S+)?|\\d{3})$/i.test(w);}).join(' ');"
        "name=name.trim().toLowerCase();"
        "if(name&&['serif','sans-serif','monospace'].indexOf(name)<0){"
        "return pf.has(name);}"
        "return origCheck(font);};"
        "nativeFns.add(checkFn);"
        "Object.defineProperty(Object.getPrototypeOf(self.fonts),"
        "'check',{value:checkFn,writable:true,configurable:true});"
        "}}catch(e){}"
        "})();"
    )


def build_injection_script(persona, worker_wrap=True):
    """Self-contained identity injection script for a persona.

    Idempotent per document (deep10 H1): applying it twice in one
    document is a no-op, so canvas/WebGL/audio noise can never
    stack. ``worker_wrap=False`` when the CDP auto-attach path owns
    worker realms (the blob constructor wrap is then unnecessary
    and its semantic costs -- SharedWorker splitting, CSP blob
    blocks, blob: location -- are avoided entirely).
    """
    config = build_config(persona)
    config["workerPrelude"] = (build_worker_prelude(persona, config)
                               if worker_wrap else None)
    return (
        "(function(){\n"
        + _read(_UTILS_JS)
        + "\n"
        + _read(_IDENTITY_JS)
        + "\n__adApplyIdentity(" + json.dumps(config) + ");\n"
        + "})();\n"
    )


def attribution():
    """Attribution for the adapted upstream injection technique."""
    return (
        "Injection technique adapted from fingerprint-suite (Apify, "
        "Apache-2.0): https://github.com/apify/fingerprint-suite "
        "(see vendor/fingerprint-suite/NOTICE). Persona identity layer "
        "is original to this project."
    )
