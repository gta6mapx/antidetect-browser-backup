#!/usr/bin/env python3
"""Lane A: identity-salt churn + screen-cap drift.

1) The vendor identity salt hashed the WHOLE pin, and identity_seed
   hashed UA/screen/cores, so a viewport/DPR edit, a Firefox version
   refresh, or a screen/cores edit redrew fonts/GPU/audio/media --
   values a real PC keeps across those events. Fix: freeze the
   identity seed into the pin (legacy value, so existing profiles
   present byte-identical seeded values) and use it for every seeded
   draw; UA version tokens leave the seed material everywhere else.
2) Headful launch clamped the pinned screen to the host display, so
   a 2560x1440 persona on a 1920x1080 monitor presented a different
   screen (and, via the seed, different fonts/GPU) than the pin /
   dashboard, and changed again on another monitor. Fix: a caller-
   pinned fingerprint keeps its screen; only the window box is
   clamped to fit the real display.
"""
import copy
import hashlib
import os
import sys
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401

UA = ("Mozilla/5.0 (Windows NT 10.0; rv:156.0) "
      "Gecko/20100101 Firefox/156.0")


def _pin():
    return {"os": "Windows",
            "navigator": {"userAgent": UA, "platform": "Win32",
                          "hardwareConcurrency": 8,
                          "maxTouchPoints": 0},
            "screen": {"width": 2560, "height": 1440,
                       "colorDepth": 24},
            "window": {}, "headers": {"user-agent": [UA]}}


def _persona(**over):
    p = {"os": "windows", "screen": {"width": 2560, "height": 1440},
         "hardware_concurrency": 8,
         "viewport": {"width": 1280, "height": 720}}
    p.update(over)
    return p


def _legacy_seed(pin):
    """Pre-fix presented seed: salt = sha256(whole pin), seed = crc
    of UA|platform|screen|cores|salt (verbatim UA)."""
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


def _ensure(tmp_path, persona):
    from src.fingerprints.pinned import (
        ensure_pinned_identity, save_pinned_identity)
    save_pinned_identity(str(tmp_path), _pin())
    return ensure_pinned_identity(str(tmp_path), "windows",
                                  persona=persona)


# --- 1. salt / seed churn ------------------------------------------------

def test_ensure_freezes_legacy_seed_no_presented_change(tmp_path):
    from src.fingerprints.pinned import (
        _heal_pin_to_persona, _presented_gpu_fonts, sanitize_identity)
    healed = _heal_pin_to_persona(sanitize_identity(_pin()), _persona())
    before = _presented_gpu_fonts(healed)
    pin = _ensure(tmp_path, _persona())
    # Frozen seed is exactly the legacy presented seed: migrating an
    # existing profile redraws nothing.
    assert pin["_identity_seed"] == _legacy_seed(healed)
    assert _presented_gpu_fonts(pin) == before


def test_viewport_dpr_edit_keeps_seed_and_presented(tmp_path):
    from src.fingerprints.pinned import (
        _presented_gpu_fonts, ensure_pinned_identity)
    pin = _ensure(tmp_path, _persona())
    edited = ensure_pinned_identity(
        str(tmp_path), "windows",
        persona=_persona(viewport={"width": 1600, "height": 900},
                         device_pixel_ratio=1.25, color_depth=30))
    assert edited["_identity_seed"] == pin["_identity_seed"]
    assert _presented_gpu_fonts(edited) == _presented_gpu_fonts(pin)


def test_screen_cores_edit_keeps_seed_and_fonts(tmp_path):
    from src.fingerprints.pinned import (
        _presented_gpu_fonts, ensure_pinned_identity)
    pin = _ensure(tmp_path, _persona())
    edited = ensure_pinned_identity(
        str(tmp_path), "windows",
        persona=_persona(screen={"width": 1920, "height": 1080},
                         hardware_concurrency=16))
    assert edited["_identity_seed"] == pin["_identity_seed"]
    # Fonts are the machine's, not the monitor's/CPU's. (GPU sampling
    # stays conditioned on screen/cores for plausibility.)
    assert _presented_gpu_fonts(edited)[2] == \
        _presented_gpu_fonts(pin)[2]


def test_version_refresh_keeps_seed_and_presented(tmp_path):
    from src.fingerprints.pinned import (
        _presented_gpu_fonts, load_pinned_identity,
        refresh_pin_version)
    pin = _ensure(tmp_path, _persona())
    result = refresh_pin_version(str(tmp_path), major=157)
    assert result["refreshed"] is True
    after = load_pinned_identity(str(tmp_path))
    assert "Firefox/157.0" in after["navigator"]["userAgent"]
    assert after["_identity_seed"] == pin["_identity_seed"]
    assert _presented_gpu_fonts(after) == _presented_gpu_fonts(pin)


def test_identity_seed_ignores_ua_version():
    from camoufox.fingerprints import identity_seed
    base = {"navigator.userAgent": UA, "navigator.platform": "Win32",
            "screen.width": 1920, "screen.height": 1080,
            "navigator.hardwareConcurrency": 8}
    bumped = dict(base, **{"navigator.userAgent":
                           UA.replace("156.0", "157.0")})
    assert identity_seed(base, 42) == identity_seed(bumped, 42)


def test_seedless_patchright_seed_ignores_chrome_version():
    from src.fingerprint.client_hints import _seed_int
    p1 = {"user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                        "AppleWebKit/537.36 Chrome/153.0.0.0 "
                        "Safari/537.36",
          "os": "windows", "platform": "Win32",
          "screen": {"width": 1920, "height": 1080}}
    p2 = dict(p1, user_agent=p1["user_agent"].replace("153", "154"))
    assert _seed_int(p1, "webgl") == _seed_int(p2, "webgl")
    # canvas_seed personas were already stable; keep it that way.
    p3 = dict(p1, canvas_seed="abc123")
    p4 = dict(p2, canvas_seed="abc123")
    assert _seed_int(p3, "webgl") == _seed_int(p4, "webgl")


# --- 2. screen cap drift ---------------------------------------------------

def test_clamp_window_to_display_keeps_screen():
    from camoufox.fingerprints import clamp_window_to_display
    config = {"screen.width": 2560, "screen.height": 1440,
              "screen.availWidth": 2560, "screen.availHeight": 1392,
              "window.outerWidth": 2560, "window.outerHeight": 1392,
              "window.innerWidth": 2560, "window.innerHeight": 1306,
              "window.screenX": 400, "window.screenY": 200}
    clamp_window_to_display(config, 1920, 1080)
    # Persona screen/avail untouched: identity does not drift with
    # the host monitor.
    assert config["screen.width"] == 2560
    assert config["screen.height"] == 1440
    assert config["screen.availWidth"] == 2560
    assert config["screen.availHeight"] == 1392
    # Window box fits the real display, chrome delta preserved,
    # position on the real display.
    assert config["window.outerWidth"] == 1920
    assert config["window.outerHeight"] == 1080
    assert config["window.innerWidth"] == 1920
    assert config["window.innerHeight"] == 1080 - 86
    assert config["window.screenX"] == 0
    assert config["window.screenY"] == 0


def test_clamp_window_to_display_noop_when_fits():
    from camoufox.fingerprints import clamp_window_to_display
    config = {"screen.width": 1920, "screen.height": 1080,
              "window.outerWidth": 1280, "window.outerHeight": 720,
              "window.screenX": 10, "window.screenY": 10}
    before = dict(config)
    clamp_window_to_display(config, 1920, 1080)
    assert config == before
    clamp_window_to_display(config, None, None)
    assert config == before


def test_launch_options_pinned_screen_not_capped(tmp_path, monkeypatch):
    """End-to-end vendor config build: pinned 2560x1440 on a
    1920x1080 display keeps screen + seeded draws; window fits."""
    import camoufox.utils as utils
    from camoufox.fingerprints import Screen
    from src.fingerprints.pinned import _presented_gpu_fonts

    pin = _ensure(tmp_path, _persona())
    monkeypatch.setattr(utils, "add_default_addons",
                        lambda addons, exclude: None)
    monkeypatch.setattr(utils, "warn_if_package_outdated",
                        lambda: None)
    # No real binary in this unit test: config validation against
    # the binary's properties.json is not what is under test.
    monkeypatch.setattr(utils, "validate_config",
                        lambda config, path=None: None)
    monkeypatch.setattr(
        utils, "warn_if_executable_predates_playwright",
        lambda path: None)
    captured = {}

    def _capture_env(config_map, user_agent_os, path=None):
        captured.update(config_map)
        return {}

    monkeypatch.setattr(utils, "get_env_vars", _capture_env)
    opts = utils.launch_options(
        headless=False, os=["windows"], fingerprint=copy.deepcopy(pin),
        i_know_what_im_doing=True, executable_path="/bin/true",
        ff_version=156, screen=Screen(max_width=1920, max_height=1080),
        locale="de-DE", config={"navigator.maxTouchPoints": 0})
    assert opts  # playwright kwargs built without a real binary
    config = captured
    assert config["screen.width"] == 2560
    assert config["screen.height"] == 1440
    assert config["window.outerWidth"] <= 1920
    assert config["window.outerHeight"] <= 1080
    # Seeded draws agree with the pin/dashboard recompute.
    _vendor, renderer, fonts = _presented_gpu_fonts(pin)
    assert config["fonts"] == fonts
    assert config["webGl:renderer"] == renderer
