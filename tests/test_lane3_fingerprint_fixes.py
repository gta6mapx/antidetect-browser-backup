"""Master-scan lane3 regression tests (fingerprint/identity/validator)."""
import copy

import pytest

from src.fingerprint.effective import resolve_effective_persona
from src.fingerprints.generator import generate_persona
from src.fingerprints.validator import gate_verdict, validate


def _persona(engine="chromium", os_name="windows", **over):
    p = generate_persona("lane3", os=os_name, engine=engine)
    p.update(over)
    return p


# F1: validator gates presented identity, resolve idempotent
def test_resolve_idempotent_and_validator_no_reresolve():
    p = _persona(locale="en-US", timezone="America/New_York")
    eff = resolve_effective_persona(
        p, {"country": "DE", "timezone": "Europe/Berlin",
            "latitude": 52.52, "longitude": 13.405})
    assert eff["locale"] == "de-DE"
    again = resolve_effective_persona(eff)
    assert again == eff
    verdict = gate_verdict(eff)
    assert verdict["allowed"], verdict["hard_failures"]
    # Presented incoherence must be seen, not masked by re-resolve:
    bad = copy.deepcopy(eff)
    bad["locale"] = "fr-FR"  # presented fr under Berlin tz, ip mode
    bad["languages"] = ["fr-FR", "fr"]
    results = {r["check"]: r for r in validate(bad)}
    assert not results["timezone_locale_region"]["passed"]


def test_resolve_with_new_exit_from_effective_uses_stored():
    p = _persona(locale="en-US", timezone="America/New_York",
                 language_mode="custom", timezone_mode="custom")
    eff = resolve_effective_persona(
        p, {"country": "DE", "timezone": "Europe/Berlin",
            "latitude": 1, "longitude": 2})
    eff2 = resolve_effective_persona(
        eff, {"country": "FR", "timezone": "Europe/Paris",
              "latitude": 48.85, "longitude": 2.35})
    assert eff2["_stored_locale"] == "en-US"
    assert eff2["locale"] == "en-US"  # custom stands


# F2: unlisted exit countries never hard-block
@pytest.mark.parametrize("country,tz", [
    ("KZ", "Asia/Almaty"), ("RS", "Europe/Belgrade"),
    ("GE", "Asia/Tbilisi"), ("KH", "Asia/Phnom_Penh"),
    ("MM", "Asia/Yangon"), ("XX", "Asia/Almaty"),
])
def test_unlisted_exit_country_not_blocked(country, tz):
    p = _persona(locale="en-US", timezone="America/New_York")
    eff = resolve_effective_persona(
        p, {"country": country, "timezone": tz,
            "latitude": 0, "longitude": 0})
    assert eff["locale"].endswith("-" + country) or country == "XX"
    verdict = gate_verdict(eff)
    hard = [r["check"] for r in verdict["hard_failures"]]
    assert "timezone_locale_region" not in hard


# F11: custom pill combos warn, not block
def test_custom_language_ip_timezone_warns_not_blocks():
    p = _persona(locale="en-US", timezone="Europe/Berlin",
                 language_mode="custom", timezone_mode="ip")
    verdict = gate_verdict(p)
    assert verdict["allowed"], verdict["hard_failures"]
    assert any(r["check"] == "timezone_locale_region"
               for r in verdict["warnings"])


# F24: unknown engine hard-fails; aliases dispatch
def test_unknown_engine_blocked():
    p = _persona(engine="firefox")
    p["engine"] = "bogus-engine"
    verdict = gate_verdict(p)
    assert not verdict["allowed"]
    assert any(r["check"] == "engine_known"
               for r in verdict["hard_failures"])


def test_geolocation_bool_rejected():
    p = _persona(geolocation={"latitude": True, "longitude": 10.0},
                 location_mode="custom")
    results = {r["check"]: r for r in validate(p)}
    assert not results["geolocation_timezone_plausible"]["passed"]


# F7/F8/F9 client hints
def test_full_version_from_installed(monkeypatch):
    import src.engines.patchright_engine as pe
    from src.fingerprint.client_hints import derive_user_agent_data
    p = _persona()
    import re
    major = int(re.search(r"Chrome/(\d+)", p["user_agent"]).group(1))
    monkeypatch.setattr(pe, "installed_chromium_version",
                        lambda: (major, "%d.0.8010.12" % major))
    data = derive_user_agent_data(p)
    assert data["uaFullVersion"] == "%d.0.8010.12" % major
    assert all(e["version"] != "%d.0.0.0" % major
               for e in data["fullVersionList"]
               if e["brand"] != "Not_A Brand")


def test_seed_material_ignores_geo():
    from src.fingerprint.client_hints import _seed_material
    p = _persona()
    p.pop("canvas_seed")
    a = _seed_material(dict(p, locale="en-US",
                            timezone="America/New_York"))
    b = _seed_material(dict(p, locale="de-DE",
                            timezone="Europe/Berlin"))
    assert a == b


def test_parse_bool_strict():
    from src.fingerprint.client_hints import parse_bool
    assert parse_bool("false") is False
    assert parse_bool("true") is True
    assert parse_bool(True) is True
    assert parse_bool(0) is False
    assert parse_bool(None, True) is True


# F3/F4/F14/F22 pinned
def _pin(os_name="windows", **over):
    pin = {
        "os": {"windows": "Windows", "macos": "MacOS",
               "linux": "Linux"}[os_name],
        "navigator": {
            "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; "
                         "rv:156.0) Gecko/20100101 Firefox/156.0",
            "platform": "Win32", "hardwareConcurrency": 6,
            "maxTouchPoints": 0},
        "screen": {"width": 1366, "height": 768, "availWidth": 1366,
                   "availHeight": 768, "colorDepth": 24},
        "window": {"outerWidth": 1366, "outerHeight": 768,
                   "innerWidth": 1366, "innerHeight": 589},
        "gpu": {"vendor": "Google Inc. (NVIDIA)",
                "renderer": "ANGLE (NVIDIA, NVIDIA GeForce GTX 980 "
                            "Direct3D11 vs_5_0 ps_5_0)"},
        "headers": {"user-agent": [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:156.0) "
            "Gecko/20100101 Firefox/156.0"]},
        "allFonts": ["Calibri", "Helvetica", "Arial"],
        "plugins": {"plugins": [{"name": "Chrome PDF Viewer"},
                                {"name": "PDF Viewer"}]},
    }
    pin.update(over)
    return pin


def test_pin_geometry_deterministic():
    from src.fingerprints.pinned import sanitize_identity
    pin = sanitize_identity(_pin())
    assert pin["screen"]["availHeight"] == 768 - 48
    assert pin["screen"]["availWidth"] == 1366
    assert pin["window"]["outerHeight"] <= pin["screen"]["availHeight"]
    chrome = pin["window"]["outerHeight"] - pin["window"]["innerHeight"]
    assert 40 <= chrome <= 120
    assert "Helvetica" not in pin["allFonts"]
    names = [p["name"] for p in pin["plugins"]["plugins"]]
    assert names == ["PDF Viewer"]


def test_pin_heal_screen_grow_and_color():
    from src.fingerprints.pinned import _heal_pin_to_persona
    pin = _pin()
    persona = {"os": "windows",
               "screen": {"width": 2560, "height": 1440},
               "hardware_concurrency": 16, "color_depth": 24,
               "viewport": {"width": 2560, "height": 1312},
               "user_agent": pin["navigator"]["userAgent"]}
    healed = _heal_pin_to_persona(copy.deepcopy(pin), persona)
    assert healed["screen"]["availWidth"] == 2560
    assert healed["window"]["innerWidth"] == 2560
    assert healed["navigator"]["hardwareConcurrency"] == 16


def test_sparse_corrupt_pin_rejected():
    from src.fingerprints.pinned import _is_valid_pin
    bad = _pin(screen={"width": 9999, "height": 9999,
                       "colorDepth": 24},
               gpu={"vendor": "Apple Inc.", "renderer": "Apple M4"})
    assert not _is_valid_pin(bad, "windows")
    touch = _pin()
    touch["navigator"]["maxTouchPoints"] = 10
    assert not _is_valid_pin(touch, "windows")
    assert _is_valid_pin(_pin(), "windows")


def test_display_cores_presented_formula(tmp_path):
    from src.fingerprints.pinned import (
        pinned_display_fields, save_pinned_identity)
    save_pinned_identity(str(tmp_path), _pin())
    fields = pinned_display_fields(str(tmp_path))
    import os as _os
    host = len(_os.sched_getaffinity(0)) \
        if hasattr(_os, "sched_getaffinity") else _os.cpu_count()
    plausible = (4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 28, 32)
    allowed = [c for c in plausible if c <= min(6, host)]
    assert fields["hardware_concurrency"] == \
        (allowed[-1] if allowed else 4)
    assert fields["pinned_hardware_concurrency"] == 6
    assert fields["device_pixel_ratio"] == 1
    assert fields["screen_avail"]["height"] == 720


# F5/F6/F9/F10 repair + fallback
def test_repair_vendor_only_keeps_model():
    from src.fingerprints.repair import repair_identity_fields
    p = _persona(webgl_vendor="Intel",
                 webgl_renderer="ANGLE (NVIDIA, NVIDIA GeForce "
                                "RTX 4070 Direct3D11 vs_5_0 ps_5_0)")
    changed = repair_identity_fields(p)
    assert "webgl_renderer" not in changed
    assert changed["webgl_vendor"] == "Google Inc. (NVIDIA)"


def test_repair_os_impossible_gpu_and_fields():
    from src.fingerprints.repair import repaired_persona
    p = _persona(os_name="macos",
                 webgl_vendor="Google Inc. (NVIDIA)",
                 webgl_renderer="ANGLE (NVIDIA, NVIDIA GeForce "
                                "RTX 4070 Direct3D11 vs_5_0 ps_5_0)",
                 touch_points=10, color_depth=32,
                 device_pixel_ratio=99, device_memory=32)
    p.pop("canvas_seed")
    fixed = repaired_persona(p)
    assert "NVIDIA" not in fixed["webgl_renderer"]
    assert fixed["touch_points"] == 0
    assert fixed["color_depth"] == 24
    assert fixed["device_pixel_ratio"] == 1
    assert fixed["device_memory"] == 8
    assert fixed["canvas_seed"]


def test_fallback_persona_engine_and_form():
    from src.fingerprints.generator import fallback_persona
    p = fallback_persona("x", "windows", "camoufox")
    assert p["engine"] == "camoufox"
    assert "Firefox/" in p["user_agent"]
    assert not p["webgl_vendor"].startswith("Google Inc. (")
    verdict = gate_verdict(p)
    assert verdict["allowed"], verdict["hard_failures"]


# F5/F8/F12/F16/F21 spoofer + worker prelude
def test_build_config_strict_bools_and_clamps():
    from src.fingerprint.spoofer import build_config
    p = _persona(noise_canvas="false", noise_webgl="false",
                 do_not_track="false", battery_charging="false",
                 device_pixel_ratio=99, color_depth=32,
                 hardware_concurrency=True)
    cfg = build_config(p)
    assert cfg["noiseCanvas"] is False
    assert cfg["noiseWebgl"] is False
    assert cfg["doNotTrack"] is False
    assert cfg["battery"]["charging"] is False
    assert cfg["devicePixelRatio"] == 1
    assert cfg["colorDepth"] == 24
    assert cfg["hardwareConcurrency"] == 8


def test_build_config_os_impossible_gpu_presented_pool():
    from src.fingerprint.spoofer import build_config
    p = _persona(os_name="macos",
                 webgl_vendor="Google Inc. (NVIDIA)",
                 webgl_renderer="ANGLE (NVIDIA, NVIDIA GeForce "
                                "RTX 4070 Direct3D11 vs_5_0 ps_5_0)")
    cfg = build_config(p)
    assert "NVIDIA" not in cfg["webglRenderer"]
    assert "Apple" in cfg["webglRenderer"]


def test_worker_prelude_webgl_and_intl_explicit():
    from src.fingerprint.spoofer import build_worker_prelude
    prelude = build_worker_prelude(_persona())
    assert "37446" in prelude  # UNMASKED_RENDERER_WEBGL
    assert "OffscreenCanvasRenderingContext2D" in prelude
    assert "Symbol.for" not in prelude
    assert "intlFlags" in prelude


def test_randomized_fields_include_dpr_languages():
    from src.fingerprint.spoofer import randomized_persona_fields
    fresh = _persona(device_pixel_ratio=2)
    fields = randomized_persona_fields(_persona(), fresh)
    assert fields["device_pixel_ratio"] == 2
    assert fields["languages"] == []
    assert fields["battery_level"] is None


def test_identity_js_no_symbol_for_and_rtc_own():
    import pathlib
    js = pathlib.Path("src/fingerprint/identity.js").read_text()
    assert "Symbol.for('ad.identity')" not in js
    assert "redefineProperty(window, name" in js
    assert "copyFromChannel" in js
