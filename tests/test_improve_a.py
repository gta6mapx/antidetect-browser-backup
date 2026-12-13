"""Improvement plan (agent A): pinning, gate, WebRTC, touch, injection."""

import json
import os
import random

import pytest

from src.fingerprints.generator import generate_persona
from src.fingerprints.pinned import (
    ensure_pinned_identity,
    load_pinned_identity,
    pinned_display_fields,
    pinned_path,
    regenerate_fingerprint_fields,
    repin_identity,
    sanitize_identity,
)
from src.fingerprints.validator import (
    LaunchGateError,
    enforce_launch_gate,
    gate_verdict,
)
from src.fingerprint.webrtc import (
    CHROMIUM_WEBRTC_FLAG,
    chromium_webrtc_args,
    firefox_webrtc,
    webrtc_protection,
)


def _persona(**over):
    p = generate_persona("gate-test", os="windows",
                         rng=random.Random(7))
    p.update(over)
    return p


# -- #1 pinned identity ----------------------------------------------------

def test_sanitize_strips_geo_and_forces_touch_zero():
    drawn = {
        "browser": "Firefox", "os": "Windows",
        "navigator": {"userAgent": "Mozilla/5.0 Firefox/156.0",
                      "platform": "Win32", "maxTouchPoints": 10},
        "screen": {"width": 1920, "height": 1080},
        "location": {"country": "DE"},
        "intl": {"timeZone": "Europe/Berlin"},
        "languages": ["de-DE"],
    }
    clean = sanitize_identity(drawn)
    assert "location" not in clean and "intl" not in clean
    assert "languages" not in clean
    assert clean["navigator"]["maxTouchPoints"] == 0
    assert drawn["navigator"]["maxTouchPoints"] == 10  # input untouched


def test_ensure_pinned_identity_persists_and_reuses(tmp_path):
    d = str(tmp_path / "prof")
    first = ensure_pinned_identity(d, "windows")
    assert os.path.isfile(pinned_path(d))
    second = ensure_pinned_identity(d, "windows")
    assert first == second
    assert first["navigator"]["maxTouchPoints"] == 0
    assert "intl" not in first and "location" not in first
    on_disk = json.loads(open(pinned_path(d)).read())
    assert on_disk == first


def test_ensure_pinned_identity_redraws_on_os_mismatch(tmp_path):
    d = str(tmp_path / "prof")
    win = ensure_pinned_identity(d, "windows")
    mac = ensure_pinned_identity(d, "macos")
    assert mac != win
    assert load_pinned_identity(d) == mac


def test_repin_and_display_fields(tmp_path):
    d = str(tmp_path / "prof")
    ensure_pinned_identity(d, "windows")
    repin_identity(d, "windows")
    fields = pinned_display_fields(d)
    assert fields["touch_points"] == 0
    assert "Firefox/" in fields["user_agent"]
    assert fields["screen"]["width"] > 0
    assert "timezone" not in fields and "locale" not in fields
    assert pinned_display_fields(str(tmp_path / "nope")) is None


def test_build_launch_kwargs_passes_pin_and_humanize():
    from src.browser.launcher import build_launch_kwargs
    pin = {"navigator": {"userAgent": "x Firefox/156.0"}}
    kwargs = build_launch_kwargs(
        {"name": "p1", "os": "windows", "humanize": 1.2},
        pinned_fingerprint=pin)
    assert kwargs["fingerprint"] is pin
    assert kwargs["humanize"] == 1.2
    kwargs2 = build_launch_kwargs({"name": "p1", "os": "windows"})
    assert "fingerprint" not in kwargs2
    assert "humanize" not in kwargs2  # default off, per-profile opt-in


# -- #20 regenerate (flat schema) ------------------------------------------

def test_regenerate_returns_flat_fields_and_repins(tmp_path):
    d = str(tmp_path / "prof")
    ensure_pinned_identity(d, "windows")
    before = load_pinned_identity(d)
    persona = _persona(engine="camoufox")
    fields = regenerate_fingerprint_fields(persona, profile_dir=d,
                                           rng=random.Random(3))
    assert "fingerprint" not in fields  # flat, no nested dict
    assert fields["touch_points"] == 0
    assert fields["viewport"]["height"] <= fields["screen"]["height"]
    after = load_pinned_identity(d)
    assert after != before  # re-pinned
    # display UA = pin UA with Firefox major rewritten to installed
    import re
    assert re.sub(r"\d+", "N", fields["user_agent"]) == re.sub(
        r"\d+", "N", after["navigator"]["userAgent"])


def test_regenerate_preserves_geo_when_proxy_attached():
    persona = _persona(engine="patchright",
                       proxy={"host": "127.0.0.1", "port": 9,
                              "type": "socks5"},
                       timezone="Europe/Berlin", locale="de-DE")
    fields = regenerate_fingerprint_fields(persona, rng=random.Random(3))
    assert fields["timezone"] == "Europe/Berlin"
    assert fields["locale"] == "de-DE"


# -- #9 validator gate ------------------------------------------------------

def test_gate_allows_clean_persona():
    verdict = gate_verdict(_persona())
    assert verdict["allowed"], verdict["hard_failures"]
    enforce_launch_gate(_persona())  # no raise


def test_gate_blocks_ua_os_contradiction():
    bad = _persona(os="macos")  # windows UA/platform, macos declared
    verdict = gate_verdict(bad)
    assert not verdict["allowed"]
    assert any(f["check"] == "ua_os_token"
               for f in verdict["hard_failures"])
    with pytest.raises(LaunchGateError):
        enforce_launch_gate(bad)


def test_gate_blocks_viewport_over_screen():
    bad = _persona(viewport={"width": 4000, "height": 3000})
    assert not gate_verdict(bad)["allowed"]


def test_gate_warn_tier_does_not_block():
    # Statistical: uncommon resolution + touchpoints are warn-tier.
    p = _persona(screen={"width": 1600, "height": 900},
                 viewport={"width": 1600, "height": 820},
                 touch_points=5)
    verdict = gate_verdict(p)
    assert verdict["allowed"]
    assert verdict["warnings"]
    enforce_launch_gate(p)


def test_gate_override_is_logged_and_allows(caplog):
    bad = _persona(os="macos", validator_override=True)
    with caplog.at_level("WARNING"):
        verdict = enforce_launch_gate(bad)
    assert verdict["allowed"] and verdict["overridden"]
    assert "OVERRIDE" in caplog.text


# -- WebRTC policy -----------------------------------------------------------

_PROXY = {"host": "127.0.0.1", "port": 9, "type": "socks5"}


def test_webrtc_proxy_mode_protects_both_engines():
    persona = {"proxy": _PROXY, "webrtc_mode": "proxy"}
    assert webrtc_protection(persona) == "proxy-only"
    assert chromium_webrtc_args(persona) == [CHROMIUM_WEBRTC_FLAG]
    block, prefs = firefox_webrtc(persona)
    assert block is True
    assert prefs["media.peerconnection.enabled"] is False
    assert prefs["media.peerconnection.ice.proxy_only"] is True


def test_webrtc_default_mode_is_proxy():
    assert webrtc_protection({"proxy": _PROXY}) == "proxy-only"
    # Phase 2 / A14: no-proxy proxy-mode is public-interface-only
    # (LAN candidates hidden), only explicit real is the default.
    assert webrtc_protection({}) == "public-interface-only"
    assert webrtc_protection({"webrtc_mode": "real"}) == "real"
    assert chromium_webrtc_args({}) == [
        "--webrtc-ip-handling-policy=default_public_interface_only"]
    assert chromium_webrtc_args({"webrtc_mode": "real"}) == []


def test_webrtc_real_is_explicit_opt_out():
    persona = {"proxy": _PROXY, "webrtc_mode": "real"}
    assert webrtc_protection(persona) == "real"
    assert chromium_webrtc_args(persona) == []
    block, prefs = firefox_webrtc(persona)
    assert block is False and prefs == {}


def test_webrtc_disabled_without_proxy():
    persona = {"webrtc_mode": "disabled"}
    assert webrtc_protection(persona) == "disabled"
    assert chromium_webrtc_args(persona) == [CHROMIUM_WEBRTC_FLAG]
    block, prefs = firefox_webrtc(persona)
    assert block is True
    assert prefs["media.peerconnection.enabled"] is False


def test_patchright_kwargs_carry_webrtc_flag_and_no_touch():
    from src.engines.patchright_engine import build_context_kwargs
    persona = _persona(engine="patchright", proxy=_PROXY,
                       webrtc_mode="proxy")
    kwargs = build_context_kwargs(persona, headless=True)
    assert CHROMIUM_WEBRTC_FLAG in kwargs["args"]
    assert kwargs["has_touch"] is False
    assert kwargs["is_mobile"] is False


def test_camoufox_kwargs_block_webrtc_behind_proxy():
    from src.browser.launcher import build_launch_kwargs
    kwargs = build_launch_kwargs(
        {"name": "p1", "os": "windows", "proxy": _PROXY,
         "webrtc_mode": "proxy"})
    assert kwargs["block_webrtc"] is True
    assert kwargs["firefox_user_prefs"][
        "media.peerconnection.ice.proxy_only"] is True
    assert kwargs["firefox_user_prefs"][
        "dom.w3c_touch_events.enabled"] == 0


# -- touch + consolidated injection -----------------------------------------

def test_consolidated_script_persona_wins_and_touch_zero():
    # Round 2 lane E: prototype Proxy getters replace the old
    # instance defineProperty overrides (which leaked descriptors,
    # threw on re-injection, and sat next to a hasOwnProperty-guarded
    # spoofer that silently never ran).
    from src.fingerprint.injection import build_consolidated_script
    persona = _persona(platform="Win32", touch_points=10)
    script = build_consolidated_script(persona)
    assert "maxTouchPoints: 0" in script
    assert '"platform": "Win32"' in script
    assert "overrideInstancePrototype" in script
    assert "hasOwnProperty(prop)" not in script


def test_readback_probe_reports_drift():
    from src.fingerprint.injection import readback_probe

    class FakePage:
        def evaluate(self, js):
            return {"userAgent": "ua", "platform": "Linux x86_64",
                    "maxTouchPoints": 10, "hardwareConcurrency": 8,
                    "deviceMemory": 8, "language": "en-US",
                    "timezone": "Europe/Berlin", "screenWidth": 1920,
                    "screenHeight": 1080, "webdriver": False}

    persona = _persona(platform="Win32",
                       screen={"width": 1920, "height": 1080},
                       hardware_concurrency=8, device_memory=8,
                       locale="en-US", timezone="Europe/Berlin",
                       user_agent="ua")
    result = readback_probe(FakePage(), persona)
    # Extended probe (lane E) also flags fields the fake page lacks.
    assert {"platform", "maxTouchPoints"} <= set(result["drift"])
