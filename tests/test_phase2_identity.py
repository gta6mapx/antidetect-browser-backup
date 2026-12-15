"""Phase 2 identity-truth regressions (A2-A14, E4/E5).

Each test pins a finding from the Dec 12 debug analysis: effective
locale gating (A3), locale table/mode defaults (A9), generator
coherence + validator warnings (A5), injection barrier + worker
prelude + fonts/WebGPU/noise wiring (A2/A4/A7/E4), wire Client
Hints metadata (A8), Camoufox pin display/sanitize/constraints
(A6/A12), mode-field honesty (E4), edit-save diff contract (A10),
fail-loud config + nested-fingerprint removal (A11), assorted
coherence (A13) and WebRTC labels/policy (A14).

Real-browser evidence: tests/manual_phase2_identity.py.
"""

import json
import os
import random

import pytest

from src.fingerprint.client_hints import (
    accept_language_header, derive_languages, derive_user_agent_data,
    effective_locale)
from src.fingerprint.effective import (
    language_mode, resolve_effective_persona, timezone_mode)
from src.fingerprint.spoofer import build_config, build_injection_script
from src.fingerprints.generator import generate_persona
from src.fingerprints.validator import gate_verdict, validate
from src.proxy.geosync import country_from_timezone, suggest_locale

WIN_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
          "AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/153.0.8010.12 Safari/537.36")


def _win(**over):
    p = {
        "name": "p2", "os": "windows", "engine": "patchright",
        "user_agent": WIN_UA, "platform": "Win32",
        "screen": {"width": 1920, "height": 1080},
        "viewport": {"width": 1920, "height": 1000},
        "locale": "uk-UA", "timezone": "Europe/Berlin",
        "language_mode": "ip", "timezone_mode": "ip",
        "languages": ["uk-UA", "uk"],
        "webgl_vendor": "Google Inc. (NVIDIA)",
        "webgl_renderer": ("ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 "
                           "Direct3D11 vs_5_0 ps_5_0, D3D11)"),
        "fonts": ["Segoe UI", "Calibri", "Arial"],
        "hardware_concurrency": 8, "device_memory": 8,
        "touch_points": 0, "color_depth": 24,
        "canvas_seed": "0123456789abcdef", "proxy": None,
    }
    p.update(over)
    return p


# -- A3/A9 effective locale, tz-from-exit, table, defaults ----------

def test_a3_ip_mode_stale_locale_not_hard_blocked():
    verdict = gate_verdict(_win())
    assert verdict["allowed"], verdict["hard_failures"]


def test_a3_custom_contradiction_still_blocked():
    # Lane3 F11: custom language + ip timezone is an independent-
    # pill combo our UI allows; warn, never launch-block. Both
    # custom stays hard (fully user-authored contradiction).
    verdict = gate_verdict(_win(language_mode="custom"))
    assert verdict["allowed"], verdict["hard_failures"]
    assert "timezone_locale_region" in [
        f["check"] for f in verdict["warnings"]]
    both = gate_verdict(_win(language_mode="custom",
                             timezone_mode="custom"))
    assert not both["allowed"]


def test_a3_effective_from_exit_geo():
    eff = resolve_effective_persona(_win(), exit_geo={
        "country": "DE", "timezone": "Europe/Berlin",
        "latitude": 52.52, "longitude": 13.405})
    assert eff["locale"] == "de-DE"
    assert eff["timezone"] == "Europe/Berlin"
    assert eff["geolocation"] == {"latitude": 52.52, "longitude": 13.405}
    assert eff["languages"] == ["de-DE", "de", "en-US", "en"]
    # Stored persona untouched.
    assert _win()["locale"] == "uk-UA"


def test_a3_exit_move_rederives_both():
    eff = resolve_effective_persona(_win(), exit_geo={
        "country": "US", "timezone": "America/Chicago",
        "latitude": 41.8, "longitude": -87.6})
    assert eff["timezone"] == "America/Chicago"
    assert eff["locale"] == "en-US"


def test_a9_timezone_table_gaps_closed():
    for tz, cc, locale in [
            ("America/Los_Angeles", "US", "en-US"),
            ("America/Chicago", "US", "en-US"),
            ("Europe/Kyiv", "UA", "uk-UA"),
            ("Europe/Kiev", "UA", "uk-UA"),
            ("Asia/Karachi", "PK", "en-PK"),
            ("Europe/Helsinki", "FI", "fi-FI"),
            ("Australia/Perth", "AU", "en-AU"),
            ("Asia/Kathmandu", "NP", "ne-NP")]:
        assert country_from_timezone(tz) == cc, tz
        assert suggest_locale(cc) == locale, tz
        assert effective_locale(
            {"language_mode": "ip", "locale": "xx-XX",
             "timezone": tz}) == locale, tz


def test_a9_unset_mode_defaults_ip_both_engines():
    assert language_mode({}) == "ip"
    assert timezone_mode({}) == "ip"
    assert effective_locale(
        {"locale": "uk-UA", "timezone": "Europe/Berlin"}) == "de-DE"
    from src.browser.launcher import build_launch_kwargs
    kwargs = build_launch_kwargs(
        {"name": "p", "os": "windows", "locale": "uk-UA",
         "timezone": "Europe/Berlin",
         "proxy": {"type": "socks5", "host": "127.0.0.1", "port": 9}})
    # ip mode + proxy: locale left to geoip derivation, not stored.
    assert kwargs.get("locale") != "uk-UA"


def test_a9_ip_mode_drops_contradicting_languages():
    langs = derive_languages(_win())
    assert langs == ["de-DE", "de", "en-US", "en"]
    assert "uk-UA" not in langs
    header = accept_language_header(_win())
    assert "uk" not in header


def test_a13_accept_language_q_floor():
    p = _win(language_mode="custom", locale="en-US",
             languages=["en-US"] + ["x%d-US" % i for i in range(14)])
    header = accept_language_header(p)
    assert "q=-" not in header and "q=0.0" not in header


# -- A5 generator coherence + validator warnings ---------------------

@pytest.mark.parametrize("engine,persona_engine", [
    ("chromium", "patchright"), ("firefox", "camoufox")])
@pytest.mark.parametrize("os_name", ["windows", "macos", "linux"])
def test_a5_generated_personas_coherent(engine, persona_engine, os_name):
    for i in range(40):
        p = generate_persona("g", os=os_name, engine=engine,
                             rng=random.Random(i * 13 + 5))
        p["engine"] = persona_engine
        assert p["device_memory"] <= 8
        if engine == "chromium":
            assert p["webgl_renderer"].startswith("ANGLE ("), p
            assert p["webgl_vendor"].startswith("Google Inc. ("), p
        if os_name == "windows":
            assert (p["screen"]["width"], p["screen"]["height"]) \
                not in ((1512, 982), (1728, 1117))
        failures = [r for r in validate(p) if not r["passed"]]
        assert failures == [], (engine, os_name, failures)


def test_a5_validator_warns_impossible_values():
    p = _win(device_memory=32,
             webgl_vendor="NVIDIA",
             webgl_renderer="NVIDIA GeForce RTX 4070/PCIe/SSE2",
             screen={"width": 1512, "height": 982},
             viewport={"width": 1512, "height": 902})
    warnings = {w["check"] for w in gate_verdict(p)["warnings"]}
    assert "device_memory_sane" in warnings
    assert "webgl_format_coherent" in warnings
    assert "screen_os_coherent" in warnings
    # Warn tier: still launches (presented values are repaired).
    assert gate_verdict(p)["allowed"]


def test_a5_presented_values_repaired_not_rewritten():
    p = _win(device_memory=32, webgl_vendor="NVIDIA",
             webgl_renderer="NVIDIA GeForce RTX 4070/PCIe/SSE2")
    cfg = build_config(p)
    assert cfg["deviceMemory"] == 8
    assert cfg["webglRenderer"].startswith("ANGLE (NVIDIA,")
    assert "4070" in cfg["webglRenderer"]
    assert cfg["webglVendor"] == "Google Inc. (NVIDIA)"
    assert p["device_memory"] == 32  # stored untouched


def test_a5_arm_architecture_for_adreno_and_apple():
    data = derive_user_agent_data(_win(
        webgl_renderer="ANGLE (Qualcomm, Qualcomm(R) Adreno(TM) "
                       "X1-85 GPU Direct3D11 vs_5_0 ps_5_0, D3D11)"))
    assert data["architecture"] == "arm"
    data = derive_user_agent_data(_win(
        os="macos", webgl_renderer="ANGLE (Apple, ANGLE Metal "
                                   "Renderer: Apple M2, "
                                   "Unspecified Version)"))
    assert data["architecture"] == "arm"


# -- A11 fail-loud config, nested fingerprint, seed GPU all OS ------

def test_a11_build_config_raises_on_empty_persona():
    with pytest.raises(ValueError):
        build_config({})
    with pytest.raises(ValueError):
        build_config({"user_agent": WIN_UA})  # no screen


def test_a11_nested_fingerprint_no_longer_wins():
    from src.fingerprint.injection import build_consolidated_script
    p = _win(fingerprint={"user_agent": "NESTED-UA-SHOULD-NOT-APPEAR",
                          "platform": "NestedPlatform"})
    script = build_consolidated_script(p)
    assert "NESTED-UA-SHOULD-NOT-APPEAR" not in script
    assert "Win32" in script


@pytest.mark.parametrize("os_name,platform", [
    ("windows", "Win32"), ("macos", "MacIntel"),
    ("linux", "Linux x86_64")])
def test_a11_empty_renderer_seed_drawn_all_os(os_name, platform):
    p = _win(os=os_name, platform=platform,
             webgl_vendor="", webgl_renderer="")
    first, second = build_config(p), build_config(dict(p))
    assert first["webglRenderer"].startswith("ANGLE (")
    assert first["webglRenderer"] == second["webglRenderer"]


# -- A2/A4/A7/E4 injection script wiring -----------------------------

def test_worker_wrap_installs_on_own_property():
    # Worker is an own data property of window, not a prototype
    # getter: overrideInstancePrototype silently no-ops on it
    # (verified live — workers kept host identity). The wrap must
    # redefine the own property and guard against double-wrapping.
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    js = open(os.path.join(root, "src/fingerprint/identity.js"),
              encoding="utf-8").read()
    assert "installWrapped('Worker')" in js
    assert "installWrapped('SharedWorker')" in js
    assert "redefineProperty(window, name, {value: Wrapped})" in js
    assert "__adWrapped" in js


def test_worker_prelude_and_wrap_in_script():
    script = build_injection_script(_win())
    assert "workerPrelude" in script
    assert "SharedWorker" in script
    # Prelude pins the worker identity fields that leaked (A2).
    from src.fingerprint.spoofer import build_worker_prelude
    prelude = build_worker_prelude(_win())
    for token in ("Win32", "de-DE", "hardwareConcurrency",
                  "deviceMemory", "webdriver"):
        assert token in prelude


def test_fonts_webgpu_noise_wiring_in_config_and_script():
    cfg = build_config(_win())
    assert cfg["fonts"] == ["Segoe UI", "Calibri", "Arial"]
    assert cfg["noiseCanvas"] is True       # unset = on (presented)
    assert cfg["noiseWebgl"] is False       # unset = off
    assert cfg["noiseAudio"] is False
    assert cfg["webgpuMode"] == "based"
    cfg2 = build_config(_win(noise_canvas=False, noise_webgl=True,
                             noise_audio=True, webgpu_mode="disabled"))
    assert cfg2["noiseCanvas"] is False
    assert cfg2["noiseWebgl"] is True and cfg2["noiseAudio"] is True
    assert cfg2["webgpuMode"] == "disabled"
    script = build_injection_script(_win())
    assert "document.fonts" in script
    assert "requestAdapter" in script
    assert "readPixels" in script
    assert "getChannelData" in script


def test_webgl_mode_real_presents_host():
    cfg = build_config(_win(webgl_mode="real"))
    assert cfg["webglRenderer"] == ""


def test_display_lang_modes():
    assert build_config(_win())["displayLocale"] == "de-DE"
    assert build_config(
        _win(display_lang_mode="real"))["displayLocale"] is None
    assert build_config(
        _win(display_lang_mode="custom"))["displayLocale"] == "uk-UA"


class _FakeSession:
    def __init__(self, fail=False):
        self.sent = []
        self.fail = fail

    def send(self, method, params=None):
        self.sent.append((method, params))
        if self.fail:
            raise RuntimeError("cdp dead")
        return {}


class _FakePage:
    def __init__(self, context):
        self.context = context
        self.url = "about:blank"
        self.main_frame = object()
        self.handlers = {}

    def on(self, event, handler):
        self.handlers[event] = handler


class _FakeContext:
    def __init__(self, fail=False):
        self.pages = [_FakePage(self)]
        self.fail = fail
        self.page_handler = None

    def new_cdp_session(self, page):
        return _FakeSession(fail=self.fail)

    def add_init_script(self, script):
        pass

    def on(self, event, handler):
        self.page_handler = handler


def test_a7_injection_barrier_synchronous_and_metadata():
    from src.fingerprint.injection import install_consolidated_injection
    ctx = _FakeContext()
    handle = install_consolidated_injection(ctx, _win())
    assert handle.injected_pages == 1  # existing page, synchronously
    assert handle.errors == []
    # UA metadata pins native Client Hints (A8).
    session_methods = [m for m, _ in
                       handle._sessions[0].sent]
    assert "Emulation.setUserAgentOverride" in session_methods
    params = [p for m, p in handle._sessions[0].sent
              if m == "Emulation.setUserAgentOverride"][0]
    meta = params["userAgentMetadata"]
    assert meta["platform"] == "Windows"
    assert {b["brand"] for b in meta["fullVersionList"]} >= {
        "Chromium", "Google Chrome"}
    assert params["acceptLanguage"].startswith("de-DE")


def test_a7_injection_failure_is_loud_not_swallowed():
    from src.fingerprint.injection import install_consolidated_injection
    ctx = _FakeContext(fail=True)
    with pytest.raises(RuntimeError):
        install_consolidated_injection(ctx, _win())


def test_a7_readback_status_and_drift():
    from src.fingerprint import injection
    observed = {
        "userAgent": WIN_UA, "platform": "Linux x86_64",
        "vendor": "Google Inc.", "maxTouchPoints": 0,
        "hardwareConcurrency": 8, "deviceMemory": 8,
        "language": "de-DE", "languages": ["de-DE", "de", "en-US", "en"],
        "timezone": "Europe/Berlin", "screenWidth": 1920,
        "screenHeight": 1080, "screenAvailWidth": 1920,
        "screenAvailHeight": 1040, "devicePixelRatio": 1,
        "userAgentDataPlatform": "Windows",
        "userAgentDataBrands": ["Chromium/153", "Google Chrome/153",
                                "Not_A Brand/8"],
        "webglVendor": "Google Inc. (NVIDIA)",
        "webglRenderer": _win()["webgl_renderer"],
        "webdriver": False,
    }
    orig = injection._cdp_evaluate
    injection._cdp_evaluate = lambda page, expr: dict(observed)
    try:
        health = injection.readback_probe(object(), _win())
    finally:
        injection._cdp_evaluate = orig
    assert health["status"] == "drift"
    assert health["drift"]["platform"]["observed"] == "Linux x86_64"


# -- A6/A12 Camoufox pin ----------------------------------------------

def test_a12_sanitize_strips_geo_residue():
    from src.fingerprints.pinned import sanitize_identity
    drawn = {
        "navigator": {"userAgent": "Mozilla/5.0 Firefox/156.0",
                      "platform": "Win32", "maxTouchPoints": 10,
                      "language": "de", "languages": ["de", "en-US"]},
        "screen": {"width": 1920, "height": 1080},
        "headers": {"accept-language": ["de,en-US;q=0.7"],
                    "user-agent": ["Mozilla/5.0 Firefox/156.0"]},
        "voices": [{"name": "Microsoft Katja", "lang": "de-DE"}],
        "location": {"country": "DE"},
    }
    clean = sanitize_identity(drawn)
    assert "language" not in clean["navigator"]
    assert "languages" not in clean["navigator"]
    assert "accept-language" not in clean["headers"]
    assert "voices" not in clean
    assert clean["navigator"]["maxTouchPoints"] == 0
    assert drawn["navigator"]["language"] == "de"  # input untouched


def test_a6_pinned_display_fields_include_gpu_and_labels(tmp_path):
    from src.fingerprints.pinned import (
        pinned_display_fields, save_pinned_identity)
    d = str(tmp_path / "prof")
    save_pinned_identity(d, {
        "navigator": {"userAgent": "Mozilla/5.0 Firefox/156.0",
                      "platform": "Win32", "hardwareConcurrency": 8,
                      "maxTouchPoints": 0},
        "screen": {"width": 1920, "height": 1080, "colorDepth": 24,
                   "availWidth": 1920, "availHeight": 1040},
        "window": {"outerWidth": 1920, "outerHeight": 1040},
        "gpu": {"vendor": "Google Inc. (Intel)",
                "renderer": "ANGLE (Intel, Intel(R) HD Graphics 400 "
                            "Direct3D11 vs_5_0 ps_5_0), or similar"},
    })
    fields = pinned_display_fields(d)
    # Lane3 F3: display GPU is the vendor-sampled presented pair,
    # not pin gpu fiction; vendor token matches renderer.
    assert fields["webgl_vendor"].startswith("Google Inc. (")
    token = fields["webgl_vendor"].split("(")[1].rstrip(")")
    assert token in fields["webgl_renderer"]
    # Lane3 F4/F14: viewport is inner (outer - 86 chrome);
    # fonts are the presented subset, not a None label.
    assert fields["viewport"] == {"width": 1920, "height": 946}
    assert fields["device_memory"] is None
    assert isinstance(fields["fonts"], list) and fields["fonts"]
    assert fields["canvas_seed"] is None


def test_a12_constrained_draw_matches_persona_screen_cores():
    from src.fingerprints.pinned import draw_identity
    pin = draw_identity("windows", persona={
        "screen": {"width": 1920, "height": 1080},
        "hardware_concurrency": 8})
    assert pin["screen"]["width"] == 1920
    assert pin["screen"]["height"] == 1080
    assert pin["navigator"]["hardwareConcurrency"] == 8
    assert "language" not in pin["navigator"]


# -- E4 mode scopes honesty --------------------------------------------

def test_e4_mode_scopes_truthful_and_complete():
    from src.profiles.manager import MODE_FIELD_SCOPES
    assert len(MODE_FIELD_SCOPES) == 24  # + dns_mode (Dec 14 2026)
    for field in ("noise_mediadevice", "noise_clientrects",
                  "sync_mode", "bsettings_mode"):
        assert MODE_FIELD_SCOPES[field].startswith("not applied"), field
    assert "not applied on Chromium" in MODE_FIELD_SCOPES["noise_speech"]
    for field in ("timezone_mode", "language_mode", "webrtc_mode",
                  "location_mode", "random_fingerprint",
                  "restore_tabs", "hardware_acceleration",
                  "display_locale"):
        assert MODE_FIELD_SCOPES[field].startswith("applied"), field
    # No stale pre-Phase-2 claims.
    joined = " ".join(MODE_FIELD_SCOPES.values())
    assert "wiring pending" not in joined
    assert "camoufox-only" not in joined
    assert "fonts list is applied directly" not in joined


def test_e4_app_js_no_fabricated_seeds_or_hardcoded_versions():
    app = open(os.path.join(
        os.path.dirname(__file__), "..", "src", "gui", "static",
        "app.js"), encoding="utf-8").read()
    assert "seedFor" not in app
    assert "Chrome 153" not in app and "Firefox 156" not in app
    assert "Not applied" in app
    assert "mode_field_scopes" in app
    assert "collectEditPayload" in app  # changed-fields submit (A10)


def test_e4_location_ext_random_wiring_kwargs():
    from src.browser.launcher import build_launch_kwargs
    base = {"name": "p", "os": "windows", "locale": "de-DE",
            "timezone": "Europe/Berlin",
            "language_mode": "custom", "timezone_mode": "custom",
            "geolocation": {"latitude": 52.5, "longitude": 13.4}}
    blocked = build_launch_kwargs(dict(base, location_mode="block"))
    assert blocked.get("geolocation") is None
    assert blocked.get("geoip") is False
    custom = build_launch_kwargs(
        dict(base, location_mode="custom", location_perm="ask"))
    assert custom["geolocation"]["latitude"] == 52.5
    assert "permissions" not in custom  # ask actually asks
    allowed = build_launch_kwargs(
        dict(base, location_mode="custom", location_perm="allow"))
    assert allowed["permissions"] == ["geolocation"]
    pin = {"navigator": {"userAgent": "x Firefox/156.0"}}
    kwargs = build_launch_kwargs(base, pinned_fingerprint=pin)
    assert kwargs["i_know_what_im_doing"] is True


def test_e4_patchright_kwargs_location_and_tz_real():
    from src.engines.patchright_engine import build_context_kwargs
    p = _win(geolocation={"latitude": 52.5, "longitude": 13.4},
             location_mode="custom", location_perm="ask")
    kwargs = build_context_kwargs(p, headless=True)
    assert kwargs["geolocation"]["latitude"] == 52.5
    assert "permissions" not in kwargs
    blocked = build_context_kwargs(
        _win(geolocation={"latitude": 52.5, "longitude": 13.4},
             location_mode="block"), headless=True)
    assert "geolocation" not in blocked
    real = build_context_kwargs(_win(timezone_mode="real"),
                                headless=True)
    assert "timezone_id" not in real


# -- A14 WebRTC policy/labels -------------------------------------------

def test_a14_webrtc_public_interface_only_direct():
    from src.fingerprint.webrtc import (
        chromium_webrtc_args, chromium_webrtc_pref, firefox_webrtc,
        webrtc_protection)
    assert webrtc_protection({"webrtc_mode": "forward"}) == \
        "public-interface-only"
    assert chromium_webrtc_pref({"webrtc_mode": "replace"}) == \
        "default_public_interface_only"
    assert chromium_webrtc_args({"webrtc_mode": "proxy"}) == [
        "--webrtc-ip-handling-policy=default_public_interface_only"]
    block, prefs = firefox_webrtc({"webrtc_mode": "proxy"})
    assert block is False and prefs["media.peerconnection.ice.no_host"]
    assert webrtc_protection({"webrtc_mode": "real"}) == "real"
    assert chromium_webrtc_pref({"webrtc_mode": "real"}) == "default"
