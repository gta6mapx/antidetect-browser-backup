"""Deep10 lane F3 (fingerprint) regression tests.

Covers H1-H6 + medium clusters at unit level; real-browser proof
(tab/popup/worker/SW/ICE, Camoufox) is run as a harness, not in
the unit suite.
"""

import json
import os
import random

import pytest

WIN_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
          "AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/153.0.0.0 Safari/537.36")


def _win(**over):
    persona = {
        "name": "f3-win", "os": "windows", "engine": "patchright",
        "user_agent": WIN_UA, "platform": "Win32",
        "screen": {"width": 1920, "height": 1080},
        "viewport": {"width": 1920, "height": 1000},
        "timezone": "Europe/Berlin", "locale": "de-DE",
        "language_mode": "ip", "timezone_mode": "ip",
        "location_mode": "custom",
        "geolocation": {"latitude": 52.52, "longitude": 13.405},
        "webgl_vendor": "Google Inc. (NVIDIA)",
        "webgl_renderer": ("ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 "
                           "Direct3D11 vs_5_0 ps_5_0, D3D11)"),
        "fonts": ["Calibri", "Segoe UI", "Arial"],
        "hardware_concurrency": 8, "device_memory": 8,
        "touch_points": 0, "color_depth": 24, "proxy": None,
        "canvas_seed": "f3seed0000000001",
    }
    persona.update(over)
    return persona


# -- H3: single locale derivation ------------------------------------

def test_effective_locale_exit_country_wins_over_timezone():
    from src.fingerprint.client_hints import (
        accept_language_header, derive_languages, effective_locale)
    from src.fingerprint.effective import resolve_effective_persona
    persona = _win(timezone="Europe/Zurich", locale="en-US")
    eff = resolve_effective_persona(
        persona, exit_geo={"country": "DE",
                           "timezone": "Europe/Zurich"})
    assert eff["locale"] == "de-DE"
    assert eff["timezone"] == "Europe/Berlin"  # tz follows country
    assert eff["_display_locale"] == "de-DE"
    assert effective_locale(eff) == "de-DE"
    assert derive_languages(eff) == ["de-DE", "de"]  # laneB ip mode
    assert accept_language_header(eff).startswith("de-DE,de;q=0.9")


def test_effective_locale_mixed_modes_presented_matches_display():
    from src.fingerprint.client_hints import derive_languages
    from src.fingerprint.effective import resolve_effective_persona
    from src.fingerprint.spoofer import build_config
    persona = _win(locale="en-US", timezone_mode="custom")
    eff = resolve_effective_persona(
        persona, exit_geo={"country": "US",
                           "timezone": "America/New_York"})
    cfg = build_config(eff)
    assert eff["locale"] == "en-US"
    assert cfg["language"] == "en-US"
    assert cfg["displayLocale"] == "en-US"
    assert derive_languages(eff)[0] == "en-US"


def test_explicit_languages_region_mismatch_rebased():
    from src.fingerprint.client_hints import derive_languages
    persona = _win(language_mode="custom",
                   languages=["de-AT", "de", "fr-FR"])
    assert derive_languages(persona) == [
        "de-DE", "de", "de-AT", "fr-FR"]


def test_accept_language_q_strictly_decreasing():
    from src.fingerprint.client_hints import accept_language_header
    persona = _win(language_mode="custom",
                   languages=["de-DE"] + ["x%d-XX" % i
                                           for i in range(15)])
    header = accept_language_header(persona)
    qs = [float(part.split("q=")[1])
          for part in header.split(",")[1:]]
    assert qs == sorted(qs, reverse=True)
    assert len(set(qs)) == len(qs)
    assert all(0 < q <= 1 for q in qs)


def test_location_ip_unresolved_drops_stored_geo():
    from src.fingerprint.effective import resolve_effective_persona
    eff = resolve_effective_persona(_win(location_mode="ip"))
    assert eff["geolocation"] is None
    assert eff["_location_unverified"] is True


def test_exit_geo_cache_key_includes_credentials():
    from src.fingerprint import effective
    calls = []
    persona = _win(proxy={"host": "gw", "port": 1, "type": "socks5",
                          "username": "u1", "password": "p"})
    effective._cache.clear()
    effective.resolve_exit_geo(
        persona, checker=lambda p: calls.append(1) or {"country": "DE"})
    persona2 = _win(proxy={"host": "gw", "port": 1, "type": "socks5",
                           "username": "u2", "password": "p"})
    effective.resolve_exit_geo(
        persona2, checker=lambda p: calls.append(1) or {"country": "FR"})
    assert len(calls) == 2
    effective._cache.clear()


# -- H1: single registration / idempotent script ----------------------

class _FakeSession:
    def __init__(self):
        self.sent = []
        self.handlers = {}

    def send(self, method, params=None):
        self.sent.append((method, params))
        if method == "Page.addScriptToEvaluateOnNewDocument":
            return {"identifier": "script-1"}
        return {}

    def on(self, event, handler):
        self.handlers[event] = handler


class _FakeContext:
    def __init__(self):
        self.pages = [object()]
        self.browser = None
        self.sessions = []

    def new_cdp_session(self, page):
        session = _FakeSession()
        self.sessions.append(session)
        return session

    def on(self, event, handler):
        pass

    def add_init_script(self, script):
        pass


def test_ensure_page_registers_exactly_once():
    from src.fingerprint.injection import install_consolidated_injection
    ctx = _FakeContext()
    handle = install_consolidated_injection(ctx, _win())
    page = ctx.pages[0]
    assert handle.ensure_page(page) is False  # repeat: no-op
    assert handle.ensure_page(page) is False
    methods = [m for s in ctx.sessions for m, _ in s.sent]
    assert methods.count(
        "Page.addScriptToEvaluateOnNewDocument") == 1
    assert methods.count("Target.setAutoAttach") == 1
    assert handle.injected_pages == 1
    # No reinjection handlers were wired.
    assert not any("framenavigated" in str(s.handlers)
                   for s in ctx.sessions)


def test_identity_script_idempotent_guard_and_no_worker_wrap():
    from src.fingerprint.injection import build_consolidated_script
    script = build_consolidated_script(_win(), worker_wrap=False)
    assert "ad.identity" in script
    assert '"workerPrelude": null' in script
    wrapped = build_consolidated_script(_win(), worker_wrap=True)
    assert "workerPrelude" in wrapped
    assert "installWrapped('SharedWorker')" in wrapped


def test_worker_prelude_native_shaped_and_complete():
    from src.fingerprint.spoofer import build_worker_prelude
    prelude = build_worker_prelude(_win())
    for token in ("uaFullVersion", "NumberFormat", "doNotTrack",
                  "native code", "importScripts", "__AD_WORKER_URL__"):
        assert token in prelude


# -- M1: presented GPU / architecture ---------------------------------

def test_mac_empty_renderer_architecture_arm():
    from src.fingerprint.spoofer import build_config
    persona = _win(
        os="macos", platform="MacIntel", webgl_renderer="",
        webgl_vendor="",
        user_agent=("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/153.0.0.0 Safari/537.36"),
        screen={"width": 1512, "height": 982},
        viewport={"width": 1512, "height": 902})
    cfg = build_config(persona)
    assert "Apple M" in cfg["webglRenderer"]
    assert cfg["userAgentData"]["architecture"] == "arm"


def test_mac_intel_renderer_metal_not_direct3d():
    from src.fingerprint.spoofer import build_config
    persona = _win(
        os="macos", platform="MacIntel",
        webgl_renderer="Intel Iris Plus", webgl_vendor="Intel",
        user_agent=("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/153.0.0.0 Safari/537.36"))
    cfg = build_config(persona)
    assert "ANGLE Metal Renderer: Intel Iris Plus" in \
        cfg["webglRenderer"]
    assert "Direct3D" not in cfg["webglRenderer"]
    assert cfg["webglVendor"] == "Google Inc. (Intel)"
    assert cfg["userAgentData"]["architecture"] == "x86"


def test_linux_nvidia_renderer_mesa_form():
    from src.fingerprint.spoofer import build_config
    persona = _win(
        os="linux", platform="Linux x86_64",
        webgl_renderer="NVIDIA GeForce RTX 3060",
        webgl_vendor="NVIDIA",
        user_agent=("Mozilla/5.0 (X11; Linux x86_64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/153.0.0.0 Safari/537.36"))
    cfg = build_config(persona)
    assert cfg["webglRenderer"] == (
        "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060/PCIe/SSE2, "
        "OpenGL 4.6)")


def test_edge_brands_and_seed_not_name():
    from src.fingerprint.client_hints import derive_user_agent_data
    from src.fingerprint.spoofer import build_config
    persona = _win(user_agent=WIN_UA + " Edg/153.0.0.0",
                   canvas_seed=None)
    data = derive_user_agent_data(persona)
    assert any(b["brand"] == "Microsoft Edge" for b in data["brands"])
    renamed = dict(persona, name="completely-different")
    assert build_config(persona)["canvasSeedInt"] == \
        build_config(renamed)["canvasSeedInt"]


def test_outer_dims_possible():
    from src.fingerprint.spoofer import build_config
    cfg = build_config(_win())
    assert cfg["outerWidth"] == 1920
    assert cfg["outerHeight"] == cfg["availHeight"] == 1040
    assert cfg["outerHeight"] > cfg["viewportHeight"]


# -- H4/H6/M11: pinned identity ----------------------------------------

def test_sanitize_clamps_window_and_strips_or_similar():
    from src.fingerprints.pinned import sanitize_identity
    pin = {
        "os": "Windows",
        "navigator": {"userAgent": "x Firefox/156.0",
                      "platform": "Win32"},
        "screen": {"width": 1920, "height": 1080,
                   "availWidth": 1920, "availHeight": 1032},
        "window": {"outerWidth": 1751, "outerHeight": 1100,
                   "innerWidth": 1684, "innerHeight": 979,
                   "screenX": 136, "screenY": 112},
        "gpu": {"vendor": "Google Inc. (Intel)",
                "renderer": "ANGLE (Intel, HD), or similar"},
    }
    clean = sanitize_identity(pin)
    assert clean["window"]["outerHeight"] <= 1032
    assert clean["window"]["screenY"] + \
        clean["window"]["outerHeight"] <= 1032
    assert clean["gpu"]["renderer"] == "ANGLE (Intel, HD)"
    # Deep copy: mutating clean does not touch the input.
    clean["screen"]["width"] = 1
    assert pin["screen"]["width"] == 1920


def test_refresh_pin_version_full_token(tmp_path):
    from src.fingerprints.pinned import (
        load_pinned_identity, refresh_pin_version,
        save_pinned_identity)
    d = str(tmp_path / "prof")
    save_pinned_identity(d, {
        "navigator": {"userAgent": "Mozilla/5.0 (Windows NT 10.0; "
                                  "rv:156.0) Gecko/20100101 "
                                  "Firefox/156.0.1",
                      "platform": "Win32"},
        "screen": {"width": 1920, "height": 1080},
    })
    result = refresh_pin_version(d, major=157)
    assert result["refreshed"]
    ua = load_pinned_identity(d)["navigator"]["userAgent"]
    assert "Firefox/157.0" in ua and "157.0.1" not in ua
    assert "rv:157.0" in ua


def test_regenerate_never_persists_none(tmp_path):
    from src.fingerprints.pinned import (
        ensure_pinned_identity, regenerate_fingerprint_fields)
    d = str(tmp_path / "prof")
    ensure_pinned_identity(d, "windows", persona=_win())
    fields = regenerate_fingerprint_fields(
        _win(engine="camoufox"), profile_dir=d,
        rng=random.Random(3))
    assert all(v is not None for v in fields.values())
    assert fields["fonts"] and fields["canvas_seed"]
    assert fields["device_memory"] in (4, 8)
    assert "pinned_hardware_concurrency" not in fields
    assert "screen_avail" not in fields
    assert ", or similar" not in fields["webgl_renderer"]


def test_regenerate_proxy_preserves_geo_trio():
    from src.fingerprints.pinned import regenerate_fingerprint_fields
    persona = _win(engine="patchright",
                   proxy={"host": "127.0.0.1", "port": 9,
                          "type": "socks5"})
    fields = regenerate_fingerprint_fields(
        persona, rng=random.Random(3))
    assert fields["timezone"] == "Europe/Berlin"
    assert fields["locale"] == "de-DE"
    assert fields["geolocation"] == {
        "latitude": 52.52, "longitude": 13.405}


# -- M2/M3/M4: generator / validator / uniqueness ----------------------

def test_generator_coherence_sample():
    from src.fingerprints.generator import generate_persona
    from src.fingerprints.validator import gate_verdict
    for os_name in ("windows", "macos", "linux"):
        for engine in ("firefox", "chromium"):
            for i in range(30):
                p = generate_persona(
                    "g", os=os_name, engine=engine,
                    rng=random.Random(i * 11 + 3),
                    chrome_version="153.0.8010.12",
                    firefox_version="156.0")
                assert p["engine"] in ("camoufox", "patchright")
                assert p["geolocation"] is not None
                if engine == "chromium":
                    assert "Chrome/153.0.0.0" in p["user_agent"]
                verdict = gate_verdict(p)
                assert verdict["hard_failures"] == [], (
                    os_name, engine, verdict["hard_failures"])
                assert verdict["warnings"] == [], (
                    os_name, engine, verdict["warnings"])


def test_generator_unknown_override_rejected():
    from src.fingerprints.generator import generate_persona
    with pytest.raises(ValueError):
        generate_persona("g", rng=random.Random(1),
                         firefox_version="156.0", typo_field=1)


def test_validator_blindness_cluster():
    from src.fingerprints.validator import validate
    bad = _win(
        os="macos", platform="MacIntel",
        user_agent=("Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; "
                    "rv:156.0) Gecko/20100101 Firefox/156.0"),
        engine="camoufox",
        webgl_vendor="NVIDIA",
        webgl_renderer="NVIDIA GeForce RTX 4070/PCIe/SSE2",
        fonts=["Calibri", "Helvetica"],
        locale="zz-ZZ", language_mode="custom",
        device_pixel_ratio=3.7,
        languages=["de-AT", "de"],
        webrtc_mode="real",
        proxy={"host": "h", "port": 1, "type": "socks5"})
    failed = {r["check"] for r in validate(bad) if not r["passed"]}
    assert "webgl_renderer_os_consistent" in failed
    assert "webgl_vendor_matches_os" in failed
    assert "fonts_os_sane" in failed
    assert "locale_format" in failed
    assert "screen_resolution_common" in failed  # DPR folded here
    assert "proxy_webrtc_managed" in failed


def test_validator_geo_fallback_unmapped_timezone():
    from src.fingerprints.validator import validate
    persona = _win(timezone="Asia/Karachi", locale="en-PK",
                   language_mode="custom", timezone_mode="custom")
    failed = {r["check"]: r["detail"]
              for r in validate(persona) if not r["passed"]}
    assert "geolocation_timezone_plausible" in failed


def test_uniqueness_strong_signals_only():
    from src.fingerprints.generator import generate_persona
    from src.fingerprints.uniqueness import (
        ensure_unique, find_collisions)
    existing = [generate_persona(
        "a", os="windows", engine="chromium",
        rng=random.Random(1), chrome_version="153.0")]
    persona = ensure_unique(
        lambda: generate_persona(
            "b", os="windows", engine="chromium",
            rng=random.Random(2), chrome_version="153.0"),
        existing)
    assert persona["canvas_seed"] != existing[0]["canvas_seed"]
    seedless = find_collisions({"name": "x"}, [{"name": "y"}])
    assert any(c["field"] == "canvas_seed" and c["strong"]
               for c in seedless)


# -- M5/M6: wire + webrtc honesty --------------------------------------

def test_wire_proxy_ipv6_and_strict_engine():
    from src.fingerprint import wire_checks as wc
    assert wc._proxy_url({"host": "::1", "port": 8080,
                          "type": "socks5"}) == \
        "socks5://[::1]:8080"
    with pytest.raises(ValueError):
        wc.profile_for_engine("bogus", strict=True)


def test_webrtc_applied_label_honest():
    from src.fingerprint.webrtc import webrtc_applied_label
    label = webrtc_applied_label(
        {"webrtc_mode": "forward", "proxy": {"host": "h"}})
    assert "not forwarded" in label
    assert "blocked" in webrtc_applied_label(
        {"webrtc_mode": "disabled"})


def test_readback_expected_from_config():
    from src.fingerprint import injection
    observed = {
        "userAgent": WIN_UA, "platform": "Win32",
        "vendor": "Google Inc.", "maxTouchPoints": 0,
        "hardwareConcurrency": 8, "deviceMemory": 8,
        "language": "de-DE",
        "languages": ["de-DE", "de"],  # laneB ip mode
        "timezone": "Europe/Berlin", "intlLocale": "de-DE",
        "numberLocale": "de-DE", "screenWidth": 1920,
        "screenHeight": 1080, "screenAvailWidth": 1920,
        "screenAvailHeight": 1040, "colorDepth": 24,
        "devicePixelRatio": 1, "outerWidth": 1920,
        "outerHeight": 1040, "userAgentDataPlatform": "Windows",
        "webglVendor": "Google Inc. (NVIDIA)",
        "webglRenderer": _win()["webgl_renderer"],
        "doNotTrack": None, "webdriver": False,
    }
    from src.fingerprint.client_hints import derive_user_agent_data
    from src.fingerprint.spoofer import build_config
    cfg = build_config(_win())
    data = derive_user_agent_data(
        _win(), presented_renderer=cfg["webglRenderer"])
    observed["userAgentDataBrands"] = [
        "%s/%s" % (b["brand"], b["version"]) for b in data["brands"]]
    orig = injection._cdp_evaluate
    injection._cdp_evaluate = lambda page, expr: dict(observed)
    try:
        # Sparse persona: no hardware_concurrency/timezone stored
        # values to false-drift against (config defaults present).
        health = injection.readback_probe(object(), _win())
    finally:
        injection._cdp_evaluate = orig
    assert health["status"] == "ok", health["drift"]
    assert health["source"] == "cdp-main-world"
