"""Round 2 lane E: Chromium fingerprint coherence.

Unit coverage for Client Hints derivation, identity config/script,
context headers, and the safe BrowserForge-legacy fallback. The
real-browser evidence lives in tests/manual_patchright_readback.py
(26/26 main-world checks on Chromium 153).
"""
import os
import re

from src.fingerprint.client_hints import (
    accept_language_header,
    derive_headers,
    derive_languages,
    derive_user_agent_data,
)
from src.fingerprint.spoofer import build_config, build_injection_script

WIN = {
    "name": "e-win", "os": "windows",
    "user_agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                   "AppleWebKit/537.36 (KHTML, like Gecko) "
                   "Chrome/153.0.8010.12 Safari/537.36"),
    "platform": "Win32", "locale": "de-DE", "timezone": "Europe/Berlin",
    "screen": {"width": 2560, "height": 1440},
    "webgl_vendor": "Google Inc.",
    "webgl_renderer": ("ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 "
                       "Direct3D11 vs_5_0 ps_5_0)"),
    "hardware_concurrency": 12, "device_memory": 8,
    "touch_points": 10, "color_depth": 24,
    "canvas_seed": "0123456789abcdef",
}
MAC = dict(WIN, name="e-mac", os="macos", platform="MacIntel",
           user_agent=("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                       "AppleWebKit/537.36 (KHTML, like Gecko) "
                       "Chrome/153.0.8010.12 Safari/537.36"),
           screen={"width": 1512, "height": 982},
           webgl_vendor="Apple Inc.", webgl_renderer="Apple M2")
FIREFOX = dict(WIN, user_agent=(
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:156.0) "
    "Gecko/20100101 Firefox/156.0"))


# -- Client Hints derivation ------------------------------------------

def test_user_agent_data_windows_coherent_with_ua():
    data = derive_user_agent_data(WIN)
    assert data["platform"] == "Windows"
    assert data["mobile"] is False
    assert {"brand": "Google Chrome", "version": "153"} in data["brands"]
    assert {"brand": "Chromium", "version": "153"} in data["brands"]
    assert data["uaFullVersion"] == "153.0.8010.12"
    assert data["architecture"] == "x86" and data["bitness"] == "64"
    assert data["platformVersion"] in ("10.0.0", "15.0.0")
    full = {b["brand"]: b["version"] for b in data["fullVersionList"]}
    assert full["Google Chrome"] == "153.0.8010.12"


def test_user_agent_data_macos_arm_for_apple_silicon():
    data = derive_user_agent_data(MAC)
    assert data["platform"] == "macOS"
    assert data["architecture"] == "arm"


def test_user_agent_data_none_for_firefox():
    assert derive_user_agent_data(FIREFOX) is None
    headers = derive_headers(FIREFOX)
    assert not any(k.startswith("sec-ch-ua") for k in headers)


def test_headers_low_entropy_only_and_match_brands():
    headers = derive_headers(WIN)
    assert headers["sec-ch-ua-platform"] == '"Windows"'
    assert headers["sec-ch-ua-mobile"] == "?0"
    assert '"Google Chrome";v="153"' in headers["sec-ch-ua"]
    # High-entropy hints must not be sent unconditionally.
    assert "sec-ch-ua-full-version-list" not in headers
    assert "sec-ch-ua-platform-version" not in headers


def test_languages_and_accept_language_agree():
    assert derive_languages(WIN) == ["de-DE", "de", "en-US", "en"]
    assert accept_language_header(WIN) == \
        "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7"
    # Unset language_mode = ip (Phase 2 / A9): Berlin timezone
    # derives de-DE even with a stored en-US locale; custom keeps it.
    en = dict(WIN, locale="en-US", language_mode="custom")
    assert derive_languages(en) == ["en-US", "en"]
    assert derive_languages(dict(WIN, locale="en-US"))[0] == "de-DE"
    assert derive_headers(WIN)["Accept-Language"] == \
        accept_language_header(WIN)


def test_derivation_deterministic_per_profile():
    assert derive_user_agent_data(WIN) == derive_user_agent_data(dict(WIN))
    assert build_config(WIN) == build_config(dict(WIN))


# -- identity config / script ------------------------------------------

def test_config_completeness_and_touch_zero():
    cfg = build_config(WIN)
    assert cfg["vendor"] == "Google Inc."
    assert cfg["appVersion"].startswith("5.0 (Windows NT 10.0")
    assert cfg["availHeight"] == 1440 - 40  # Windows taskbar
    assert cfg["availTop"] == 0 and cfg["availLeft"] == 0
    assert cfg["webglVendor"] == "Google Inc. (NVIDIA)"
    assert cfg["audioCodecs"]["mpeg"] == "probably"
    assert cfg["videoCodecs"]["mp4"] == "probably"
    assert "video/mp4" in cfg["codecMimes"]
    assert cfg["userAgentData"]["platform"] == "Windows"
    script = build_injection_script(WIN)
    assert "maxTouchPoints: 0" in script


def test_config_macos_dpr_and_avail():
    cfg = build_config(MAC)
    assert cfg["devicePixelRatio"] == 2
    assert cfg["availHeight"] == 982 - 25


def test_battery_pinned_plausible():
    batt = build_config(WIN)["battery"]
    assert batt["charging"] is True
    assert 0.85 <= batt["level"] <= 1.0
    assert batt["dischargingTime"] is None  # Infinity across JSON
    if batt["level"] >= 1.0:
        assert batt["chargingTime"] == 0


def test_script_no_silent_noop_patterns():
    script = build_injection_script(WIN)
    # The verified-live bugs of the old spoofer must stay gone.
    assert "hasOwnProperty(prop)" not in script
    assert "Math.random" not in script
    assert "BrowserFingerprintSpoofer" not in script
    # Prototype Proxy getter technique present, with attribution.
    assert "overrideInstancePrototype" in script
    assert "fingerprint-suite" in script
    assert "Apache" in script
    # Skipped per mining: no WebRTC recursive proxy / SAB removal.
    assert "blockWebRTC" not in script
    assert "SharedArrayBuffer = undefined" not in script


def test_canvas_seed_changes_noise_seed():
    other = dict(WIN, canvas_seed="fedcba9876543210")
    assert build_config(WIN)["canvasSeedInt"] != \
        build_config(other)["canvasSeedInt"]


# -- context kwargs -----------------------------------------------------

def test_context_kwargs_carry_hints_not_locale():
    from src.engines.patchright_engine import build_context_kwargs
    persona = dict(WIN, viewport={"width": 2560, "height": 1360})
    kwargs = build_context_kwargs(persona, headless=True)
    headers = kwargs["extra_http_headers"]
    assert headers["sec-ch-ua-platform"] == '"Windows"'
    assert headers["Accept-Language"].startswith("de-DE,de;q=0.9")
    # Locale option would force single-entry Accept-Language.
    assert "locale" not in kwargs
    assert kwargs["timezone_id"] == "Europe/Berlin"
    assert kwargs["has_touch"] is False


# -- BrowserForge legacy fallback ---------------------------------------

def test_browserforge_alias_is_safe_fallback():
    from src.profiles.manager import _generate_persona
    for engine in ("camoufox", "patchright"):
        persona = _generate_persona("e-legacy", "windows", None, {},
                                    generator="browserforge",
                                    engine=engine)
        assert persona["touch_points"] == 0
        if engine == "patchright":
            assert "Chrome/" in persona["user_agent"]
        else:
            assert "Firefox/" in persona["user_agent"]


def test_fallback_ua_major_matches_installed_binary():
    from src.engines.patchright_engine import installed_chromium_version
    from src.profiles.manager import _generate_persona
    installed = installed_chromium_version()
    if installed is None:
        return  # binary absent: templating falls back to recent range
    persona = _generate_persona("e-legacy", "windows", None, {},
                                generator="browserforge",
                                engine="patchright")
    major = int(re.search(r"Chrome/(\d+)", persona["user_agent"]).group(1))
    assert major == installed[0]


def test_browserforge_licence_paperwork():
    root = os.path.join(os.path.dirname(__file__), "..")
    with open(os.path.join(root, "vendor/browserforge/LICENSE")) as fh:
        assert "Apache License" in fh.read()
    with open(os.path.join(root, "vendor/README.md")) as fh:
        readme = fh.read()
    assert ("| browserforge | 1.2.4 | Apache-2.0 "
            "(see `browserforge/LICENSE`) |") in readme
    assert "fingerprint-suite" in readme
    with open(os.path.join(root, "vendor/fingerprint-suite/NOTICE")) as fh:
        assert "Apache" in fh.read()
