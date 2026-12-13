"""Dec 12 2026 Windows re-test regressions:

- fail-closed watchdog must not kill on a single/transient relay
  reading (startup grace + confirmed-dead window);
- Chromium WebRTC switch: the --force- variant is inert live, the
  unprefixed switch + profile pref confine ICE to the proxy;
- language_mode=ip derives locale from timezone country, stale
  explicit languages cannot override it;
- unset WebGL renderer draws a seed-pinned GPU (stable per profile);
- readback does not flag secure-context fields absent on about:blank.
"""

from src.fingerprint.client_hints import derive_languages, effective_locale
from src.fingerprint.spoofer import build_config
from src.fingerprint.webrtc import (
    CHROMIUM_WEBRTC_FLAG,
    chromium_webrtc_args,
    chromium_webrtc_pref,
)
from src.proxy.relay import RelayDeathWatchdog


class _FakeRelay:
    def __init__(self, alive=True):
        self.alive = alive

    def is_alive(self):
        return self.alive


# -- watchdog ----------------------------------------------------------

def test_watchdog_single_dead_reading_never_kills():
    wd = RelayDeathWatchdog(now=0.0)
    relay = _FakeRelay(alive=False)
    assert wd.poll(relay, now=20.0) == "suspect"


def test_watchdog_startup_grace_blocks_kill():
    wd = RelayDeathWatchdog(now=0.0)
    relay = _FakeRelay(alive=False)
    for t in (0.0, 2.0, 4.0, 6.0, 8.0):
        assert wd.poll(relay, now=t) == "suspect"


def test_watchdog_confirmed_death_kills():
    wd = RelayDeathWatchdog(now=0.0)
    relay = _FakeRelay(alive=False)
    assert wd.poll(relay, now=20.0) == "suspect"
    assert wd.poll(relay, now=22.0) == "suspect"
    assert wd.poll(relay, now=24.0) == "dead"


def test_watchdog_recovery_resets_count():
    wd = RelayDeathWatchdog(now=0.0)
    relay = _FakeRelay(alive=False)
    assert wd.poll(relay, now=20.0) == "suspect"
    assert wd.poll(relay, now=22.0) == "suspect"
    relay.alive = True
    assert wd.poll(relay, now=24.0) == "ok"
    relay.alive = False
    assert wd.poll(relay, now=26.0) == "suspect"


def test_watchdog_no_relay_is_ok():
    wd = RelayDeathWatchdog(now=0.0)
    assert wd.poll(None, now=100.0) == "ok"


# -- webrtc ------------------------------------------------------------

def test_webrtc_flag_is_unprefixed_variant():
    # --force-webrtc-ip-handling-policy proved inert live (Chromium
    # 153: host candidates identical to control).
    assert CHROMIUM_WEBRTC_FLAG == (
        "--webrtc-ip-handling-policy=disable_non_proxied_udp")


def test_webrtc_pref_matches_mode():
    proxied = {"proxy": {"type": "socks5", "host": "h", "port": 1},
               "webrtc_mode": "proxy"}
    assert chromium_webrtc_pref(proxied) == "disable_non_proxied_udp"
    assert chromium_webrtc_args(proxied) == [CHROMIUM_WEBRTC_FLAG]
    real = dict(proxied, webrtc_mode="real")
    assert chromium_webrtc_pref(real) == "default"
    assert chromium_webrtc_args(real) == []


def test_apply_webrtc_pref_preserves_other_prefs(tmp_path):
    import json

    from src.engines.patchright_engine import _apply_webrtc_pref

    default = tmp_path / "Default"
    default.mkdir()
    (default / "Preferences").write_text(json.dumps(
        {"intl": {"accept_languages": "uk"}, "webrtc": {"x": 1}}))
    _apply_webrtc_pref(str(tmp_path), "disable_non_proxied_udp")
    prefs = json.loads((default / "Preferences").read_text())
    assert prefs["webrtc"]["ip_handling_policy"] == \
        "disable_non_proxied_udp"
    assert prefs["webrtc"]["x"] == 1
    assert prefs["intl"]["accept_languages"] == "uk"


# -- language ----------------------------------------------------------

def test_effective_locale_ip_mode_from_timezone():
    persona = {"language_mode": "ip", "locale": "uk-UA",
               "timezone": "Europe/Berlin"}
    assert effective_locale(persona) == "de-DE"
    assert derive_languages(persona)[0] == "de-DE"


def test_effective_locale_custom_mode_keeps_stored():
    persona = {"language_mode": "custom", "locale": "uk-UA",
               "timezone": "Europe/Berlin"}
    assert effective_locale(persona) == "uk-UA"


def test_stale_explicit_languages_do_not_override_locale():
    persona = {"language_mode": "custom", "locale": "de-DE",
               "languages": ["uk-UA", "uk", "en"]}
    langs = derive_languages(persona)
    assert langs[0] == "de-DE"
    assert "uk-UA" in langs  # kept as fallback, not leader


# -- identity stability --------------------------------------------------

def test_unset_webgl_renderer_is_seed_pinned():
    persona = {"name": "gta6 germany", "os": "windows",
               "screen": {"width": 1920, "height": 1080},
               "user_agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/150"}
    first = build_config(persona)
    second = build_config(dict(persona))
    assert first["webglRenderer"]
    assert first["webglRenderer"] == second["webglRenderer"]
    assert first["webglVendor"] == second["webglVendor"]


def test_stored_webgl_renderer_wins():
    persona = {"name": "p", "os": "windows",
               "screen": {"width": 1920, "height": 1080},
               "user_agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/150",
               "webgl_renderer": "ANGLE (NVIDIA, RTX 4060)"}
    assert build_config(persona)["webglRenderer"] == \
        "ANGLE (NVIDIA, RTX 4060)"


# -- readback drift ------------------------------------------------------

def test_readback_ignores_absent_secure_context_fields(monkeypatch):
    from src.fingerprint import injection

    observed = {
        "userAgent": "UA", "platform": "Win32", "vendor": "Google Inc.",
        "maxTouchPoints": 0, "hardwareConcurrency": 8,
        "deviceMemory": None, "language": "de-DE",
        "languages": ["de-DE", "de", "en-US", "en"],
        "timezone": "Europe/Berlin", "screenWidth": 1920,
        "screenHeight": 1080, "screenAvailWidth": 1920,
        "screenAvailHeight": 1040, "devicePixelRatio": 1,
        "userAgentDataPlatform": None, "userAgentDataBrands": None,
        "webdriver": False,
    }
    monkeypatch.setattr(injection, "_cdp_evaluate",
                        lambda page, expr: dict(observed))
    persona = {
        "name": "p", "os": "windows", "platform": "Win32",
        "user_agent": "UA", "locale": "de-DE",
        "language_mode": "custom", "timezone": "Europe/Berlin",
        "screen": {"width": 1920, "height": 1080},
        "hardware_concurrency": 8, "device_memory": 16,
    }
    result = injection.readback_probe(object(), persona)
    assert "deviceMemory" not in result["drift"]
    assert "userAgentDataPlatform" not in result["drift"]
    assert "userAgentDataBrands" not in result["drift"]
