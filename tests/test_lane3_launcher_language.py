#!/usr/bin/env python3
"""Lane 3: launcher language single-source, bounded GeoIP, explicit
launch timeout, DNT edit stability, stale explicit languages.

Audit bugs: navigator/Intl derived from the exit IP while the
Accept-Language pref was guessed from the stored timezone
(fr/en-US split); GeoIP failure silently presented en-US + host
timezone; Camoufox public_ip (6 URLs x 5s) ran unbounded inside
the launch; launch timeout was Playwright's implicit 180s; a DNT
toggle churned the pin salt and redrew GPU/fonts/audio; an
explicit languages list went stale vs the persona language.
"""
import copy
import os
import sys
import time
import types

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401
import src.browser.launcher as launcher
from src.fingerprint.client_hints import derive_languages


def _persona(**over):
    p = {"name": "lane3prof", "os": "windows", "locale": "de-DE",
         "timezone": "Europe/Berlin", "language_mode": "ip",
         "timezone_mode": "ip",
         "proxy": {"type": "socks5", "host": "127.0.0.1", "port": 9}}
    p.update(over)
    return p


def _geoip_ready(monkeypatch):
    monkeypatch.setattr(launcher, "_geoip_db_ready", lambda: True)
    monkeypatch.setattr(launcher, "_maxminddb_available", lambda: True)


def _fake_geo(monkeypatch, language="fr", region="FR",
              timezone="Europe/Paris"):
    import camoufox.geolocation as geo_mod
    fake = types.SimpleNamespace(
        locale=types.SimpleNamespace(language=language, region=region),
        timezone=timezone)
    monkeypatch.setattr(geo_mod, "get_geolocation", lambda ip: fake)


# --- 1. language single-source -------------------------------------------

def test_header_deferred_when_geoip_derives_locale(monkeypatch):
    _geoip_ready(monkeypatch)
    kwargs = launcher.build_launch_kwargs(_persona(
        locale="en-US", timezone="America/New_York"))
    assert kwargs["geoip"] is True
    assert "locale" not in kwargs
    # Not guessed from the stored timezone: finalize sets it from
    # the same exit geo that sets navigator/Intl.
    assert "intl.accept_languages" not in kwargs["firefox_user_prefs"]


def test_finalize_success_single_source_fr(monkeypatch):
    _geoip_ready(monkeypatch)
    _fake_geo(monkeypatch)
    persona = _persona(locale="en-US", timezone="America/New_York")
    kwargs = launcher.build_launch_kwargs(persona)
    seen = {}
    launcher._finalize_geoip_kwargs(
        persona, kwargs,
        lookup=lambda proxy_str: seen.update(proxy=proxy_str)
        or "203.0.113.7")
    assert "127.0.0.1" in seen["proxy"]  # through the launch proxy
    assert kwargs["geoip"] == "203.0.113.7"  # no Camoufox re-lookup
    assert kwargs["locale"] == "fr-FR"
    assert kwargs["timezone_id"] == "Europe/Paris"
    assert kwargs["firefox_user_prefs"]["intl.accept_languages"] == \
        "fr-FR,fr,en-US,en"


def test_finalize_failure_stored_coherent_loud(monkeypatch, capsys):
    _geoip_ready(monkeypatch)
    persona = _persona()  # stored de-DE / Europe/Berlin
    kwargs = launcher.build_launch_kwargs(persona)

    def boom(proxy_str):
        raise TimeoutError("public_ip lookup exceeded 8s")

    launcher._finalize_geoip_kwargs(persona, kwargs, lookup=boom)
    assert kwargs["geoip"] is False
    assert kwargs["locale"] == "de-DE"          # not en-US
    assert kwargs["timezone_id"] == "Europe/Berlin"  # not host tz
    assert kwargs["firefox_user_prefs"]["intl.accept_languages"] == \
        "de-DE,de,en-US,en"
    assert "GeoIP exit lookup failed" in persona["_geoip_warning"]
    assert "WARNING" in capsys.readouterr().out


def test_finalize_custom_language_not_overridden(monkeypatch):
    _geoip_ready(monkeypatch)
    _fake_geo(monkeypatch)
    persona = _persona(language_mode="custom", locale="uk-UA")
    kwargs = launcher.build_launch_kwargs(persona)
    launcher._finalize_geoip_kwargs(persona, kwargs,
                                    lookup=lambda p: "203.0.113.7")
    assert kwargs["locale"] == "uk-UA"           # custom wins
    assert kwargs["timezone_id"] == "Europe/Paris"  # ip tz from exit
    assert kwargs["firefox_user_prefs"][
        "intl.accept_languages"].startswith("uk-UA,uk")


def test_real_ip_locale_header_agrees(monkeypatch):
    _geoip_ready(monkeypatch)
    monkeypatch.setattr(launcher, "_detect_from_real_ip",
                        lambda: ("fr-FR", "Europe/Paris"))
    kwargs = launcher.build_launch_kwargs(_persona(proxy=None))
    assert kwargs["locale"] == "fr-FR"
    assert kwargs["firefox_user_prefs"]["intl.accept_languages"] == \
        "fr-FR,fr,en-US,en"  # was de-DE from stored Berlin


def test_real_ip_failure_falls_back_stored_not_enus_host(monkeypatch):
    _geoip_ready(monkeypatch)
    monkeypatch.setattr(launcher, "_detect_from_real_ip",
                        lambda: (None, None))
    persona = _persona(proxy=None)
    kwargs = launcher.build_launch_kwargs(persona)
    assert kwargs.get("geoip") is not True
    assert kwargs["locale"] == "de-DE"
    assert kwargs["timezone_id"] == "Europe/Berlin"
    assert kwargs["firefox_user_prefs"]["intl.accept_languages"] == \
        "de-DE,de,en-US,en"
    assert "real-IP GeoIP lookup failed" in persona["_geoip_warning"]


def test_no_geoip_no_stored_geo_coherent_pair_loud(monkeypatch):
    monkeypatch.setattr(launcher, "_geoip_db_ready", lambda: False)
    monkeypatch.setattr(launcher, "_maxminddb_available", lambda: False)
    persona = _persona(locale=None, timezone=None)
    kwargs = launcher.build_launch_kwargs(persona)
    assert kwargs["locale"] == "en-US"
    # Coherent with en-US, never the host timezone.
    assert kwargs["timezone_id"] == "America/New_York"
    assert "_geoip_warning" in persona


def test_real_timezone_stays_host(monkeypatch):
    monkeypatch.setattr(launcher, "_geoip_db_ready", lambda: False)
    monkeypatch.setattr(launcher, "_maxminddb_available", lambda: False)
    kwargs = launcher.build_launch_kwargs(_persona(
        timezone_mode="real", language_mode="custom"))
    assert "timezone_id" not in kwargs  # deliberate host zone


# --- 2. bounded public_ip -------------------------------------------------

def test_bounded_public_ip_times_out(monkeypatch):
    import camoufox.ip as ip_mod
    monkeypatch.setattr(ip_mod, "public_ip",
                        lambda proxy=None: time.sleep(3) or "1.2.3.4")
    start = time.time()
    try:
        launcher._bounded_public_ip(timeout=0.2)
        raise AssertionError("expected TimeoutError")
    except TimeoutError:
        pass
    assert time.time() - start < 1.5


def test_effective_real_ip_geo_bounded(monkeypatch):
    import camoufox.ip as ip_mod
    import src.fingerprint.effective as eff
    monkeypatch.setattr(ip_mod, "public_ip",
                        lambda proxy=None: time.sleep(3) or "1.2.3.4")
    monkeypatch.setattr(eff, "_REAL_IP_TIMEOUT_S", 0.2)
    start = time.time()
    assert eff._geo_from_real_ip() is None
    assert time.time() - start < 1.5


# --- 3. explicit launch timeout -------------------------------------------

def test_explicit_launch_timeout(monkeypatch):
    _geoip_ready(monkeypatch)
    kwargs = launcher.build_launch_kwargs(_persona())
    assert kwargs["timeout"] == launcher.LAUNCH_TIMEOUT_MS == 90_000
    assert kwargs["timeout"] < 180_000  # not the implicit default


# --- 4. DNT toggle must not redraw GPU/fonts/audio ------------------------

def test_dnt_toggle_keeps_pin_salt_gpu_fonts():
    from camoufox.fingerprints import identity_salt
    from src.fingerprints.pinned import (
        _heal_pin_to_persona, _presented_gpu_fonts)
    pin = {"os": "Windows",
           "navigator": {
               "userAgent": "Mozilla/5.0 (Windows NT 10.0; rv:156.0) "
                            "Gecko/20100101 Firefox/156.0",
               "platform": "Win32", "hardwareConcurrency": 8,
               "maxTouchPoints": 0, "doNotTrack": "unspecified"},
           "screen": {"width": 1920, "height": 1080, "colorDepth": 24},
           "window": {}, "gpu": {"vendor": "Google Inc.",
                                 "renderer": "ANGLE (NVIDIA)"},
           "allFonts": ["Arial"]}
    base = {"os": "windows", "screen": {"width": 1920, "height": 1080},
            "hardware_concurrency": 8, "do_not_track": False}
    off = _heal_pin_to_persona(copy.deepcopy(pin), dict(base))
    on = _heal_pin_to_persona(copy.deepcopy(pin),
                              dict(base, do_not_track=True))
    assert off == on  # pin byte-identical across the toggle
    assert identity_salt(off) == identity_salt(on)
    assert _presented_gpu_fonts(off) == _presented_gpu_fonts(on)


def test_dnt_presented_via_config_and_pref(monkeypatch):
    _geoip_ready(monkeypatch)
    on = launcher.build_launch_kwargs(_persona(do_not_track=True))
    assert on["config"]["navigator.doNotTrack"] == "1"
    assert on["firefox_user_prefs"][
        "privacy.donottrackheader.enabled"] is True
    off = launcher.build_launch_kwargs(_persona(do_not_track=False))
    assert off["config"]["navigator.doNotTrack"] == "unspecified"
    assert off["firefox_user_prefs"][
        "privacy.donottrackheader.enabled"] is False


# --- 5. explicit languages must not go stale ------------------------------

def test_stale_explicit_languages_ip_mode_and_header():
    # Ip mode presentation drops a stale list whole.
    assert derive_languages(
        {"language_mode": "ip", "locale": "de-DE",
         "timezone": "Europe/Berlin",
         "languages": ["uk-UA", "uk", "en"]}) == \
        ["de-DE", "de", "en-US", "en"]
    # Launcher header for an exit locale likewise: no stale tail
    # rebased behind the exit language.
    assert launcher._languages_for_locale(
        {"language_mode": "ip", "locale": "uk-UA",
         "languages": ["uk-UA", "uk", "en"]}, "fr-FR") == \
        ["fr-FR", "fr", "en-US", "en"]
    # Custom mode keeps the intentional-fallback rebase.
    assert launcher._languages_for_locale(
        {"language_mode": "custom", "locale": "de-DE",
         "languages": ["uk-UA", "uk", "en"]}, "de-DE")[0] == "de-DE"


def test_regenerate_replaces_stale_explicit_languages():
    import random
    from src.fingerprints.pinned import regenerate_fingerprint_fields
    persona = {"name": "regenprof", "os": "windows",
               "engine": "camoufox", "locale": "uk-UA",
               "timezone": "Europe/Kyiv",
               "languages": ["uk-UA", "uk", "en"]}
    fields = regenerate_fingerprint_fields(
        persona, rng=random.Random(7))
    if fields["locale"] != "uk-UA":
        # List follows the regenerated language, never stale.
        assert fields["languages"][0] == fields["locale"]
        assert "uk-UA" not in fields["languages"]
    # Proxy-attached: locale preserved, coherent list untouched.
    persona2 = dict(persona, proxy={"host": "127.0.0.1", "port": 9},
                    locale="de-DE", timezone="Europe/Berlin",
                    languages=["de-DE", "de", "en"])
    fields2 = regenerate_fingerprint_fields(
        persona2, rng=random.Random(7))
    assert fields2["locale"] == "de-DE"
    assert "languages" not in fields2
