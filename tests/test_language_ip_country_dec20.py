#!/usr/bin/env python3
"""Whoer 2026-12-20: DE exit, Berlin, DE DNS, but language fr+us.

Camoufox get_geolocation picks a statistically-weighted language for
the exit country (DE can yield fr), and derive_languages appends an
en-US tail. Rule (Husnain): language mode ip => exit IP country
decides language/timezone/DNS; explicit custom override respected.
"""
import os
import sys
import types

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401
import src.browser.launcher as launcher


def _persona(**over):
    p = {"name": "langprof", "os": "windows", "locale": "en-IE",
         "timezone": "Europe/Dublin", "language_mode": "ip",
         "timezone_mode": "ip",
         "proxy": {"type": "socks5", "host": "127.0.0.1", "port": 9}}
    p.update(over)
    return p


def _fake_geo(monkeypatch, language, region, timezone):
    import camoufox.geolocation as geo_mod
    fake = types.SimpleNamespace(
        locale=types.SimpleNamespace(language=language, region=region),
        timezone=timezone)
    monkeypatch.setattr(geo_mod, "get_geolocation", lambda ip: fake)


def _finalize(monkeypatch, persona, language, region, timezone):
    monkeypatch.setattr(launcher, "_geoip_db_ready", lambda: True)
    monkeypatch.setattr(launcher, "_maxminddb_available", lambda: True)
    _fake_geo(monkeypatch, language, region, timezone)
    kwargs = launcher.build_launch_kwargs(persona)
    launcher._finalize_geoip_kwargs(
        persona, kwargs, lookup=lambda proxy_str: "203.0.113.7")
    return kwargs


def test_de_exit_fr_geo_language_still_de_only(monkeypatch):
    kwargs = _finalize(monkeypatch, _persona(),
                       "fr", "DE", "Europe/Berlin")
    assert kwargs["locale"] == "de-DE"
    assert kwargs["timezone_id"] == "Europe/Berlin"
    assert kwargs["firefox_user_prefs"]["intl.accept_languages"] == \
        "de-DE,de"


def test_generic_country_primary_language(monkeypatch):
    # FR exit with statistical en geo language -> fr-FR primary.
    kwargs = _finalize(monkeypatch, _persona(),
                       "en", "FR", "Europe/Paris")
    assert kwargs["locale"] == "fr-FR"
    assert kwargs["firefox_user_prefs"]["intl.accept_languages"] == \
        "fr-FR,fr"


def test_stale_explicit_languages_dropped_ip_mode():
    persona = _persona(languages=["fr-FR", "en-US"])
    assert launcher._languages_for_locale(persona, "de-DE") == \
        ["de-DE", "de"]


def test_custom_explicit_language_respected():
    persona = _persona(language_mode="custom", locale="fr-FR",
                       languages=["fr-FR", "en-US"])
    assert launcher._languages_for_locale(persona, "fr-FR") == \
        ["fr-FR", "en-US"]
