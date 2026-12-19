#!/usr/bin/env python3
"""Dec 20 regression: GeoIP DB not ready + empty last-known cache.

Build 57016b3 log: Camoufox GeoIP DB downloading in background,
local GeoIP lookup had no data for the Frankfurt exit IP, so the
stored en-IE / Europe/Dublin pair presented again and DNS country
stayed IE. Also: launching one profile must never start others.
"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401
import src.browser.launcher as launcher
from src.fingerprint import effective


def _persona(**over):
    p = {"name": "dedo proxy test", "os": "windows",
         "locale": "en-IE", "timezone": "Europe/Dublin",
         "language_mode": "ip", "timezone_mode": "ip",
         "proxy": {"type": "socks5", "host": "isp.example",
                   "port": 10003, "username": "u", "password": "p"}}
    p.update(over)
    return p


def test_online_geo_fallback_when_local_db_has_no_country(
        tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.proxy import geo_check
    persona = _persona()
    result = geo_check.check_profile_geo(
        persona,
        proxy_checker=lambda p: {"ok": True,
                                 "exit_ip": "203.0.113.9",
                                 "latency_ms": 10, "error": None},
        geo_lookup=lambda ip: None,
        online_lookup=lambda ip: {
            "country_code": "DE", "country": "Germany",
            "city": "Frankfurt", "timezone": "Europe/Berlin",
            "latitude": 50.11, "longitude": 8.68})
    assert result["country"] == "DE"
    assert result["verified"] is True
    # Successful resolution seeds the last-known cache.
    known = effective.last_known_exit_geo(persona)
    assert known and known["country"] == "DE"
    assert known["timezone"] == "Europe/Berlin"


def test_db_not_ready_launch_presents_exit_de_not_stored_ie(
        tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    monkeypatch.setattr(launcher, "_geoip_db_ready", lambda: False)
    monkeypatch.setattr(launcher, "_maxminddb_available",
                        lambda: True)
    monkeypatch.setattr(launcher, "_prefetch_geoip_background",
                        lambda: True)
    effective._cache.clear()
    monkeypatch.setattr(
        effective, "resolve_exit_geo",
        lambda persona, checker=None: {
            "country": "DE", "timezone": "Europe/Berlin",
            "latitude": 50.11, "longitude": 8.68,
            "exit_ip": "203.0.113.9"})
    persona = _persona()
    kwargs = launcher.build_launch_kwargs(persona)
    assert kwargs["locale"] == "de-DE"
    assert kwargs["timezone_id"] == "Europe/Berlin"
    assert kwargs["firefox_user_prefs"][
        "intl.accept_languages"].startswith("de-DE")
    # DNS follows the resolved exit country, not stored IE.
    from src.proxy.dns_doh import launch_dns_plan
    plan = launch_dns_plan(persona)
    assert plan["country"] == "DE"
    assert "dnsforge" in plan["provider"]


def test_launch_only_clicked_profile(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)
    from src import api as api_pkg
    from src.api import v1 as v1mod
    v1mod._stores.clear()
    api_pkg._bearer_store = None
    app = srv.create_app()
    launch = next(r.endpoint for r in app.routes
                  if getattr(r, "path", "")
                  == "/api/profiles/{name}/launch")
    launched = []

    class FakeEngine:
        def binary_present(self):
            return True

        def launch_profile(self, persona, headless=False):
            launched.append(persona["name"])
            return object()

    monkeypatch.setattr(srv, "_engine_for",
                        lambda persona: FakeEngine())
    import src.security.binary_integrity as bi
    monkeypatch.setattr(bi, "verify_binary",
                        lambda name: {"ok": True,
                                      "status": "ok"})
    for name in ("prof-a", "prof-b", "prof-c"):
        srv._profile_manager.create(name, os="windows")
    launch(srv._v1_request(), "prof-a")
    deadline = time.time() + 10
    while time.time() < deadline and not launched:
        time.sleep(0.02)
    time.sleep(0.3)  # any stray launch would land here
    assert launched == ["prof-a"]
    assert set(srv._running) == {"prof-a"}
