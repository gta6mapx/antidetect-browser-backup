#!/usr/bin/env python3
"""Dec 17 regression: stored IE persona + slow DE Decodo exit.

GeoIP lookup timed out (8s) and the launch presented the stored
en-IE / Europe/Dublin pair on a Frankfurt exit (whoer -10, language
ie). DNS chain also all-timed-out at ~3s/provider. Fixes: last-known
exit geo cache, proxy-country fallback, longer DNS budget, restored
tabs kept instead of closed+reopened (multiple windows flicker).
"""
import os
import sys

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


def _geoip_ready(monkeypatch):
    monkeypatch.setattr(launcher, "_geoip_db_ready", lambda: True)
    monkeypatch.setattr(launcher, "_maxminddb_available", lambda: True)


def test_last_known_exit_geo_survives_lookup_failure(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    persona = _persona()
    effective.remember_exit_geo(persona, {
        "country": "DE", "timezone": "Europe/Berlin",
        "exit_ip": "203.0.113.9"})
    effective._cache.clear()
    geo = effective.resolve_exit_geo(
        persona, checker=lambda p: None)
    assert geo["country"] == "DE"
    assert geo["timezone"] == "Europe/Berlin"


def test_finalize_timeout_presents_last_known_de_not_stored_ie(
        tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    _geoip_ready(monkeypatch)
    persona = _persona()
    effective.remember_exit_geo(persona, {
        "country": "DE", "timezone": "Europe/Berlin",
        "exit_ip": "203.0.113.9"})
    kwargs = launcher.build_launch_kwargs(persona)

    def boom(proxy_str):
        raise TimeoutError("public_ip lookup exceeded 8s")

    launcher._finalize_geoip_kwargs(persona, kwargs, lookup=boom)
    assert kwargs["locale"] == "de-DE"
    assert kwargs["timezone_id"] == "Europe/Berlin"
    assert kwargs["firefox_user_prefs"][
        "intl.accept_languages"].startswith("de-DE")


def test_finalize_timeout_uses_proxy_country_before_stored(
        tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    _geoip_ready(monkeypatch)
    persona = _persona()
    persona["proxy"] = dict(persona["proxy"], country="DE")
    kwargs = launcher.build_launch_kwargs(persona)

    def boom(proxy_str):
        raise TimeoutError("public_ip lookup exceeded 8s")

    launcher._finalize_geoip_kwargs(persona, kwargs, lookup=boom)
    assert kwargs["locale"] == "de-DE"
    assert kwargs["timezone_id"] == "Europe/Berlin"


def test_dns_chain_budget_allows_slow_proxy():
    from src.proxy import dns_doh
    # 6-provider chain: first attempt share must be >=4.5s so a
    # slow residential proxy can complete dial+TLS+query.
    assert dns_doh._TOTAL_BUDGET_S >= 30.0
    assert dns_doh._TOTAL_BUDGET_S / 6 >= 4.5
    assert launcher.GEOIP_LOOKUP_TIMEOUT_S >= 15.0


def test_restored_extra_pages_kept_not_closed():
    src = open(os.path.join(os.path.dirname(__file__), "..",
                            "src", "browser", "launcher.py"),
               encoding="utf-8").read()
    # The launcher must not close non-loopback restored pages and
    # then reopen them from tabs.json (window flicker / multiple
    # browsers). Loopback extras may still be closed.
    assert "closing restored 127.0.0.1 tab" in src
    assert "for extra in existing[1:]:" not in src


def test_watchdog_never_cancels_slow_launch():
    import threading
    import src.gui.server as srv
    entry = {"status": "starting", "done": threading.Event(),
             "cancel": threading.Event(), "error": None}
    srv._running["slow-p"] = entry
    old = srv.LAUNCH_START_TIMEOUT
    srv.LAUNCH_START_TIMEOUT = 0.05
    try:
        srv._launch_watchdog("slow-p", entry)
    finally:
        srv.LAUNCH_START_TIMEOUT = old
        srv._running.pop("slow-p", None)
    assert entry["launch_timed_out"] is True
    assert not entry["cancel"].is_set()  # only user Stop cancels


def test_reconcile_dead_entry_clears_stale_running():
    import threading
    import types
    import src.gui.server as srv
    entry = {"status": "running", "launched": object(),
             "error": None, "stop_reason": None,
             "owner_done": threading.Event(),
             "stop_confirmed": threading.Event(),
             "process_tree": types.SimpleNamespace(
                 uncertain=False, is_dead=lambda: True)}
    srv._running["dead-p"] = entry
    try:
        status = srv._live_status_map()["dead-p"]["status"]
    finally:
        srv._running.pop("dead-p", None)
    assert status == "stopped"  # dashboard shows Launch, not Close


def test_relay_monitor_dead_never_closes_browser():
    import types
    from src.proxy.relay import RelayMonitor
    launched = types.SimpleNamespace(closed=False)
    launched.close = lambda: setattr(launched, "closed", True)
    relay = types.SimpleNamespace(
        death_state=lambda: {"declared_dead": True})
    monitor = RelayMonitor.__new__(RelayMonitor)
    monitor._launched = launched
    monitor._relay = relay
    monitor._on_relay_dead()
    assert launched.closed is False
    assert launched.proxy_status == "proxy dead"


def test_probe_failures_need_three_for_dead():
    import types
    from src.proxy.relay import RelayMonitor
    launched = types.SimpleNamespace()
    relay = types.SimpleNamespace(
        status=lambda: {"verdict": "proxy OK", "upstream": "x"})
    monitor = RelayMonitor.__new__(RelayMonitor)
    monitor._launched = launched
    monitor._relay = relay
    monitor.probe_interval_s = 0
    monitor._last_probe = -10
    monitor._upstream_failures = 0
    monitor._upstream_dead = False
    monitor._probe_upstream = lambda: False
    monitor._check_upstream(100.0)
    monitor._check_upstream(101.0)
    assert launched.proxy_status == "proxy degraded"  # not dead
    monitor._check_upstream(102.0)
    assert launched.proxy_status == "proxy dead"
