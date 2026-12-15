#!/usr/bin/env python3
"""GeoIP download must not block launch; Stop works during launch.

Dec 14 2026: 'germany test 111' launch blocked ~10+ min on the
Camoufox GeoIP AIO download (~54MB at ~70KB/s) inside
``get_geolocation``; Stop then wedged ("exit unconfirmed — owner
thread still wedged", lock held) because no browser tree existed
yet for the confirmer to prove dead.
"""

import os
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401


def _persona(**over):
    p = {"name": "germany test 111", "os": "windows",
         "engine": "camoufox", "locale": "uk-UA",
         "timezone": "Europe/Berlin",
         "language_mode": "ip", "timezone_mode": "ip",
         "proxy": {"type": "socks5", "host": "127.0.0.1", "port": 9}}
    p.update(over)
    return p


def test_geoip_db_absent_launch_kwargs_no_block(monkeypatch):
    """Absent GeoIP DB: geoip off, derived locale/tz, bg prefetch."""
    import src.browser.launcher as launcher

    monkeypatch.setattr(launcher, "_geoip_db_ready", lambda: False)
    monkeypatch.setattr(launcher, "_maxminddb_available", lambda: True)
    prefetched = []
    monkeypatch.setattr(launcher, "_prefetch_geoip_background",
                        lambda: prefetched.append(True) or True)

    persona = _persona()
    start = time.time()
    kwargs = launcher.build_launch_kwargs(persona)
    assert time.time() - start < 5  # never waits on a download
    assert kwargs.get("geoip") is False
    # Effective-derived (Europe/Berlin -> de-DE), not stale stored.
    assert kwargs.get("locale") == "de-DE"
    assert kwargs.get("timezone_id") == "Europe/Berlin"
    assert prefetched == [True]
    assert "_geoip_warning" in persona


def test_geoip_db_ready_enables_geoip(monkeypatch):
    import src.browser.launcher as launcher

    monkeypatch.setattr(launcher, "_geoip_db_ready", lambda: True)
    monkeypatch.setattr(
        launcher, "_prefetch_geoip_background",
        lambda: (_ for _ in ()).throw(AssertionError("no prefetch")))
    kwargs = launcher.build_launch_kwargs(_persona())
    assert kwargs.get("geoip") is True
    # Locale left to geoip derivation from exit IP.
    assert kwargs.get("locale") != "uk-UA"


def test_geoip_prefetch_runs_in_background(monkeypatch):
    """Prefetch returns immediately even if download is slow."""
    import src.browser.launcher as launcher
    import camoufox.geolocation as geo

    release = threading.Event()
    monkeypatch.setattr(launcher, "_geoip_prefetch_started", False)
    monkeypatch.setattr(
        geo, "download_mmdb",
        lambda **kw: release.wait(10))
    start = time.time()
    assert launcher._prefetch_geoip_background() is True
    assert time.time() - start < 2
    # Second call is a no-op while one is running.
    assert launcher._prefetch_geoip_background() is True
    release.set()
    time.sleep(0.2)


def test_stop_during_launch_before_browser_finalizes(monkeypatch):
    """Owner wedged pre-browser + Stop -> stopped, lock released."""
    import src.gui.server as server

    monkeypatch.setattr(server, "STOP_GRACE_S", 0.2)
    released = []
    entry = {
        "status": "starting",
        "phase": "queued",  # F1: proven pre-browser
        "launched": None,
        "process_tree": None,
        "cancel": threading.Event(),
        "owner_done": threading.Event(),  # never set: wedged owner
        "done": threading.Event(),
        "profile_lock": type("L", (), {
            "release": lambda self: released.append(True)})(),
        "error": None,
    }
    with server._running_lock:
        server._running["germany test 111"] = entry
    try:
        server._begin_stop("germany test 111", entry)
        deadline = time.time() + 5
        while time.time() < deadline:
            with server._running_lock:
                status = entry["status"]
            if status == "stopped":
                break
            time.sleep(0.05)
        assert entry["status"] == "stopped", entry["status"]
        assert entry["cancel"].is_set()
        assert released == [True]  # lock not wedged
        assert "launch cancelled" in (entry["error"] or "")
    finally:
        with server._running_lock:
            server._running.pop("germany test 111", None)


def test_create_rejection_logged(capsys):
    """Create 400s are attributed in the log with their reason."""
    from fastapi.testclient import TestClient
    import src.gui.server as server

    import re

    app = server.create_app()
    seeded = capsys.readouterr().out
    m = re.search(r"password: (\S+)", seeded)
    client = TestClient(app, raise_server_exceptions=False)
    if m:
        login = client.post("/api/login", json={
            "username": "admin", "password": m.group(1)})
        assert login.status_code == 200, login.text
        changed = client.post("/api/me/password", json={
            "current_password": m.group(1),
            "new_password": "test-password-123"})
        assert changed.status_code == 200, changed.text
    else:
        # Admin already seeded by an earlier test in this home:
        # create our own admin directly in the store.
        try:
            server._user_store.create_user(
                "reject-admin", "test-password-123", role="admin")
        except Exception:
            pass
        login = client.post("/api/login", json={
            "username": "reject-admin",
            "password": "test-password-123"})
        assert login.status_code == 200, login.text
    capsys.readouterr()
    resp = client.post("/api/profiles", json={"name": "bad/name"})
    out = capsys.readouterr().out
    assert resp.status_code == 400, resp.text
    assert "[REJECT] POST /api/profiles -> 400:" in out
