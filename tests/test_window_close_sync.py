#!/usr/bin/env python3
"""Tests for dashboard sync when the browser window is closed directly.

Regression (reported by the user, Dec 9 2026): launch a profile, log
in, then close the browser window with its own X button — the
dashboard kept showing the profile as "running" and the user had to
Stop it in the dashboard as well. The launch worker now starts a
watcher thread (:func:`src.gui.server._watch_browser_exit`) that polls
the launched browser's context; once Playwright reports it closed,
the watcher runs the same bookkeeping as a dashboard Stop.

Covered:
(a) window closed while running -> status flips to "stopped",
    launched handle cleared and closed, relaunch gate reset,
(b) browser alive -> watcher changes nothing, and a later manual
    Stop still wins (watcher exits silently),
(c) a superseded entry (newer launch) is never touched.

Runnable with pytest: ``.venv/bin/python -m pytest tests/test_window_close_sync.py``
"""

import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import pytest


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------

class FakeBrowser:
    """Persistent-context stand-in: .pages works while "alive" and
    raises the Playwright closed error once the window is gone."""

    def __init__(self):
        self.alive = True

    @property
    def pages(self):
        if not self.alive:
            raise RuntimeError(
                "Target page, context or browser has been closed")
        return [object()]


class FakeLaunched:
    def __init__(self):
        self.browser = FakeBrowser()
        self.closed = False

    def close(self):
        self.closed = True


class FakeEngine:
    def __init__(self):
        self.launched = FakeLaunched()

    def binary_present(self):
        return True

    def ensure_binary(self):
        return True

    def launch_profile(self, persona, headless=False):
        return self.launched


# ---------------------------------------------------------------------------
# Harness: real create_app() endpoints against a temp home
# ---------------------------------------------------------------------------

@pytest.fixture()
def gui(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)  # rebind module-level managers to the temp home
    from src import api as api_pkg
    from src.api import v1 as v1mod
    v1mod._stores.clear()
    api_pkg._bearer_store = None

    app = srv.create_app()
    endpoints = {}
    for route in app.routes:
        if getattr(route, "path", "") == "/api/profiles/{name}/launch":
            endpoints["launch"] = route.endpoint
        elif getattr(route, "path", "") == "/api/profiles/{name}/stop":
            endpoints["stop"] = route.endpoint
    assert set(endpoints) == {"launch", "stop"}
    return srv, endpoints


def _wait_for(predicate, timeout=12.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def _launch_running(gui, monkeypatch, name):
    srv, endpoints = gui
    engine = FakeEngine()
    monkeypatch.setattr(srv, "_engine_for", lambda persona: engine)
    srv._profile_manager.create(name, os="windows")
    endpoints["launch"](srv._v1_request(), name)
    assert _wait_for(lambda: srv._v1_status(name) == "running")
    return engine


# ---------------------------------------------------------------------------
# (a) Window closed -> dashboard follows
# ---------------------------------------------------------------------------

def test_window_close_flips_dashboard_to_stopped(gui, monkeypatch):
    srv, _ = gui
    engine = _launch_running(gui, monkeypatch, "p-close")

    # The user closes the browser window directly.
    engine.launched.browser.alive = False

    assert _wait_for(lambda: srv._v1_status("p-close") == "stopped")
    entry = srv._running["p-close"]
    assert entry["launched"] is None
    assert entry["last_launch_at"] == 0
    # Cleanup ran on the (already dead) browser handle.
    assert engine.launched.closed


# ---------------------------------------------------------------------------
# (b) Alive browser untouched; manual stop still wins
# ---------------------------------------------------------------------------

def test_alive_browser_stays_running_and_manual_stop_wins(gui, monkeypatch):
    srv, endpoints = gui
    engine = _launch_running(gui, monkeypatch, "p-alive")

    # Let the watcher poll at least twice with the browser alive.
    time.sleep(4.5)
    assert srv._v1_status("p-alive") == "running"
    assert not engine.launched.closed

    assert endpoints["stop"](srv._v1_request(), "p-alive") == \
        {"status": "stopped"}
    # Give the watcher a chance to misbehave; it must stay silent.
    time.sleep(2.5)
    assert srv._v1_status("p-alive") == "stopped"


# ---------------------------------------------------------------------------
# (c) Superseded entry is never touched
# ---------------------------------------------------------------------------

def test_watcher_ignores_superseded_entry(gui, monkeypatch):
    srv, _ = gui
    engine = _launch_running(gui, monkeypatch, "p-super")
    old_entry = srv._running["p-super"]

    # A newer launch replaces the registry entry.
    new_entry = {"status": "running", "launched": FakeLaunched(),
                 "cancel": None, "done": None, "last_launch_at": 5}
    with srv._running_lock:
        srv._running["p-super"] = new_entry

    engine.launched.browser.alive = False
    time.sleep(4.5)
    assert srv._running["p-super"] is new_entry
    assert new_entry["status"] == "running"
    assert new_entry["launched"] is not None
    assert old_entry["status"] == "running"  # watcher left it alone
