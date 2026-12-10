#!/usr/bin/env python3
"""Tests for dashboard sync when the browser window is closed directly.

Regression (proven by the Dec 10 2026 audit, experiments A-F in
~/workspace/antidetect-audit/exp/): the old design launched the browser
in a worker thread, spawned ``_watch_browser_exit`` on another thread,
and the worker EXITED. The watcher polled locally cached values
(``page.is_closed()`` / ``browser.pages``) that only refresh when the
OWNER thread pumps the Playwright driver — the owner was dead, so a
real X-close was never seen, and active probes from the watcher thread
raised a greenlet thread error silently classified as transient.

The fix: ``_launch_worker`` stays alive as the session owner
(src/drive.py queue pattern) and runs ``_session_owner_loop`` on its
own thread. Each poll waits on the entry's ``cmds`` queue, then runs an
ACTIVE probe — ``browser.cookies()``, a real driver round-trip — and
only then reads ``browser.pages``. Window-closed = context/process
gone (cookies() raising persistently, or pages empty twice in a row),
NEVER the launch page alone.

The fakes model the AUDIT's real behaviour: ``cookies()`` is the
active probe (raises a closed error after simulated process death,
succeeds while alive, can raise one transient hiccup), and
``browser.pages`` is a plain list. Patchright's shape (always 2 pages)
is modelled explicitly.

Covered:
(a) context dies (cookies raises persistently) -> status flips to
    "stopped", launched cleared, browser closed on the owner thread,
(b) only the launch page closes but another page remains (2-page
    Patchright shape) -> NO flip,
(c) manual stop via the cmds queue -> loop exits, browser closed on
    the owner thread, no window_closed event, no double-flip,
(d) probe errors are logged ([WATCH] line, capsys) and a single
    transient cookies() failure does NOT flip the status,
(e) a superseded/detached entry -> loop exits and closes its own
    browser without touching the new entry.

Runnable with pytest: ``.venv/bin/python -m pytest tests/test_window_close_sync.py``
"""

import os
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import pytest


# ---------------------------------------------------------------------------
# Fakes (model the AUDIT's real behaviour)
# ---------------------------------------------------------------------------

class FakePage:
    def __init__(self):
        self.closed = False

    def is_closed(self):
        return self.closed


class FakeBrowser:
    """Persistent-context stand-in.

    ``cookies()`` is the active probe: succeeds while alive, raises a
    closed error once the (simulated) process dies, and can raise a
    bounded number of transient hiccups first. ``pages`` is a plain
    list attribute, like the (cached) real value the owner thread
    refreshes by pumping the driver.
    """

    def __init__(self, page_count=2):
        self.alive = True
        self.flaky_cookies = 0  # next N cookies() calls raise a hiccup
        self.pages = [FakePage() for _ in range(page_count)]

    def cookies(self):
        if self.flaky_cookies > 0:
            self.flaky_cookies -= 1
            raise RuntimeError("driver hiccup, please retry")
        if not self.alive:
            raise RuntimeError(
                "Target page, context or browser has been closed")
        return []


class FakeLaunched:
    def __init__(self, page_count=2):
        self.browser = FakeBrowser(page_count=page_count)
        self.page = self.browser.pages[0] if self.browser.pages else FakePage()
        self.closed = False
        self.close_thread_id = None

    def close(self):
        self.closed = True
        self.close_thread_id = threading.get_ident()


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
    # Shrink the owner-loop timing so tests never sleep 2s per poll.
    monkeypatch.setattr(srv, "WATCH_POLL_TIMEOUT_S", 0.05)
    monkeypatch.setattr(srv, "WATCH_REPROBE_DELAY_S", 0.01)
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


def _wait_for(predicate, timeout=10.0):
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


def _window_closed_events(srv, name):
    return [e for e in srv._activity_log.list(limit=200)
            if e.get("action") == "profile.window_closed"
            and e.get("target") == name]


# ---------------------------------------------------------------------------
# (a) Context dies -> dashboard follows
# ---------------------------------------------------------------------------

def test_window_close_flips_dashboard_to_stopped(gui, monkeypatch):
    srv, _ = gui
    engine = _launch_running(gui, monkeypatch, "p-close")

    # External process death: the active probe now raises persistently
    # and the page list is empty (the audit's real post-kill shape).
    engine.launched.browser.alive = False
    engine.launched.browser.pages = []

    assert _wait_for(lambda: srv._v1_status("p-close") == "stopped")
    entry = srv._running["p-close"]
    assert entry["launched"] is None
    assert entry["last_launch_at"] == 0
    # The owner loop closes the browser just after the bookkeeping.
    assert _wait_for(lambda: engine.launched.closed)
    assert _window_closed_events(srv, "p-close")


# ---------------------------------------------------------------------------
# (b) Only the launch page closes (Patchright 2-page shape) -> no flip
# ---------------------------------------------------------------------------

def test_launch_page_close_alone_does_not_flip(gui, monkeypatch):
    srv, endpoints = gui
    engine = _launch_running(gui, monkeypatch, "p-tab")

    # Close ONLY the launch page; the second page stays alive.
    engine.launched.page.closed = True
    engine.launched.browser.pages = [engine.launched.browser.pages[1]]

    time.sleep(0.6)  # many owner-loop polls
    assert srv._v1_status("p-tab") == "running"
    assert not engine.launched.closed

    # Cleanup: manual stop ends the owner loop.
    assert endpoints["stop"](srv._v1_request(), "p-tab") == \
        {"status": "stopped"}
    assert _wait_for(lambda: engine.launched.closed)


# ---------------------------------------------------------------------------
# (c) Manual stop via cmds queue
# ---------------------------------------------------------------------------

def test_manual_stop_via_cmds_closes_on_owner_thread(gui, monkeypatch):
    srv, endpoints = gui
    engine = _launch_running(gui, monkeypatch, "p-stop")
    main_thread_id = threading.get_ident()

    assert endpoints["stop"](srv._v1_request(), "p-stop") == \
        {"status": "stopped"}
    # The owner loop (not the HTTP thread) closes the browser.
    assert _wait_for(lambda: engine.launched.closed)
    assert engine.launched.close_thread_id != main_thread_id
    assert srv._v1_status("p-stop") == "stopped"
    # No window_closed event, no double-flip.
    time.sleep(0.3)
    assert not _window_closed_events(srv, "p-stop")
    assert srv._v1_status("p-stop") == "stopped"


# ---------------------------------------------------------------------------
# (d) Observability: first probe error is logged; transient != gone
# ---------------------------------------------------------------------------

def test_probe_error_logged_and_transient_does_not_flip(
        gui, monkeypatch, capsys):
    srv, endpoints = gui
    engine = _launch_running(gui, monkeypatch, "p-log")

    # One transient cookies() failure: re-probe succeeds -> no flip,
    # but the error must be visible in the log.
    engine.launched.browser.flaky_cookies = 1
    time.sleep(0.6)  # several polls; the hiccup fires on the first
    out = capsys.readouterr().out
    assert "[WATCH]" in out and "probe error" in out
    assert "driver hiccup" in out
    assert srv._v1_status("p-log") == "running"
    assert not engine.launched.closed

    assert endpoints["stop"](srv._v1_request(), "p-log") == \
        {"status": "stopped"}
    assert _wait_for(lambda: engine.launched.closed)


# ---------------------------------------------------------------------------
# (e) Superseded / detached entry
# ---------------------------------------------------------------------------

def test_owner_loop_detached_entry_exits_without_touching_new(
        gui, monkeypatch):
    srv, _ = gui
    engine = _launch_running(gui, monkeypatch, "p-super")
    old_entry = srv._running["p-super"]

    import queue as _queue
    new_launched = FakeLaunched()
    new_entry = {"status": "running", "launched": new_launched,
                 "cancel": None, "done": None, "last_launch_at": 5,
                 "cmds": _queue.Queue()}
    with srv._running_lock:
        srv._running["p-super"] = new_entry

    # The old browser dies; its owner loop must exit (detached) and
    # close ITS browser, without touching the new entry.
    engine.launched.browser.alive = False
    engine.launched.browser.pages = []
    assert _wait_for(lambda: engine.launched.closed)
    time.sleep(0.3)
    assert srv._running["p-super"] is new_entry
    assert new_entry["status"] == "running"
    assert new_entry["launched"] is new_launched
    assert not new_launched.closed
    assert old_entry["status"] == "running"  # loop left it alone
    assert not _window_closed_events(srv, "p-super")
