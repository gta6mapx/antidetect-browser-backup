#!/usr/bin/env python3
"""Tests for stopping / timing out a profile stuck in "starting".

Regression: a launch could sit in "starting" forever (e.g. the browser
hangs coming up on a slow network) and the dashboard offered no way
out — the row only showed a disabled "Starting…" button, and even a
stop during "downloading" was refused. These tests drive the real GUI
launch/stop endpoint functions with a fake engine (no real browser):

(a) stop requested during "starting" ends in "stopped" and the
    late-arriving browser is closed (cleanup),
(b) a launch stuck in "starting" past LAUNCH_START_TIMEOUT flips to
    "failed" with a timeout error and the same cleanup,
(c) the normal launch -> running -> stop flow still works,
(d) stop during "downloading" cancels before the browser launch.

Runnable with pytest: ``.venv/bin/python -m pytest tests/test_launch_starting_stop.py``
"""

import os
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import pytest


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------

class FakeLaunched:
    """Stand-in for a launched browser handle (records close())."""

    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


class FakeEngine:
    """Engine with a controllable launch.

    ``launch_gate``: when given, launch_profile blocks until the gate
    is set (a hung/slow browser start), then returns a FakeLaunched.
    ``download_gate``: when given (and binary missing), ensure_binary
    blocks until the gate is set.
    """

    def __init__(self, binary=True, launch_gate=None, download_gate=None):
        self._binary = binary
        self._launch_gate = launch_gate
        self._download_gate = download_gate
        self.launch_calls = 0
        self.launched = FakeLaunched()

    def binary_present(self):
        return self._binary

    def ensure_binary(self):
        if self._download_gate is not None:
            self._download_gate.wait(timeout=30)
        self._binary = True
        return True

    def launch_profile(self, persona, headless=False):
        self.launch_calls += 1
        if self._launch_gate is not None:
            self._launch_gate.wait(timeout=30)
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


def _wait_for(predicate, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def _launch(gui, name):
    srv, endpoints = gui
    srv._profile_manager.create(name, os="windows")
    return endpoints["launch"](srv._v1_request(), name)


# ---------------------------------------------------------------------------
# (a) Stop during "starting"
# ---------------------------------------------------------------------------

def test_stop_during_starting_ends_stopped_and_closes_late_browser(gui, monkeypatch):
    srv, endpoints = gui
    monkeypatch.setattr(srv, "STOP_CONFIRM_WAIT_S", 0.5)
    monkeypatch.setattr(srv, "STOP_GRACE_S", 0.5)
    gate = threading.Event()
    engine = FakeEngine(launch_gate=gate)
    monkeypatch.setattr(srv, "_engine_for", lambda persona: engine)

    assert _launch(gui, "p-stop") == {"status": "starting"}
    assert _wait_for(lambda: engine.launch_calls == 1)
    assert srv._v1_status("p-stop") == "starting"

    # F1 (master-scan lane4): while the worker is inside
    # engine.launch_profile a browser may already be opening, so
    # stop must NOT finalize "stopped" / release the lock until
    # the worker returns and closes the late browser. (The Dec 14
    # finalize-early behaviour let a second launch open the same
    # profile dir while the first browser was still coming up.)
    result = endpoints["stop"](srv._v1_request(), "p-stop")
    assert result["status"] in ("stopping", "exit_unconfirmed")
    assert srv._v1_status("p-stop") in ("stopping",
                                        "exit_unconfirmed")

    # The browser finally comes up: the worker must close it (shared
    # cleanup path), not leak it or flip the profile back to running.
    gate.set()
    assert _wait_for(lambda: engine.launched.closed)
    assert _wait_for(lambda: srv._v1_status("p-stop") == "stopped")


# ---------------------------------------------------------------------------
# (b) Launch hang guard: starting -> failed after the timeout
# ---------------------------------------------------------------------------

def test_starting_timeout_stays_starting_then_stopped(gui, monkeypatch):
    """Phase 3 / B10: timeout keeps honest "starting" (relaunch
    refused) while the worker is still launching; status leaves
    starting only when the worker actually exits."""
    srv, endpoints = gui
    monkeypatch.setattr(srv, "LAUNCH_START_TIMEOUT", 1)
    gate = threading.Event()
    engine = FakeEngine(launch_gate=gate)
    monkeypatch.setattr(srv, "_engine_for", lambda persona: engine)

    assert _launch(gui, "p-hang") == {"status": "starting"}
    assert _wait_for(lambda: engine.launch_calls == 1)
    assert srv._v1_status("p-hang") == "starting"

    # The watchdog surfaces the timeout but status stays starting.
    assert _wait_for(
        lambda: "timed out" in (srv._running["p-hang"].get("error")
                                or ""))
    assert srv._v1_status("p-hang") == "starting"
    with srv._running_lock:
        error = srv._running["p-hang"]["error"]
    assert "still starting" in error

    # When the hung launch finally returns, the browser is closed
    # via the cleanup path and only then status becomes stopped.
    gate.set()
    assert _wait_for(lambda: engine.launched.closed)
    assert _wait_for(lambda: srv._v1_status("p-hang") == "stopped")


# ---------------------------------------------------------------------------
# (c) Normal path: launch -> running -> stop
# ---------------------------------------------------------------------------

def test_normal_launch_running_stop(gui, monkeypatch):
    srv, endpoints = gui
    engine = FakeEngine()
    monkeypatch.setattr(srv, "_engine_for", lambda persona: engine)

    assert _launch(gui, "p-ok") == {"status": "starting"}
    assert _wait_for(lambda: srv._v1_status("p-ok") == "running")

    assert endpoints["stop"](srv._v1_request(), "p-ok") == {"status": "stopped"}
    assert srv._v1_status("p-ok") == "stopped"
    assert engine.launched.closed


# ---------------------------------------------------------------------------
# (d) Stop during "downloading" cancels before any browser launch
# ---------------------------------------------------------------------------

def test_stop_during_downloading_cancels_launch(gui, monkeypatch):
    srv, endpoints = gui
    monkeypatch.setattr(srv, "STOP_CONFIRM_WAIT_S", 0.5)
    monkeypatch.setattr(srv, "STOP_GRACE_S", 0.5)
    gate = threading.Event()
    engine = FakeEngine(binary=False, download_gate=gate)
    monkeypatch.setattr(srv, "_engine_for", lambda persona: engine)

    assert _launch(gui, "p-dl") == {"status": "starting"}
    assert srv._v1_status("p-dl") == "downloading"

    # 1445224 semantics: stop before any browser exists finalizes
    # stopped + releases the lock instead of wedging exit-unconfirmed
    # for the whole download; the cancelled worker still aborts at
    # the stage boundary below and never launches.
    result = endpoints["stop"](srv._v1_request(), "p-dl")
    assert result["status"] in ("stopped", "stopping",
                                "exit_unconfirmed")

    # The download finishes, but the cancelled worker must abort at the
    # stage boundary instead of launching the browser.
    gate.set()
    assert _wait_for(lambda: srv._running["p-dl"]["done"].is_set())
    assert engine.launch_calls == 0
    assert _wait_for(lambda: srv._v1_status("p-dl") == "stopped")
