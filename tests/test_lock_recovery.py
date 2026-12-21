#!/usr/bin/env python3
"""Dec 12 late regression: stranded lock blocks delete forever.

Husnain: profile auto-closed, then Delete refused three times with
"locked by gui; wait for it to finish", no Stop offered (entry
already stopped). Root defects:

1. ``_profile_busy`` treated ANY lock file as busy — no staleness
   check, no recovery — so a stranded lock (release failed after
   auto-close, or previous dashboard's lock with browser gone)
   refused delete/edit forever.
2. Stop returned 404 when the entry was stopped, so the user's
   recovery action did nothing.
3. Browser-close causes were silent on several paths (detached
   owner loop, late-arriving launch close, drive abandon/close),
   and a browser dying during startup navigation left only a
   generic tabs line.
4. relay.py ``return`` in ``finally`` (SyntaxWarning; swallows
   exceptions).

Runnable: ``.venv/bin/python -m pytest tests/test_lock_recovery.py``
"""

import json
import os
import queue
import subprocess
import sys
import threading
import time
import types
import warnings

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import src._vendor  # noqa: F401

import pytest


@pytest.fixture()
def gui(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)
    from src.api import v1 as v1mod
    from src import api as api_pkg
    v1mod._stores.clear()
    api_pkg._bearer_store = None
    app = srv.create_app()
    endpoints = {}
    for route in app.routes:
        path = getattr(route, "path", "")
        if path in ("/api/profiles/{name}/launch",
                    "/api/profiles/{name}/stop",
                    "/api/profiles/{name}"):
            # DELETE and GET share the path; keep by method.
            for method in getattr(route, "methods", []) or []:
                endpoints[(method, path)] = route.endpoint
    return srv, endpoints


def _write_lock(name, owner_pid, owner="gui", browser_pid=None,
                age_s=600):
    from src.profiles.locks import lock_path
    browser = []
    if browser_pid:
        import psutil
        browser = [{"pid": browser_pid,
                    "create_time": psutil.Process(
                        browser_pid).create_time()}]
    info = {"profile": name, "pid": owner_pid, "owner": owner,
            "engine": "patchright", "acquired_at": time.time() - age_s,
            "process_create_time": None,
            "browser_processes": browser, "token": "deadbeef"}
    path = lock_path(name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(info, fh)
    return path


def _delete(srv, endpoints, name):
    return endpoints[("DELETE", "/api/profiles/{name}")](
        srv._v1_request(), name)


def _stop(srv, endpoints, name):
    return endpoints[("POST", "/api/profiles/{name}/stop")](
        srv._v1_request(), name)


def test_stale_lock_delete_and_stop_recover(gui):
    srv, endpoints = gui
    srv._profile_manager.create("stale-p", os="windows",
                                engine="patchright")
    _write_lock("stale-p", owner_pid=999999)
    # Stop is the recovery action: clears stranded lock.
    assert _stop(srv, endpoints, "stale-p") == {"status": "stopped"}
    from src.profiles.locks import read_lock
    assert read_lock("stale-p") is None
    assert _delete(srv, endpoints, "stale-p") == {"deleted": True, "trashed": True}


def test_own_gui_stranded_lock_delete_recovers(gui):
    srv, endpoints = gui
    srv._profile_manager.create("own-p", os="windows",
                                engine="patchright")
    # This process's gui lock, no live entry, no browser: stranded
    # after auto-close (Husnain's exact message).
    _write_lock("own-p", owner_pid=os.getpid(), owner="gui")
    assert srv._profile_busy("own-p") is None
    assert _delete(srv, endpoints, "own-p") == {"deleted": True, "trashed": True}


def test_external_live_browser_lock_names_recovery(gui):
    srv, endpoints = gui
    srv._profile_manager.create("ext-p", os="windows",
                                engine="patchright")
    sleeper = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        _write_lock("ext-p", owner_pid=999999,
                    browser_pid=sleeper.pid)
        busy = srv._profile_busy("ext-p")
        assert busy and "close its window" in busy
        from fastapi import HTTPException
        with pytest.raises(HTTPException) as exc:
            _delete(srv, endpoints, "ext-p")
        assert exc.value.status_code == 409
    finally:
        sleeper.kill()
        sleeper.wait()
    # Window closed -> lock is stale -> delete succeeds.
    assert _delete(srv, endpoints, "ext-p") == {"deleted": True, "trashed": True}


def test_own_cookies_lock_still_busy(gui):
    srv, endpoints = gui
    srv._profile_manager.create("cook-p", os="windows",
                                engine="patchright")
    _write_lock("cook-p", owner_pid=os.getpid(),
                owner="cookies", age_s=5)
    busy = srv._profile_busy("cook-p")
    assert busy and "cookies" in busy


def _wait_for(predicate, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return predicate()


class _FakeLaunched:
    def __init__(self):
        self.closed = False
        self.dead = False
        self._relay = None
        outer = self

        def cookies():
            if outer.dead:
                raise RuntimeError("Target page, context or "
                                   "browser has been closed")
            return []

        self.browser = types.SimpleNamespace(
            cookies=cookies, pages=[object()])

    def close(self):
        self.closed = True


def _fake_engine(srv, monkeypatch, launched):
    class Engine:
        name = "patchright"

        def binary_present(self):
            return True

        def ensure_binary(self):
            return True

        def launch_profile(self, persona, headless=False):
            return launched

    monkeypatch.setattr(srv, "_engine_for", lambda p: Engine())


def test_external_browser_death_stop_then_delete(gui, monkeypatch):
    srv, endpoints = gui
    monkeypatch.setattr(srv, "WATCH_POLL_TIMEOUT_S", 0.2)
    monkeypatch.setattr(srv, "WATCH_REPROBE_DELAY_S", 0.05)
    launched = _FakeLaunched()
    _fake_engine(srv, monkeypatch, launched)
    srv._profile_manager.create("kill-p", os="windows",
                                engine="patchright")
    endpoints[("POST", "/api/profiles/{name}/launch")](
        srv._v1_request(), "kill-p")
    assert _wait_for(lambda: srv._v1_status("kill-p") == "running")
    # Browser dies externally (crash / X-close / singleton exit).
    launched.dead = True
    assert _wait_for(lambda: srv._v1_status("kill-p") == "stopped")
    from src.profiles.locks import read_lock
    assert _wait_for(lambda: read_lock("kill-p") is None)
    assert _delete(srv, endpoints, "kill-p") == {"deleted": True, "trashed": True}


def test_relay_death_watchdog_never_auto_closes(gui, monkeypatch,
                                               capsys):
    srv, endpoints = gui
    monkeypatch.setattr(srv, "WATCH_POLL_TIMEOUT_S", 0.2)
    monkeypatch.setattr(srv, "WATCH_REPROBE_DELAY_S", 0.05)
    import src.proxy.relay as relay_mod
    real_watchdog = relay_mod.RelayDeathWatchdog
    monkeypatch.setattr(
        relay_mod, "RelayDeathWatchdog",
        lambda: real_watchdog(startup_grace_s=0.0, confirm_polls=2,
                              confirm_window_s=0.0))
    launched = _FakeLaunched()
    launched._relay = types.SimpleNamespace(
        is_alive=lambda: False,
        death_state=lambda: {"declared_dead": True})
    _fake_engine(srv, monkeypatch, launched)
    srv._profile_manager.create("relay-p", os="windows",
                                engine="patchright")
    endpoints[("POST", "/api/profiles/{name}/launch")](
        srv._v1_request(), "relay-p")
    assert _wait_for(lambda: srv._v1_status("relay-p") == "running")
    # Dec 17: relay death surfaces an error but NEVER auto-closes
    # the user's browser (fail-closed behind the dead relay).
    assert _wait_for(
        lambda: bool(srv._running["relay-p"].get("error")),
        timeout=15)
    assert "relay confirmed dead" in capsys.readouterr().out
    assert srv._v1_status("relay-p") == "running"
    assert not launched.closed
    # Manual stop still works and releases the lock.
    endpoints[("POST", "/api/profiles/{name}/stop")](
        srv._v1_request(), "relay-p")
    assert _wait_for(lambda: srv._v1_status("relay-p") == "stopped",
                     timeout=15)
    from src.profiles.locks import read_lock
    assert _wait_for(lambda: read_lock("relay-p") is None)
    assert _delete(srv, endpoints, "relay-p") == {"deleted": True, "trashed": True}


def test_owner_loop_detached_close_is_logged(gui, capsys):
    srv, _endpoints = gui
    launched = _FakeLaunched()
    entry = {"status": "stopped", "cmds": queue.Queue(),
             "stop_reason": None}
    srv._running["detach-p"] = entry
    try:
        srv._session_owner_loop("detach-p", entry, launched)
    finally:
        srv._running.pop("detach-p", None)
    assert launched.closed
    assert "owner loop closing browser (detached" \
        in capsys.readouterr().out


def test_relay_module_no_syntax_warning():
    path = os.path.join(os.path.dirname(__file__), "..", "src",
                        "proxy", "relay.py")
    with open(path, encoding="utf-8") as fh:
        source = fh.read()
    with warnings.catch_warnings():
        warnings.simplefilter("error", SyntaxWarning)
        compile(source, path, "exec")
