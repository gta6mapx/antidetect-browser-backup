#!/usr/bin/env python3
"""Dec 12 regression: orphan browser invisible + infinite list loading.

Husnain: dashboard run karte hi profile khud on ho gayi, dashboard
may show nahi ho raha, profile area loading par atka. Root defects
proven locally:

1. A browser window left open by a previous dashboard (lock held,
   owner dead, browser alive) read as status "stopped" in the list —
   _profile_view only consulted this process's registries.
2. Frontend: no fetch timeout, skeleton never cleared on error,
   render signature set before renderAll (a render throw wedged the
   list forever), boot blocked on early calls.
3. Logging failure was silent and the log path was never printed,
   so "no logs folder" was unexplainable from the console.

Runnable: ``.venv/bin/python -m pytest tests/test_orphan_visibility.py``
"""

import json
import os
import subprocess
import sys
import time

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
    srv.create_app()
    return srv


def _write_lock(name, owner_pid, browser_pid=None):
    from src.profiles.locks import lock_path
    browser = []
    if browser_pid:
        import psutil
        browser = [{"pid": browser_pid,
                    "create_time": psutil.Process(
                        browser_pid).create_time()}]
    info = {"profile": name, "pid": owner_pid, "owner": "gui",
            "engine": "patchright", "acquired_at": time.time() - 600,
            "process_create_time": None,
            "browser_processes": browser, "token": "deadbeef"}
    path = lock_path(name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(info, fh)
    return path


def test_orphan_browser_shows_running_not_stopped(gui):
    srv = gui
    srv._profile_manager.create("orphan-prof", os="windows",
                                engine="patchright")
    sleeper = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        _write_lock("orphan-prof", owner_pid=999999,
                    browser_pid=sleeper.pid)
        view = srv._profile_view(
            srv._profile_manager.get("orphan-prof"))
        assert view["status"] == "running"
        assert view["held_by"] == "external"
        assert "outside this dashboard" in (view["error"] or "")
        live = srv._live_status_map(names=["orphan-prof"])
        assert live["orphan-prof"]["status"] == "running"
        assert live["orphan-prof"]["held_by"] == "external"
    finally:
        sleeper.kill()


def test_own_process_lock_is_not_external(gui):
    srv = gui
    srv._profile_manager.create("own-prof", os="windows",
                                engine="patchright")
    _write_lock("own-prof", owner_pid=os.getpid())
    assert srv._external_lock_info("own-prof") is None
    view = srv._profile_view(srv._profile_manager.get("own-prof"))
    assert view["status"] == "stopped"


def test_stale_lock_is_not_external(gui):
    srv = gui
    srv._profile_manager.create("stale-prof", os="windows",
                                engine="patchright")
    _write_lock("stale-prof", owner_pid=999999, browser_pid=None)
    assert srv._external_lock_info("stale-prof") is None


def test_logging_creates_folder_and_prints_path(tmp_path, monkeypatch,
                                                 capsys):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.app_logging as app_logging
    importlib.reload(app_logging)
    path = app_logging.setup_logging()
    assert path is not None
    assert os.path.isfile(path)
    assert os.path.basename(os.path.dirname(path)) == "logs"
    out = capsys.readouterr().out
    assert "[LOG] log file:" in out
    assert path in out


def test_frontend_never_skeleton_forever():
    root = os.path.join(os.path.dirname(__file__), "..")
    js = open(os.path.join(root, "src/gui/static/app.js"),
              encoding="utf-8").read()
    # Fetch timeout so a hung backend errors instead of loading forever.
    assert "AbortController" in js
    # First-load failure renders error + retry, not skeleton.
    assert "renderProfilesError" in js
    assert "profiles-retry" in js
    # Signature recorded only after a successful render; a failed /
    # partial render clears it so the next refresh retries.
    render_at = js.index("rendered = renderAll();")
    sig_at = js.index("refreshProfiles._sig = rendered ? sig : null;",
                      render_at)
    assert sig_at > render_at
    # Cache-bust version moved off the fixed oss1 string.
    html = open(os.path.join(root, "src/gui/static/index.html"),
                encoding="utf-8").read()
    assert "app.js?v=oss1" not in html
