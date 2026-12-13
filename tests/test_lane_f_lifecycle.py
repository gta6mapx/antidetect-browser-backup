#!/usr/bin/env python3
"""Lane F lifecycle-safety tests (round 2).

PID capture safety (private-attr resolution, ancestry verification,
birth-identity pinning, PID-recycle refusal, descendant adoption),
exit-unconfirmed state retention + retry, browser identities in lock
staleness, pin version refresh, storage diagnostic, RPA/health lock
wiring. Mocked psutil for recycle/unkillable cases; real subprocesses
where signalling itself is under test.

Runnable: ``.venv/bin/python -m pytest tests/test_lane_f_lifecycle.py``
"""

import os
import subprocess
import sys
import threading
import time
import types

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401

import pytest


def _wait_for(predicate, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


# ---------------------------------------------------------------------------
# Mocked psutil
# ---------------------------------------------------------------------------

class FakeProc:
    def __init__(self, pid, create_time=1000.0, parents=(), children=()):
        self.pid = pid
        self._create_time = create_time
        self._parents = list(parents)
        self._children = list(children)
        self.alive = True
        self.terminated = False
        self.killed = False
        self.ignore_signals = False
        self.on_terminate = None

    def create_time(self):
        return self._create_time

    def parents(self):
        return list(self._parents)

    def children(self, recursive=False):
        return list(self._children)

    def is_running(self):
        return self.alive

    def status(self):
        return "running" if self.alive else "zombie"

    def terminate(self):
        self.terminated = True
        if self.on_terminate:
            self.on_terminate()
        if not self.ignore_signals:
            self.alive = False

    def kill(self):
        self.killed = True
        if not self.ignore_signals:
            self.alive = False


def _fake_psutil(registry):
    mod = types.SimpleNamespace()
    mod.STATUS_ZOMBIE = "zombie"
    mod.Process = lambda pid: registry[pid]
    return mod


def _tree(root, registry):
    from src.profiles.lifecycle import OwnedProcessTree
    return OwnedProcessTree(root.pid, psutil_module=_fake_psutil(registry))


def test_ancestry_verified_root_accepted_and_finished():
    me = FakeProc(os.getpid())
    child = FakeProc(4242, parents=[me])
    root = FakeProc(4241, parents=[me], children=[child])
    tree = _tree(root, {4241: root, 4242: child})
    assert not tree.uncertain
    signalled = tree.finish(grace_s=0.05)
    assert set(signalled) == {4241, 4242}
    assert root.terminated and child.terminated
    assert tree.is_dead()


def test_non_descendant_root_is_uncertain_and_never_signalled():
    stranger = FakeProc(9999, parents=[FakeProc(1)])
    tree = _tree(stranger, {9999: stranger})
    assert tree.uncertain
    from src.profiles.lifecycle import BrowserTerminationError
    with pytest.raises(BrowserTerminationError):
        tree.finish(grace_s=0.01)
    assert not stranger.terminated and not stranger.killed
    assert not tree.is_dead()  # uncertain tree never proves death


def test_unresolved_pid_is_uncertain():
    from src.profiles.lifecycle import OwnedProcessTree
    tree = OwnedProcessTree(None)
    assert tree.uncertain and not tree.is_dead()


def test_pid_recycle_is_never_signalled():
    me = FakeProc(os.getpid())
    root = FakeProc(4241, create_time=1000.0, parents=[me])
    tree = _tree(root, {4241: root})
    assert not tree.uncertain
    # PID recycled: same pid, new birth identity (unrelated process).
    root._create_time = 2000.0
    assert tree.is_dead()  # pinned identity is gone
    assert tree.finish(grace_s=0.01) == []
    assert not root.terminated and not root.killed


def test_descendant_born_during_terminate_is_adopted():
    me = FakeProc(os.getpid())
    newborn = FakeProc(4243, parents=[me])
    child = FakeProc(4242, parents=[me])
    root = FakeProc(4241, parents=[me], children=[child])
    # The newborn appears while descendants are being terminated;
    # the still-live root lets refresh() adopt it before root dies.
    child.on_terminate = lambda: root._children.append(newborn)
    tree = _tree(root, {4241: root, 4242: child, 4243: newborn})
    tree.finish(grace_s=0.05)
    assert newborn.terminated
    assert tree.is_dead()


def test_unkillable_tree_raises_exit_unconfirmed():
    me = FakeProc(os.getpid())
    root = FakeProc(4241, parents=[me])
    root.ignore_signals = True
    tree = _tree(root, {4241: root})
    from src.profiles.lifecycle import BrowserTerminationError
    with pytest.raises(BrowserTerminationError):
        tree.finish(grace_s=0.05)
    assert root.terminated and root.killed  # graduated, then honest
    assert not tree.is_dead()


def test_resolve_browser_pid_private_attrs_only():
    from src.profiles.lifecycle import resolve_browser_pid
    assert resolve_browser_pid(object()) is None
    launched = types.SimpleNamespace(
        browser=types.SimpleNamespace(
            _impl_obj=types.SimpleNamespace(
                _connection=types.SimpleNamespace(
                    _transport=types.SimpleNamespace(
                        _proc=types.SimpleNamespace(pid=31337))))))
    assert resolve_browser_pid(launched) == 31337
    # Our own pid is never a browser root.
    launched.browser._impl_obj._connection._transport._proc.pid = os.getpid()
    assert resolve_browser_pid(launched) is None


def test_name_diff_capture_is_gone():
    import src.gui.server as srv
    assert not hasattr(srv, "_browser_process_snapshot")
    assert not hasattr(srv, "_capture_browser_pids")
    assert srv._terminate_pids([os.getpid()]) == []


# ---------------------------------------------------------------------------
# Lock staleness with browser identities (dashboard-crash orphan)
# ---------------------------------------------------------------------------

def test_lock_not_stale_while_recorded_browser_alive(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.profiles.locks import (
        ProfileLockedError, acquire_profile_lock, read_lock,
        sweep_orphan_locks)
    dead = subprocess.Popen([sys.executable, "-c", "pass"])
    dead.wait()
    sleeper = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        import psutil
        lock = acquire_profile_lock("orphan-p", owner="gui", pid=dead.pid)
        assert lock.record_browser_processes(
            [{"pid": sleeper.pid,
              "create_time": psutil.Process(sleeper.pid).create_time()}])
        assert read_lock("orphan-p")["browser_processes"][0]["pid"] \
            == sleeper.pid
        # Dashboard dead, browser alive: no takeover, no sweep.
        with pytest.raises(ProfileLockedError):
            acquire_profile_lock("orphan-p", owner="drive")
        assert sweep_orphan_locks() == []
        # Browser dies: lock becomes stale and is swept.
        sleeper.kill()
        sleeper.wait()
        assert sweep_orphan_locks() == ["orphan-p"]
    finally:
        if sleeper.poll() is None:
            sleeper.kill()


def test_lock_stale_when_browser_pid_recycled(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.profiles.locks import acquire_profile_lock, sweep_orphan_locks
    dead = subprocess.Popen([sys.executable, "-c", "pass"])
    dead.wait()
    lock = acquire_profile_lock("recycle-p", owner="gui", pid=dead.pid)
    # Recorded browser pid now belongs to a different (recycled)
    # process: create_time far in the past -> does not block takeover.
    assert lock.record_browser_processes(
        [{"pid": os.getpid() + 100000, "create_time": 1.0}])
    assert sweep_orphan_locks() == ["recycle-p"]


# ---------------------------------------------------------------------------
# Pin version refresh + storage diagnostic
# ---------------------------------------------------------------------------

def test_pin_version_refresh_keeps_hardware_identity(tmp_path):
    from src.fingerprints.pinned import (
        load_pinned_identity, refresh_pin_version, save_pinned_identity)
    pin = {
        "navigator": {
            "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; "
                         "rv:140.0) Gecko/20100101 Firefox/140.0",
            "hardwareConcurrency": 8, "platform": "Win32",
            "maxTouchPoints": 0},
        "platformInfo": "Windows NT 10.0; Win64; x64; rv:140.0",
        "headers": {"user-agent": [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) "
            "Gecko/20100101 Firefox/140.0"]},
        "screen": {"width": 1920, "height": 1080, "colorDepth": 24},
        "gpu": {"vendor": "ExampleGPU"},
    }
    save_pinned_identity(str(tmp_path), pin)
    result = refresh_pin_version(str(tmp_path), major=156)
    assert result["refreshed"] and result["from_major"] == 140
    assert set(result["changed_fields"]) == {
        "navigator.userAgent", "platformInfo", "headers.user-agent"}
    after = load_pinned_identity(str(tmp_path))
    assert "Firefox/156.0" in after["navigator"]["userAgent"]
    assert "rv:156.0" in after["platformInfo"]
    assert "Firefox/156.0" in after["headers"]["user-agent"][0]
    # Hardware identity untouched.
    assert after["screen"] == pin["screen"]
    assert after["gpu"] == pin["gpu"]
    assert after["navigator"]["hardwareConcurrency"] == 8
    # Already current: no-op.
    assert refresh_pin_version(str(tmp_path), major=156)["refreshed"] \
        is False


def test_storage_diagnostic_orphan_and_missing(tmp_path):
    from src.profiles.diagnostic import storage_diagnostic
    (tmp_path / "known-p").mkdir()
    (tmp_path / "known-p" / "cookies.sqlite").write_bytes(b"x" * 2048)
    (tmp_path / "orphan-p").mkdir()
    (tmp_path / ".locks").mkdir()
    result = storage_diagnostic(["known-p", "missing-p"],
                                base_dir=str(tmp_path))
    assert [o["name"] for o in result["orphan_dirs"]] == ["orphan-p"]
    assert result["missing_dirs"] == ["missing-p"]
    assert result["profiles_total"] == 2 and result["dirs_total"] == 2


# ---------------------------------------------------------------------------
# Exit-unconfirmed through the GUI stop endpoint
# ---------------------------------------------------------------------------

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
        if getattr(route, "path", "") in (
                "/api/profiles/{name}/launch",
                "/api/profiles/{name}/stop",
                "/api/profiles/storage-diagnostic"):
            endpoints[route.path] = route.endpoint
    return srv, endpoints


class _WedgedLaunched:
    """Browser handle whose close() blocks until released."""

    def __init__(self, gate):
        self._gate = gate
        self.closed = False
        self.browser = types.SimpleNamespace(
            cookies=lambda: [], pages=[object()])

    def close(self):
        self._gate.wait(timeout=30)
        self.closed = True


def test_stop_wedged_owner_tree_proven_dead_finalizes(gui, monkeypatch):
    srv, endpoints = gui
    monkeypatch.setattr(srv, "STOP_CONFIRM_WAIT_S", 0.5)
    monkeypatch.setattr(srv, "STOP_GRACE_S", 0.5)
    monkeypatch.setattr(srv, "STOP_TREE_GRACE_S", 0.2)
    gate = threading.Event()
    launched = _WedgedLaunched(gate)

    class Engine:
        name = "camoufox"

        def binary_present(self):
            return True

        def ensure_binary(self):
            return True

        def launch_profile(self, persona, headless=False):
            return launched

    monkeypatch.setattr(srv, "_engine_for", lambda p: Engine())
    srv._profile_manager.create("wedge-p", os="windows")
    endpoints["/api/profiles/{name}/launch"](srv._v1_request(), "wedge-p")
    assert _wait_for(lambda: srv._v1_status("wedge-p") == "running")

    # Owned tree = a real child that ignores SIGTERM (slow/unkillable
    # child); the owner thread wedges inside close().
    sleeper = subprocess.Popen([sys.executable, "-c",
                                "import signal, time; "
                                "signal.signal(signal.SIGTERM, "
                                "signal.SIG_IGN); time.sleep(60)"])
    try:
        from src.profiles.lifecycle import OwnedProcessTree
        tree = OwnedProcessTree(sleeper.pid)
        assert not tree.uncertain
        with srv._running_lock:
            srv._running["wedge-p"]["process_tree"] = tree

        result = endpoints["/api/profiles/{name}/stop"](
            srv._v1_request(), "wedge-p")
        # Dec 12 lock-recovery: the confirmer graduated the
        # SIGTERM-ignoring child to SIGKILL, so the browser tree is
        # PROVEN dead — exit is proven even though the owner thread
        # is still wedged in close(). Finalize stopped + release
        # the lock instead of stranding the entry in
        # exit_unconfirmed forever (delete/relaunch refused).
        assert result["status"] in ("stopping", "stopped")
        assert _wait_for(lambda: srv._v1_status("wedge-p") == "stopped")
        from src.profiles.locks import read_lock
        assert read_lock("wedge-p") is None
        # The SIGTERM-ignoring child was graduated to SIGKILL.
        assert _wait_for(lambda: sleeper.poll() is not None)

        # Owner finally returns: harmless no-op, stays stopped.
        gate.set()
        assert _wait_for(lambda: srv._v1_status("wedge-p") == "stopped")
        assert read_lock("wedge-p") is None
    finally:
        gate.set()
        if sleeper.poll() is None:
            sleeper.kill()


def test_storage_diagnostic_endpoint(gui):
    srv, endpoints = gui
    srv._profile_manager.create("diag-p")
    result = endpoints["/api/profiles/storage-diagnostic"]()
    assert result["profiles_total"] == 1
    assert result["missing_dirs"] == ["diag-p"]
    assert result["orphan_dirs"] == []


# ---------------------------------------------------------------------------
# RPA / health lock wiring
# ---------------------------------------------------------------------------

def test_health_probe_refuses_locked_profile(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.health.checker import HealthChecker
    from src.profiles.locks import acquire_profile_lock
    held = acquire_profile_lock("health-p", owner="gui")
    launched = []
    outcome = {}
    try:
        HealthChecker._probe_browser(
            lambda persona, headless=True: launched.append(persona),
            {"name": "health-p", "engine": "camoufox"}, outcome)
    finally:
        held.release()
    assert launched == []  # never opened a second browser on the dir
    assert outcome["result"]["status"] == "error"
    assert "already in use" in outcome["result"]["reason"]


def test_rpa_job_refuses_locked_profile(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.profiles.manager import ProfileManager
    ProfileManager().create("rpa-p")
    from src.profiles.locks import acquire_profile_lock
    held = acquire_profile_lock("rpa-p", owner="gui")
    launched = []
    try:
        from src.rpa.manager import RPAManager
        manager = RPAManager(
            db_path=str(tmp_path / "profiles.db"),
            launch_function=lambda persona, headless=True:
                launched.append(persona))
        recipe_id = manager.create("lane-f", {"steps": [{"type": "goto", "url": "https://example.com"}], "base_url": "https://example.com"})
        job_id = manager.run(recipe_id, "rpa-p")
        assert _wait_for(
            lambda: manager.job_status(job_id)["status"] == "error")
    finally:
        held.release()
    assert launched == []
