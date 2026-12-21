"""Master-scan lane4 regression tests (F1-F23 + wiring leftovers).

Throwaway homes only (conftest ANTIDETECT_HOME). Real-process
experiment: SIGKILL an owned tree, close_and_confirm must skip
driver teardown instead of wedging (F19).
"""
import os
import subprocess
import sys
import threading
import time

import pytest


# --- F19/F13 real process tree -------------------------------------------

def _sleep_tree(tmp_path):
    """Parent sleep with a child sleep; return (proc, tree)."""
    script = (
        "import subprocess,sys,time;"
        "subprocess.Popen([sys.executable,'-c',"
        "'import time;time.sleep(60)']);"
        "time.sleep(60)")
    proc = subprocess.Popen([sys.executable, "-c", script])
    from src.profiles.lifecycle import OwnedProcessTree
    tree = OwnedProcessTree(proc.pid, user_data_dir=str(tmp_path))
    assert not tree.uncertain, tree.uncertain_reason
    deadline = time.time() + 10
    while len(tree.identities()) < 2 and time.time() < deadline:
        tree.refresh()
        time.sleep(0.1)
    assert len(tree.identities()) >= 2
    return proc, tree


def test_sigkill_tree_close_skips_driver(tmp_path):
    proc, tree = _sleep_tree(tmp_path)
    for ident in tree.identities():
        try:
            os.kill(ident["pid"], 9)
        except OSError:
            pass
    proc.wait(timeout=10)
    deadline = time.time() + 10
    while not tree.is_dead() and time.time() < deadline:
        time.sleep(0.1)
    assert tree.is_dead()

    class Wedged:
        _process_tree = tree
        closed = False

        def close(self):
            # Simulates playwright wedge on dead driver: must
            # never be called without the skip flag.
            assert getattr(self, "_skip_driver_teardown", False), \
                "driver teardown called on proven-dead tree"
            self.closed = True
            return True

    from src.profiles.lifecycle import close_and_confirm
    launched = Wedged()
    assert close_and_confirm(launched, tree=tree, label="test")
    assert launched.closed


def test_close_unconfirmed_retains_lock(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.profiles.locks import acquire_profile_lock
    lock = acquire_profile_lock("p1", owner="test")

    class Stubborn:
        _process_tree = None

        def close(self):
            return False

    # Uncertain tree + close False -> unconfirmed, lock retained.
    from src.profiles.lifecycle import (
        OwnedProcessTree, close_and_confirm)
    tree = OwnedProcessTree(None)
    assert not close_and_confirm(Stubborn(), lock=lock, tree=tree)
    from src.profiles.locks import read_lock
    assert read_lock("p1") is not None
    lock.release()


def test_access_denied_is_alive():
    import psutil
    from src.profiles.lifecycle import OwnedProcessTree
    tree = OwnedProcessTree.__new__(OwnedProcessTree)
    tree._psutil = psutil
    tree._pinned = {4242: (1000.0, None)}

    class Denied:
        pid = 4242

        def is_running(self):
            raise psutil.AccessDenied(pid=4242)

    assert tree._identity_alive(Denied()) is True


# --- F21/F3 locks ---------------------------------------------------------

def test_record_browser_processes_unions(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.profiles.locks import acquire_profile_lock, read_lock
    lock = acquire_profile_lock("u1", owner="test")
    lock.record_browser_processes(
        [{"pid": 111111, "create_time": 1.0}])
    lock.record_browser_processes(
        [{"pid": 222222, "create_time": 2.0}])
    pids = [b["pid"] for b in read_lock("u1")["browser_processes"]]
    assert pids == [111111, 222222]
    lock.release()


def test_young_unparseable_lock_is_busy(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.profiles.locks import lock_file_state, lock_path
    path = lock_path("young1")
    with open(path, "w") as fh:
        fh.write("{partial")
    exists, info, age, young = lock_file_state("young1")
    assert exists and info is None and young
    from src.gui.server import _profile_busy
    assert _profile_busy("young1") is not None


def test_cross_process_lock_serializes(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.profiles.locks import cross_process_lock
    order = []

    def hold():
        with cross_process_lock("t1"):
            order.append("a-in")
            time.sleep(0.4)
            order.append("a-out")

    def wait():
        time.sleep(0.1)
        with cross_process_lock("t1"):
            order.append("b-in")

    threads = [threading.Thread(target=hold),
               threading.Thread(target=wait)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    assert order == ["a-in", "a-out", "b-in"]


# --- F1/F5 phase gate ------------------------------------------------------

def test_confirm_stop_never_finalizes_during_launch():
    import src.gui.server as server
    entry = {"status": "stopping", "launched": None,
             "process_tree": None, "phase": "launching",
             "cancel": threading.Event(),
             "owner_done": threading.Event(),
             "stop_confirmed": threading.Event(),
             "error": None, "stop_reason": "manual"}
    entry["cancel"].set()
    server._running["phaseprof"] = entry
    old = server.STOP_GRACE_S
    server.STOP_GRACE_S = 0.2
    try:
        server._confirm_stop_once("phaseprof", entry)
    finally:
        server.STOP_GRACE_S = old
        server._running.pop("phaseprof", None)
    # Not finalized stopped: exit_unconfirmed (owner still wedged
    # in launch, browser may be opening).
    assert entry["status"] == "exit_unconfirmed"


def test_confirm_stop_finalizes_queued():
    import src.gui.server as server
    entry = {"status": "stopping", "launched": None,
             "process_tree": None, "phase": "queued",
             "cancel": threading.Event(),
             "owner_done": threading.Event(),
             "stop_confirmed": threading.Event(),
             "error": None, "stop_reason": "manual",
             "profile_lock": None}
    entry["cancel"].set()
    server._running["queueprof"] = entry
    old = server.STOP_GRACE_S
    server.STOP_GRACE_S = 0.2
    try:
        server._confirm_stop_once("queueprof", entry)
    finally:
        server.STOP_GRACE_S = old
        server._running.pop("queueprof", None)
    assert entry["status"] == "stopped"


# --- F8 sync master death --------------------------------------------------

class _FakePage:
    url = "about:blank"

    def goto(self, *a, **k):
        pass


class _FakeLaunched:
    def __init__(self, pages=1):
        self.page = _FakePage()
        self.browser = type("C", (), {
            "pages": [_FakePage()] * pages,
            "cookies": lambda self: [],
        })()
        self.closed = False
        self._closed = False
        self._process_tree = None

    def close(self):
        self.closed = True
        self._closed = True
        return True


def test_sync_master_death_closes_followers():
    from src.sync.manager import SyncManager
    personas = {
        "m": {"name": "m", "engine": "patchright"},
        "f": {"name": "f", "engine": "patchright"},
    }
    made = {}

    def launch(persona, headless=True):
        launched = _FakeLaunched(
            pages=0 if persona["name"] == "m" else 1)
        made[persona["name"]] = launched
        return launched

    mgr = SyncManager(persona_getter=lambda n: personas[n],
                      launchers={"patchright": launch})
    sid = mgr.create("m", ["f"], headless=True)
    session = mgr._sessions[sid]
    session.join(timeout=20)
    deadline = time.time() + 20
    while session._any_alive() and time.time() < deadline:
        time.sleep(0.2)
    assert not session._any_alive(), "follower stranded (F8)"
    assert made["f"].closed
    assert session.status_dict()["state"] == "stopped"


# --- F12 drive registry race ----------------------------------------------

def test_drive_registry_concurrent_open_one_winner():
    from src.drive import DriveError, DriveRegistry
    registry = DriveRegistry()
    gate = threading.Event()

    def launch(persona):
        gate.wait(timeout=10)
        return _FakeLaunched()

    results = []

    def opener():
        try:
            registry.open({"name": "raceprof"}, launch)
            results.append("ok")
        except DriveError:
            results.append("refused")

    threads = [threading.Thread(target=opener) for _ in range(2)]
    for t in threads:
        t.start()
    time.sleep(0.5)
    gate.set()
    for t in threads:
        t.join(timeout=15)
    assert sorted(results) == ["ok", "refused"]
    assert registry.close("raceprof")


def test_drive_route_guard_blocks_private():
    from src.drive import DriveSession
    session = DriveSession({"name": "rp"}, lambda p: _FakeLaunched())
    handlers = {}

    class Ctx:
        pages = []

        def route(self, pattern, handler):
            handlers[pattern] = handler

    launched = _FakeLaunched()
    launched.browser = Ctx()
    session._launched = launched
    session._install_private_route_guard()
    assert "**/*" in handlers
    aborted = []
    continued = []

    class Req:
        url = "http://127.0.0.1:8765/api/profiles"

    class Route:
        request = Req()

        def abort(self, reason):
            aborted.append(reason)

        def continue_(self):
            continued.append(True)

    handlers["**/*"](Route())
    assert aborted and not continued
    Route.request.url = "https://example.com/"
    handlers["**/*"](Route())
    assert continued


def test_drive_seed_varies_per_session():
    from src.drive import DriveSession
    a = DriveSession({"name": "same"}, lambda p: None)
    b = DriveSession({"name": "same"}, lambda p: None)
    assert a._seed_base != b._seed_base


# --- F22 tabs ---------------------------------------------------------------

def test_tabs_truncated_saved_become_pending(tmp_path):
    from src.browser import tabs
    urls = ["https://example.com/%d" % i for i in range(30)]
    import json
    (tmp_path / "tabs.json").write_text(json.dumps({"tabs": urls}))

    class Page:
        url = "about:blank"

        def goto(self, url, **k):
            self.url = url

        def is_closed(self):
            return False

    class Ctx:
        def __init__(self):
            self.pages = [Page()]

        def new_page(self):
            page = Page()
            self.pages.append(page)
            return page

    ctx = Ctx()
    tabs.open_startup_and_saved_tabs(ctx, ctx.pages[0], [],
                                    user_data_dir=str(tmp_path))
    key = tabs._pending_key(str(tmp_path))
    pending = tabs._pending_get(key)
    assert len(pending) == 5  # 30 saved - 25 cap, not dropped
    tabs._pending_set(key, [])


# --- lane3 wiring -----------------------------------------------------------

def test_launcher_kwargs_dnt_languages_webgl():
    from src.browser.launcher import build_launch_kwargs
    persona = {"name": "kwprof", "os": "windows", "locale": "de-DE",
               "language_mode": "custom", "timezone_mode": "custom",
               "timezone": "Europe/Berlin", "do_not_track": True,
               "geolocation": None, "proxy": None}
    kwargs = build_launch_kwargs(persona)
    prefs = kwargs["firefox_user_prefs"]
    assert prefs["privacy.donottrackheader.enabled"] is True
    # Language contract (Husnain rule): ip mode = exit-country
    # locale + base ONLY (de-DE,de, no en-US tail). Custom mode
    # with no explicit languages list presents the same
    # locale+base; an explicit custom list headed by the
    # presented locale is honoured verbatim (user's choice).
    assert prefs["intl.accept_languages"] == "de-DE,de"
    persona["languages"] = ["de-DE", "de", "en-US", "en"]
    kwargs = build_launch_kwargs(persona)
    assert kwargs["firefox_user_prefs"][
        "intl.accept_languages"] == "de-DE,de,en-US,en"
    # (ip mode itself is covered with a stubbed exit geo in
    # test_language_ip_country_dec20 / lane B: de exit -> de only.)


def test_patchright_context_kwargs_geometry():
    from src.engines.patchright_engine import build_context_kwargs
    persona = {"name": "prprof", "os": "windows",
               "user_agent": "Mozilla/5.0 Chrome/153.0.0.0",
               "platform": "Win32",
               "screen": {"width": 1920, "height": 1080},
               "viewport": {"width": 1920, "height": 994},
               "device_pixel_ratio": 1.25, "locale": "de-DE",
               "timezone": "Europe/Berlin"}
    kwargs = build_context_kwargs(persona)
    assert kwargs["device_scale_factor"] == 1.25
    assert kwargs["screen"] == {"width": 1920, "height": 1080}


def test_repair_and_persist_identity_fields(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.profiles.manager import ProfileManager, repair_and_persist
    pm = ProfileManager()
    persona = pm.create("repairprof")
    persona["touch_points"] = 5
    persona["canvas_seed"] = ""
    changed = repair_and_persist(persona, engine="camoufox")
    assert changed.get("touch_points") == 0
    assert persona["canvas_seed"]
    assert pm.get("repairprof")["touch_points"] == 0


def test_validator_check_counts():
    from src.fingerprints.validator import (
        CHECK_NAMES, CHROMIUM_CHECK_NAMES)
    assert len(CHECK_NAMES) == 27
    assert len(CHROMIUM_CHECK_NAMES) == 28


def test_geoip_dead_defs_removed():
    import src.proxy.geoip as geoip
    assert not hasattr(geoip, "close_reader")
    assert not hasattr(geoip, "language_for_country")


# --- lane8 L6 ---------------------------------------------------------------

def test_rpa_cross_process_answer_and_logs(tmp_path):
    from src.rpa.job_store import JobStore
    store = JobStore(str(tmp_path / "rpa.db"))
    store.create("job1", recipe_id="r", profile_name="p")
    store.set_status("job1", "running")
    store.set_pending_action("job1", {"type": "ask",
                                      "question": "?"})
    store.set_pending_answer("job1", "yes")
    assert store.get_pending_answer("job1") == "yes"
    for i in range(150):
        store.append_log("job1", "line %d" % i)
    lines, total = store.logs_since("job1", 100)
    assert total == 150 and len(lines) == 50
    assert lines[0] == "line 100"


# --- F23 adspower -----------------------------------------------------------

def test_adspower_stop_close_pending(monkeypatch):
    import src.api.adspower_compat as compat

    class Registry:
        def is_active(self, name):
            return True

        def close(self, name):
            return False

    monkeypatch.setattr(compat._CTX, "drive_registry",
                        lambda: Registry(), raising=False)
    assert compat._stop_browser("x") == "close_pending"
