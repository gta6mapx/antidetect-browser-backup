"""Lane D: sync binding injection, RPA resume stats, bulk preview.

1. Page JS must not inject goto/paste through the sync binding:
   goto is rejected outright from the binding (only internal
   nav-mirror / navigate() may queue it) and every other binding
   event must carry the per-session nonce baked into CAPTURE_JS.
2. RPA resume must not double-count rows rerun from the first
   failed row, and a successful rerun clears failed_ids / error.
3. Bulk preview: explicitly supplied-but-empty/invalid proxies
   must never silently fall back to the spare pool; a mixed
   direct-IP exit is failed/proxy_bypassed.
4. Sync lock_map is snapshotted per session at create().
"""
import json
import re
import time

import pytest


def _wait_for(pred, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pred():
            return True
        time.sleep(0.02)
    return pred()


# ------------------------------------------------------------------ sync
class _Page:
    def __init__(self):
        self.calls = []
        self.handlers = {}
        self.url = "about:blank"
        outer = self

        class Mouse:
            def move(self, x, y):
                outer.calls.append(("move", x, y))

            def down(self, button="left"):
                outer.calls.append(("down", button))

            def up(self, button="left"):
                outer.calls.append(("up", button))

            def dblclick(self, x, y):
                outer.calls.append(("dblclick", x, y))

            def wheel(self, dx, dy):
                outer.calls.append(("wheel", dx, dy))

        class Keyboard:
            def type(self, text):
                outer.calls.append(("type", text))

            def press(self, key):
                outer.calls.append(("press", key))

        self.mouse = Mouse()
        self.keyboard = Keyboard()

    def is_closed(self):
        return False

    def evaluate(self, script):
        # Simulate the capture flag: injection sets it to FLAGVAL,
        # the flag query reads it back.
        match = re.search(r"FLAGVAL = '([0-9a-f]+)'", script or "")
        if match:
            self._sync_flag = match.group(1)
            return None
        if "__adsb_sync_on" in (script or ""):
            return getattr(self, "_sync_flag", None)
        return True

    def on(self, event, fn):
        self.handlers.setdefault(event, []).append(fn)

    def goto(self, url, **kw):
        self.url = url
        self.calls.append(("goto", url))

    def locator(self, sel):
        class Loc:
            first = None

            def bounding_box(self, timeout=None):
                return {"x": 0, "y": 0, "width": 10, "height": 10}
        loc = Loc()
        loc.first = loc
        return loc


class _Context:
    def __init__(self, page):
        self.pages = [page]
        self.binding = None
        self.init_script = None
        page.context = self

    def expose_binding(self, name, fn):
        self.binding = fn

    def add_init_script(self, script):
        self.init_script = script

    def on(self, event, fn):
        pass


class _Launched:
    def __init__(self):
        self.page = _Page()
        self.browser = _Context(self.page)
        self.closed = False

    def close(self):
        self.closed = True
        return True


def _sync_mgr(launched, personas=None):
    from src.sync.manager import SyncManager
    personas = personas or {
        "master": {"name": "master", "engine": "patchright"},
        "fol": {"name": "fol", "engine": "patchright"},
    }

    def launch(persona, headless=True):
        launched[persona["name"]] = _Launched()
        return launched[persona["name"]]

    return SyncManager(persona_getter=lambda n: personas[n],
                       launchers={"patchright": launch})


def _nonce_of(launched):
    script = launched["master"].browser.init_script or ""
    match = re.search(r"NONCE = '([0-9a-f]{16,})'", script)
    assert match, "capture script carries no per-session nonce"
    return match.group(1)


def test_binding_rejects_goto_and_forged_paste():
    launched = {}
    mgr = _sync_mgr(launched)
    sid = mgr.create("master", ["fol"])
    try:
        assert _wait_for(
            lambda: launched.get("master") is not None
            and launched["master"].browser.binding is not None
            and mgr.status(sid)["followers"]["fol"]["state"] == "ready")
        binding = launched["master"].browser.binding
        nonce = _nonce_of(launched)
        fol = launched["fol"].page
        # Page JS forging events: no nonce / wrong nonce / goto
        # (goto rejected even WITH the nonce — binding never
        # carries navigation).
        binding(None, json.dumps(
            {"t": "goto", "url": "https://evil.test/", "n": nonce}))
        binding(None, json.dumps({"t": "paste", "text": "pwned"}))
        binding(None, json.dumps(
            {"t": "paste", "text": "pwned", "n": "0" * 32}))
        binding(None, json.dumps(
            {"t": "click", "x": 1, "y": 1, "sel": "#x"}))
        time.sleep(0.5)
        assert fol.calls == [], fol.calls
        # Genuine capture events (correct nonce) still mirror.
        binding(None, json.dumps(
            {"t": "paste", "text": "hello", "n": nonce}))
        binding(None, json.dumps(
            {"t": "click", "x": 5, "y": 5, "button": "left",
             "sel": "#btn", "n": nonce}))
        assert _wait_for(lambda: ("type", "hello") in fol.calls)
        assert _wait_for(lambda: ("down", "left") in fol.calls)
        assert not any(c[0] == "goto" for c in fol.calls)
    finally:
        mgr.stop(sid)


def test_lock_map_snapshotted_per_session():
    launched = {}
    mgr = _sync_mgr(launched)
    lock_a, lock_b = object(), object()
    mgr.lock_map = {"master": lock_a, "fol": lock_a}
    sid = mgr.create("master", ["fol"])
    try:
        session = mgr._sessions[sid]
        # A second sync_start overwriting the manager-global map
        # must not change this session's locks.
        mgr.lock_map = {"master": lock_b, "fol": lock_b}
        assert session._persona("master")["_profile_lock"] is lock_a
        assert session._persona("fol")["_profile_lock"] is lock_a
    finally:
        mgr.stop(sid)
    # Explicit per-session map (the server.py migration path).
    launched2 = {}
    mgr2 = _sync_mgr(launched2)
    sid2 = mgr2.create("master", ["fol"],
                       lock_map={"master": lock_b, "fol": lock_b})
    try:
        assert mgr2._sessions[sid2]._persona(
            "master")["_profile_lock"] is lock_b
    finally:
        mgr2.stop(sid2)


# ------------------------------------------------------------------- RPA
def _rpa_recipe():
    return {"name": "r", "base_url": "https://x.test",
            "delay": {"between_records_ms": 0, "between_steps_ms": 0},
            "flow": [{"step_id": "s", "label": "S", "url": "",
                      "submit_selector": "#go"}]}


class _RpaPage:
    def goto(self, url, **kw):
        pass

    def wait_for_load_state(self, *a, **kw):
        pass


def _run_rpa(tmp_path, monkeypatch, fail_names, job="job-d",
             start_row=1, store=None, data=None):
    from src.rpa import engine
    if data is None:
        data = tmp_path / "rows.csv"
        data.write_text("name\na\nb\nbad\nd\n")
    monkeypatch.setattr(
        engine, "execute_step",
        lambda page, step, row, delay, job_id: (
            row.get("name") not in fail_names, page))
    engine.run_job(job, _rpa_recipe(), str(data), start_row=start_row,
                   page=_RpaPage(), job_store=store)
    return engine


def test_rpa_resume_no_double_count_or_stuck_error(
        tmp_path, monkeypatch):
    from src.rpa.job_store import JobStore
    store = JobStore(str(tmp_path / "j.db"))
    store.create("job-d")
    engine = _run_rpa(tmp_path, monkeypatch, {"bad"}, store=store)
    summary = engine.get_summary("job-d")
    assert (summary["success"], summary["failed"],
            summary["failed_ids"]) == (3, 1, [3])
    assert engine.get_status("job-d") == "error"
    assert store.get("job-d")["resume_row"] == 3
    # Resume reruns rows 3-4 (row 4 already succeeded once).
    store.create("job-d", start_row=3)
    engine = _run_rpa(tmp_path, monkeypatch, set(), start_row=3,
                      store=store)
    summary = engine.get_summary("job-d")
    assert (summary["success"], summary["failed"],
            summary["failed_ids"]) == (4, 0, [])
    assert "error" not in summary
    assert engine.get_status("job-d") == "done"


def test_rpa_resume_legacy_summary_and_refail(tmp_path, monkeypatch):
    from src.rpa.job_store import JobStore
    store = JobStore(str(tmp_path / "j.db"))
    store.create("job-legacy")
    # Pre-fix summary shape: aggregate counts, no per-row results.
    store.set_summary("job-legacy", {"success": 3, "failed": 1,
                                     "failed_ids": [3],
                                     "completed_with_failures": True})
    store.create("job-legacy", start_row=3)
    engine = _run_rpa(tmp_path, monkeypatch, set(), job="job-legacy",
                      start_row=3, store=store)
    summary = engine.get_summary("job-legacy")
    assert (summary["success"], summary["failed"],
            summary["failed_ids"]) == (4, 0, [])
    assert engine.get_status("job-legacy") == "done"

    # Rerun fails again: no duplicate failed_id, no double count.
    store2 = JobStore(str(tmp_path / "j2.db"))
    store2.create("job-refail")
    store2.set_summary("job-refail", {"success": 3, "failed": 1,
                                      "failed_ids": [3],
                                      "completed_with_failures": True})
    store2.create("job-refail", start_row=3)
    engine = _run_rpa(tmp_path, monkeypatch, {"bad"},
                      job="job-refail", start_row=3, store=store2)
    summary = engine.get_summary("job-refail")
    assert (summary["success"], summary["failed"],
            summary["failed_ids"]) == (3, 1, [3])
    assert engine.get_status("job-refail") == "error"
    assert store2.get("job-refail")["resume_row"] == 3


# ------------------------------------------------------------------ bulk
@pytest.fixture()
def bulk(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    monkeypatch.setenv("ANTIDETECT_BACKUP_SCHEDULER", "0")
    from src.profiles.manager import ProfileManager
    from src.proxy.bulk_tools import BulkProxyTools
    from src.proxy.manager import ProxyManager
    pm, xm = ProfileManager(), ProxyManager()
    pm.create("p1")
    tools = BulkProxyTools(xm, pm, running_fn=lambda n: False,
                           direct_ip_fn=lambda: "203.0.113.9")
    tools.add_spares([{"host": "10.9.0.1", "port": 8080,
                       "type": "http"}])
    return pm, tools


def test_preview_supplied_empty_or_invalid_never_uses_spares(bulk):
    _pm, tools = bulk
    # Explicitly supplied but empty (server parsed invalid-only
    # input down to []): must refuse, not draw from spares.
    with pytest.raises(ValueError):
        tools.preview("assign_pool", ["p1"], proxies=[])
    # Supplied-but-all-invalid: same, spare stays untouched.
    with pytest.raises(ValueError):
        tools.preview("assign_pool", ["p1"],
                      proxies=[{"host": "", "port": 0}])
    with pytest.raises(ValueError):
        tools.preview("assign_pool", ["p1"], proxies=[],
                      assignment="random")
    # Omitting proxies (None) is the spare-pool path and works.
    preview = tools.preview("assign_pool", ["p1"])
    assert preview["rows"][0]["target"]["host"] == "10.9.0.1"


def test_check_mixed_direct_exit_is_bypassed(bulk):
    _pm, tools = bulk
    exits = iter(["203.0.113.9", "198.51.100.7", "198.51.100.7"])
    tools._checker = lambda p: {"ok": True,
                                "exit_ip": next(exits),
                                "latency_ms": 10}
    verdict = tools.check_proxy(
        {"host": "10.9.0.2", "port": 8080, "type": "http"})
    assert (verdict["verdict"], verdict["reason"]) == \
        ("failed", "proxy_bypassed")
    # Direct exit appearing only on a later attempt counts too.
    exits2 = iter(["198.51.100.8", "203.0.113.9", "198.51.100.8"])
    tools._checker = lambda p: {"ok": True,
                                "exit_ip": next(exits2),
                                "latency_ms": 10}
    verdict = tools.check_proxy(
        {"host": "10.9.0.3", "port": 8080, "type": "http"})
    assert (verdict["verdict"], verdict["reason"]) == \
        ("failed", "proxy_bypassed")
