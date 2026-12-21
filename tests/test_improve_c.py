#!/usr/bin/env python3
"""Improvement-plan lane C tests (#4 healing, #12 job persistence,
#14 behavior-in-drive, #11 MCP surface, #25 engine dispatch,
#21 synchronizer Patchright). All offline with fakes."""

import asyncio
import json
import os
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401

import pytest


def _wait_for(predicate, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


# ---------------------------------------------------------------------------
# Shared fake page (locator-probe + actions)
# ---------------------------------------------------------------------------

class _Loc:
    def __init__(self, page, sel):
        self._page, self._sel = page, sel

    @property
    def first(self):
        return self

    def count(self):
        return 1 if self._sel in self._page.hits else 0

    def wait_for(self, **kw):
        if self._sel not in self._page.hits:
            raise TimeoutError("missing " + self._sel)

    def click(self, **kw):
        if self._sel not in self._page.hits:
            raise RuntimeError("click missing " + self._sel)
        self._page.clicked.append(self._sel)

    def fill(self, value, **kw):
        if self._sel not in self._page.hits:
            raise RuntimeError("fill missing " + self._sel)
        self._page.filled[self._sel] = value

    def hover(self, **kw):
        self._page.calls.append(("hover", self._sel))

    def select_option(self, **kw):
        self._page.calls.append(("select", self._sel, kw))

    def set_input_files(self, files, **kw):
        self._page.calls.append(("upload", self._sel, list(files)))

    def scroll_into_view_if_needed(self, **kw):
        self._page.calls.append(("scroll_into_view", self._sel))

    def bounding_box(self, **kw):
        return {"x": 10, "y": 10, "width": 50, "height": 20}

    def inner_text(self, **kw):
        return "text"


class _Keyboard:
    def __init__(self, page):
        self._page = page

    def press(self, key):
        self._page.calls.append(("press", key))

    def type(self, text):
        self._page.calls.append(("kb_type", text))


class _Mouse:
    def __init__(self, page):
        self._page = page

    def move(self, x, y):
        self._page.calls.append(("mouse_move", x, y))

    def down(self, **kw):
        self._page.calls.append(("mouse_down",))

    def up(self, **kw):
        self._page.calls.append(("mouse_up",))

    def wheel(self, dx, dy):
        self._page.calls.append(("wheel", dx, dy))


class _Context:
    def __init__(self, page):
        self.pages = [page]
        self.binding = None

    def expose_binding(self, name, fn):
        self.binding = fn

    def add_init_script(self, script):
        pass

    def new_page(self):
        page = _Page(hits=set(self.pages[0].hits))
        page.context = self
        self.pages.append(page)
        return page


class _Page:
    def __init__(self, hits=(), url="https://example.test/"):
        self.hits = set(hits)
        self.url = url
        self.clicked = []
        self.filled = {}
        self.calls = []
        self.keyboard = _Keyboard(self)
        self.mouse = _Mouse(self)
        self.frames = []
        self.main_frame = None
        self.context = _Context(self)
        self.closed = False

    def locator(self, sel):
        key = sel[6:] if sel.startswith("xpath=") else sel
        return _Loc(self, key)

    def get_by_role(self, role, name=None):
        return _Loc(self, "role=%s[name=%r]" % (role, name) if name
                    else "role=%s" % role)

    def get_by_text(self, text):
        return _Loc(self, "text=" + text)

    def get_by_test_id(self, testid):
        return _Loc(self, "data-testid=" + testid)

    def goto(self, url, **kw):
        self.url = url
        self.calls.append(("goto", url))

    def go_back(self, **kw):
        self.calls.append(("back",))

    def go_forward(self, **kw):
        self.calls.append(("forward",))

    def title(self):
        return "Fake"

    def click(self, sel, **kw):
        self.calls.append(("page_click", sel))

    def fill(self, sel, text, **kw):
        self.calls.append(("page_fill", sel, text))

    def press_sequentially(self, sel, text, delay=None, **kw):
        self.calls.append(("type", sel, text, delay))

    def wait_for_selector(self, sel, **kw):
        if sel not in self.hits:
            raise TimeoutError(sel)

    def wait_for_timeout(self, ms):
        pass

    def wait_for_load_state(self, *a, **kw):
        pass

    def inner_text(self, sel):
        return "hello"

    def evaluate(self, script):
        self.calls.append(("eval",))
        # Lane D: simulate the sync capture flag.
        import re as _re
        match = _re.search(r"FLAGVAL = '([0-9a-f]+)'", script or "")
        if match:
            self._sync_flag = match.group(1)
            return None
        if "__adsb_sync_on" in (script or ""):
            return getattr(self, "_sync_flag", None)
        return [{"tag": "button", "selector": "#go"}]

    def screenshot(self, **kw):
        return b"PNG"

    def bring_to_front(self):
        pass

    def close(self):
        self.closed = True


class _Launched:
    def __init__(self, page=None):
        self.page = page or _Page()
        self.browser = self.page.context
        self.closed = False

    def close(self):
        self.closed = True


# ---------------------------------------------------------------------------
# #4 self-healing wiring
# ---------------------------------------------------------------------------

def test_flowstep_healing_fields_default_off():
    from src.rpa.recipes import FlowStep
    step = FlowStep(step_id="s1", label="S", url="")
    assert step.fallbacks == [] and step.heal_hints == {}
    assert step.promote_repairs is False


def test_resolve_selector_fallback_then_repair():
    from src.rpa.self_healing import resolve_selector
    page = _Page(hits={"[name='u']"})
    sel, patch, attempts = resolve_selector(
        page, "#u", ["#user", "[name='u']"], None)
    assert sel == "[name='u']" and patch is None
    assert [a.source for a in attempts] == ["primary", "fallback[0]",
                                            "fallback[1]"]
    page = _Page(hits={"text=Sign in"})
    sel, patch, _ = resolve_selector(
        page, "#signin", [], {"text_hint": "Sign in"})
    assert sel == "text=Sign in" and patch is not None
    assert patch.strategy == "text" and patch.sandbox_validated


def test_fill_field_heals_via_fallback():
    from src.rpa import engine
    page = _Page(hits={"[name='u']"})
    engine.fill_field(page, {
        "selector": "#u", "field_type": "text", "source": "literal",
        "literal_value": "bob", "fallbacks": ["[name='u']"],
    }, {}, {}, job_id="heal-1", step_id="s1")
    assert page.filled == {"[name='u']": "bob"}


def test_repair_needs_operator_approval_by_default(monkeypatch):
    from src.rpa import engine
    monkeypatch.setattr(engine, "PENDING_POLL_S", 0.01)
    page = _Page(hits={"text=Sign in"})
    engine.reset_job_state("heal-2")

    def approve():
        assert _wait_for(
            lambda: engine.get_pending_action("heal-2") is not None)
        pending = engine.get_pending_action("heal-2")
        assert pending["type"] == "repair_approval"
        assert pending["new_selector"] == "text=Sign in"
        engine.answer_action("heal-2", "approve")

    threading.Thread(target=approve, daemon=True).start()
    ok, _ = engine.execute_step(page, {
        "type": "click", "selector": "#signin",
        "heal_hints": {"text_hint": "Sign in"}, "step_id": "s1",
    }, {}, {}, "heal-2")
    assert ok and page.clicked == ["text=Sign in"]
    # Approved for this run only: nothing recorded for promotion.
    assert engine.get_repair_patches("heal-2") == []


def test_repair_rejected_fails_step(monkeypatch):
    from src.rpa import engine
    monkeypatch.setattr(engine, "PENDING_POLL_S", 0.01)
    page = _Page(hits={"text=Sign in"})
    engine.reset_job_state("heal-3")

    def reject():
        assert _wait_for(
            lambda: engine.get_pending_action("heal-3") is not None)
        engine.answer_action("heal-3", "reject")

    threading.Thread(target=reject, daemon=True).start()
    ok, _ = engine.execute_step(page, {
        "type": "click", "selector": "#signin",
        "heal_hints": {"text_hint": "Sign in"},
    }, {}, {}, "heal-3")
    assert not ok and page.clicked == []


def test_promote_repairs_records_patch_and_db_adapter(tmp_path):
    from src.rpa import engine, recipes
    from src.rpa.self_healing import DbRecipeVersionStore
    db = str(tmp_path / "rpa.db")
    rid = recipes.create_recipe({
        "name": "demo", "base_url": "https://x.test",
        "flow": [{"step_id": "s1", "label": "S", "url": "",
                  "submit_selector": "#signin",
                  "heal_hints": {"text_hint": "Sign in"},
                  "promote_repairs": True}],
    }, db)
    page = _Page(hits={"text=Sign in"})
    engine.reset_job_state("heal-4")
    ok, _ = engine.execute_step(page, {
        "step_id": "s1", "label": "S", "url": "",
        "submit_selector": "#signin", "field_mappings": [],
        "heal_hints": {"text_hint": "Sign in"}, "promote_repairs": True,
    }, {}, {}, "heal-4")
    assert ok
    patches = engine.get_repair_patches("heal-4")
    assert len(patches) == 1 and patches[0]["target"] == "submit"

    store = DbRecipeVersionStore(db)
    updated = store.promote_patch(rid, patches[0])
    step = updated["flow"][0]
    assert step["submit_selector"] == "text=Sign in"
    # F7/M4: demoted to the SUBMIT-specific list, not the shared one
    # (submit and wait must never inherit each other's selectors).
    assert step["submit_fallbacks"][0] == "#signin"  # old demoted, never lost
    assert "#signin" not in (step.get("fallbacks") or [])
    assert store.list_versions(rid) == [1]
    rolled = store.rollback(rid)
    assert rolled["flow"][0]["submit_selector"] == "#signin"


# ---------------------------------------------------------------------------
# #12 job persistence + resume
# ---------------------------------------------------------------------------

def test_job_store_stale_interrupted_and_progress(tmp_path):
    from src.rpa.job_store import JobStore
    db = str(tmp_path / "jobs.db")
    store = JobStore(db)
    store.create("j1", recipe_id="r1", profile_name="p1",
                 data_path="d.csv", start_row=1)
    store.set_status("j1", "running")
    store.set_progress("j1", 3, total_rows=5)
    store.set_pending_action("j1", {"type": "captcha"})
    store.create("j2", recipe_id="r1", profile_name="p1")
    store.set_status("j2", "done")

    restarted = JobStore(db)
    # Lane8 L7: owner-aware recovery — a live owner process (this
    # test process) is NOT stale; simulate the dead owner a real
    # restart would leave behind.
    assert restarted.mark_stale_interrupted() == 0
    store._update("j1", owner_pid=2 ** 30)
    assert restarted.mark_stale_interrupted() == 1
    rec = restarted.get("j1")
    assert rec["status"] == "interrupted" and rec["resume_row"] == 3
    assert rec["pending_action"] == {"type": "captcha"}
    assert restarted.get("j2")["status"] == "done"


def test_manager_resume_from_row(tmp_path, monkeypatch):
    from src.rpa import recipes
    from src.rpa.manager import RPAManager
    import src.profiles.manager as pm_mod

    db = str(tmp_path / "rpa.db")
    rid = recipes.create_recipe(
        {"name": "demo", "base_url": "https://x.test", "flow": [{"step_id": "s1", "label": "open", "url": "https://x.test"}]}, db)
    data = tmp_path / "rows.csv"
    data.write_text("id\n1\n2\n3\n")

    class FakePM:
        def __init__(self, *a, **kw):
            pass

        def get(self, name):
            return {"name": name, "engine": "camoufox"}

    monkeypatch.setattr(pm_mod, "ProfileManager", FakePM)
    mgr = RPAManager(db_path=db,
                     launch_function=lambda persona, headless=True:
                     _Launched())
    mgr.job_store.create("job-x", recipe_id=rid, recipe_name="demo",
                         profile_name="p1", data_path=str(data))
    mgr.job_store.set_status("job-x", "interrupted")
    mgr.job_store.set_progress("job-x", 2, total_rows=3)

    assert mgr.resume_job("job-x") == "job-x"
    assert _wait_for(
        lambda: mgr.job_status("job-x")["status"] == "done")
    status = mgr.job_status("job-x")
    assert status["summary"]["success"] == 2  # rows 2..3 only
    assert status["resume_row"] == 4
    with pytest.raises(ValueError):
        mgr.resume_job("job-x")  # done jobs do not resume

    # A fresh manager (restart) still answers from the persisted record.
    mgr2 = RPAManager(db_path=db)
    assert mgr2.job_status("job-x")["status"] == "done"
    assert any(j["job_id"] == "job-x" for j in mgr2.jobs())


# ---------------------------------------------------------------------------
# #14 behavior in drive + #11 drive actions
# ---------------------------------------------------------------------------

def _drive_session(page, persona=None):
    from src.drive import DriveSession
    persona = persona or {"name": "p1", "engine": "camoufox"}
    return DriveSession(persona, lambda p: _Launched(page)).start()


def test_drive_behavior_seeded_and_opt_out(monkeypatch):
    from src.behavior import human
    seen = []
    monkeypatch.setattr(
        human, "ghost_click",
        lambda page, sel, seed=None: seen.append(("click", sel, seed)))
    monkeypatch.setattr(
        human, "human_type",
        lambda page, sel, text, seed=None: seen.append(
            ("type", sel, text, seed)))
    monkeypatch.setattr(
        human, "human_scroll",
        lambda page, distance=None, seed=None: seen.append(
            ("scroll", distance, seed)))

    page = _Page(hits={"#a", "#b"})
    session = _drive_session(page)
    try:
        assert session.execute({"action": "click", "selector": "#a"})["ok"]
        assert session.execute(
            {"action": "type", "selector": "#b", "text": "hi"})["ok"]
        assert session.execute({"action": "scroll", "dy": 500})["ok"]
        # Opt-out per command + explicit delay = plain Playwright path.
        assert session.execute({"action": "click", "selector": "#a",
                                "humanize": False})["ok"]
        assert session.execute({"action": "type", "selector": "#b",
                                "text": "x", "delay_ms": 5})["ok"]
    finally:
        session.close()
    assert [s[0] for s in seen] == ["click", "type", "scroll"]
    assert ("page_click", "#a") in page.calls
    assert ("type", "#b", "x", 5) in page.calls

    # Same profile -> same first-action seed (one consistent person);
    # different profile -> different seed.
    first_seed = seen[0][2]
    seen.clear()
    session = _drive_session(_Page(hits={"#a"}))
    try:
        session.execute({"action": "click", "selector": "#a"})
    finally:
        session.close()
    assert seen[0][2] != first_seed
    seen.clear()
    session = _drive_session(_Page(hits={"#a"}),
                             persona={"name": "other"})
    try:
        session.execute({"action": "click", "selector": "#a"})
    finally:
        session.close()
    assert seen[0][2] != first_seed


def test_drive_new_actions_and_human_handoff(monkeypatch, tmp_path):
    page = _Page(hits={"#s", "#f", "#h"})
    session = _drive_session(page, persona={"name": "p1",
                                            "humanize": False})
    try:
        assert session.execute({"action": "back"})["ok"]
        assert session.execute({"action": "forward"})["ok"]
        assert session.execute({"action": "hover", "selector": "#h"})["ok"]
        assert session.execute({"action": "select", "selector": "#s",
                                "value": "v1"})["ok"]
        # Lane G: uploads are allowlist-guarded; widen via operator
        # env (the only widening route) for this fixture file.
        upload_file = tmp_path / "a.txt"
        upload_file.write_text("x")
        monkeypatch.setenv("ANTIDETECT_UPLOAD_DIRS", str(tmp_path))
        monkeypatch.setenv("ANTIDETECT_UPLOAD_EXTENSIONS", "txt")
        assert session.execute({"action": "upload", "selector": "#f",
                                "files": [str(upload_file)]})["ok"]
        r = session.execute({"action": "snapshot"})
        assert r["ok"] and r["snapshot"][0]["selector"] == "#go"
        r = session.execute({"action": "tabs"})
        assert r["ok"] and len(r["tabs"]) == 1 and r["tabs"][0]["active"]
        r = session.execute({"action": "tab_new",
                             "url": "https://y.test/"})
        assert r["ok"] and len(r["tabs"]) == 2
        r = session.execute({"action": "tab_select", "index": 0})
        assert r["ok"] and r["tabs"][0]["active"]
        r = session.execute({"action": "tab_close", "index": 1})
        assert r["ok"] and len(r["tabs"]) == 1
        # Human handoff: request -> pending -> operator answer -> status.
        r = session.execute({"action": "request_human",
                             "reason": "captcha"})
        assert r["ok"] and r["status"] == "pending"
        assert session.human_status()["status"] == "pending"
        assert session.answer_human("done") is True
        r = session.execute({"action": "human_status"})
        assert r["status"] == "answered" and r["answer"] == "done"
    finally:
        session.close()


# ---------------------------------------------------------------------------
# #11 v1 endpoints + MCP table sync
# ---------------------------------------------------------------------------

@pytest.fixture()
def v1_client(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from starlette.middleware.base import BaseHTTPMiddleware
    from src import api as api_pkg
    from src.api import v1 as v1mod

    v1mod._stores.clear()
    api_pkg._bearer_store = None

    class FakeManager:
        def list(self):
            return [{"name": "p1", "engine": "camoufox"}]

        def get(self, name):
            if name != "p1":
                raise KeyError(name)
            return {"name": "p1", "engine": "camoufox"}

    app = FastAPI()

    async def _fake_session(request, call_next):
        if not request.headers.get("authorization", "").lower().startswith(
                "bearer "):
            request.state.user = {"username": "admin", "role": "admin"}
        return await call_next(request)

    app.add_middleware(BaseHTTPMiddleware, dispatch=_fake_session)
    api_pkg.mount_api(
        app, lambda: FakeManager(),
        launch_profile=lambda n: "starting",
        stop_profile=lambda n: "stopped",
        profile_status=lambda n: "stopped",
        profile_view=lambda p: {"name": p["name"]},
        browser_launcher=lambda persona: _Launched(
            _Page(hits={"#a"})),
    )
    return TestClient(app, raise_server_exceptions=False)


_key_counter = [0]


def _key(scopes):
    from src.api import v1 as v1mod
    _key_counter[0] += 1
    raw, _ = v1mod.get_key_store().issue(
        "agent-%d" % _key_counter[0], list(scopes))
    return {"Authorization": "Bearer " + raw}


def test_v1_cookie_tools_shaped_and_scoped(v1_client, monkeypatch):
    import src.cookies.manager as cookie_mod
    monkeypatch.setattr(
        cookie_mod, "export_cookies",
        lambda name, fmt="cookie-editor", profile_manager=None:
        "/secret/dir/p1.json")
    captured = {}

    def fake_import(name, path, clear=False, profile_manager=None):
        captured["text"] = open(path).read()
        captured["mode"] = oct(os.stat(path).st_mode)[-3:]
        return {"imported": 2}

    monkeypatch.setattr(cookie_mod, "import_cookies", fake_import)

    drive_headers = _key(("profiles:drive",))
    r = v1_client.post("/api/v1/profiles/p1/cookies/export",
                       headers=drive_headers, json={})
    assert r.status_code == 403  # drive scope cannot exfiltrate cookies

    headers = _key(("profiles:write",))
    r = v1_client.post("/api/v1/profiles/p1/cookies/export",
                       headers=headers, json={"fmt": "netscape"})
    assert r.status_code == 200
    body = r.json()
    assert body["file"] == "p1.json" and "secret" not in json.dumps(body)

    r = v1_client.post(
        "/api/v1/profiles/p1/cookies/import", headers=headers,
        json={"cookies": [{"name": "sid", "value": "SECRET-VALUE",
                           "domain": ".x.test"}]})
    assert r.status_code == 200 and r.json()["imported"] == 2
    assert "SECRET-VALUE" not in r.text  # never echoed
    assert captured["mode"] == "600"


def test_v1_warmup_and_human_endpoints(v1_client):
    from src.api import v1 as v1mod

    class FakeRunner:
        def run(self, name, scenario="youtube", headless=True,
                seed_history=True):
            return {"profile": name, "scenario": scenario,
                    "success": True, "steps_ok": 3, "errors": []}

    v1mod._CTX.warmup_runner_factory = lambda: FakeRunner()
    headers = _key(("profiles:drive",))
    r = v1_client.post("/api/v1/profiles/p1/warmup/run", headers=headers,
                       json={"scenario": "finance"})
    assert r.status_code == 202
    assert _wait_for(lambda: v1_client.get(
        "/api/v1/profiles/p1/warmup/status",
        headers=headers).json()["warmup"] == "done")
    r = v1_client.get("/api/v1/profiles/p1/warmup/status", headers=headers)
    assert r.json()["result"]["success"] is True

    # Human handoff over REST: drive requests, write-scope answers.
    assert v1_client.post("/api/v1/profiles/p1/drive/open",
                          headers=headers).status_code == 200
    try:
        r = v1_client.post("/api/v1/profiles/p1/drive/cmd",
                           headers=headers,
                           json={"action": "request_human",
                                 "reason": "2fa"})
        assert r.status_code == 200 and r.json()["status"] == "pending"
        r = v1_client.post("/api/v1/profiles/p1/drive/human/answer",
                           headers=headers, json={"answer": "ok"})
        assert r.status_code == 403  # agent cannot answer itself
        write_headers = _key(("profiles:write",))
        r = v1_client.post("/api/v1/profiles/p1/drive/human/answer",
                           headers=write_headers, json={"answer": "ok"})
        assert r.status_code == 200
        r = v1_client.get("/api/v1/profiles/p1/drive/human",
                          headers=headers)
        assert r.json()["status"] == "answered"
    finally:
        v1_client.post("/api/v1/profiles/p1/drive/close", headers=headers)


def test_mcp_surfaces_match_tool_table():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "sync_mcp", os.path.join(os.path.dirname(__file__), "..",
                                 "agent", "sync_mcp.py"))
    sync_mcp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sync_mcp)
    table = [row["name"] for row in sync_mcp._tool_table()]
    assert sorted(sync_mcp._registered_tools("src/mcp_host.py")) == sorted(table)
    assert sorted(sync_mcp._registered_tools(
        "agent/mcp_server.py")) == sorted(table)
    assert len(table) == 54  # Lane G: 37 + 17

    from src.mcp_host import build_mcp_server
    tools = asyncio.run(build_mcp_server().list_tools())
    assert sorted(t.name for t in tools) == sorted(table)


# ---------------------------------------------------------------------------
# #25 engine dispatch (health / warmup / RPA) + history seeder
# ---------------------------------------------------------------------------

def test_health_dispatches_on_persona_engine(monkeypatch):
    import src.engines as engines
    from src.health.checker import HealthChecker
    seen = []

    class FakeEngine:
        name = "patchright"

        def binary_present(self):
            return False

        def launch_profile(self, persona, headless=False):
            raise AssertionError("must not launch when binary missing")

    def fake_get_engine(name="camoufox"):
        seen.append(name)
        return FakeEngine()

    monkeypatch.setattr(engines, "get_engine", fake_get_engine)
    checker = HealthChecker()
    persona = {"name": "p", "engine": "patchright"}
    network = checker._run_network_check(persona)
    assert network["status"] == "skipped"
    assert "patchright" in network["reason"]
    detection = checker._run_detection_check(persona)
    assert all(leg["status"] == "skipped" for leg in detection.values())
    assert seen == ["patchright", "patchright"]


def test_warmup_engine_dispatch_and_history_seeder(monkeypatch, tmp_path):
    # E14 once-only seeding marker lives in the profile dir; isolate
    # it so repeat runs don't see a previous run's marker.
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import src.engines as engines
    from src.warmup.runner import WarmupRunner

    class FakeExecutor:
        def execute(self, page, scenario, progress_callback=None):
            return {"total_steps": 1, "results": [{"success": True}]}

    launched_with = []

    class FakeEngine:
        def launch_profile(self, persona, headless=True):
            launched_with.append(persona["engine"])
            return _Launched(_Page())

    monkeypatch.setattr(engines, "get_engine",
                        lambda name="camoufox": FakeEngine())
    seeded = []

    class FakeManager:
        def __init__(self, engine_name):
            self._engine = engine_name

        def get(self, name):
            return {"name": name, "engine": self._engine}

    runner = WarmupRunner(
        profile_manager=FakeManager("camoufox"),
        executor=FakeExecutor(),
        history_seeder=lambda name, seed=None: seeded.append(name) or 12)
    res = runner.run("demo", scenario="finance")
    assert res["history_seeded"] == 12 and seeded == ["demo"]
    assert launched_with == ["camoufox"] and res["engine"] == "camoufox"

    runner = WarmupRunner(
        profile_manager=FakeManager("patchright"),
        executor=FakeExecutor(),
        history_seeder=lambda name, seed=None: seeded.append(name) or 12)
    res = runner.run("demo2", scenario="finance")
    assert res["history_seeded"] == 0
    assert any("skipped" in w for w in res["warnings"])
    assert launched_with[-1] == "patchright"


def test_rpa_manager_dispatches_on_persona_engine(tmp_path, monkeypatch):
    from src.rpa import recipes
    from src.rpa.manager import RPAManager
    import src.engines as engines
    import src.profiles.manager as pm_mod

    db = str(tmp_path / "rpa.db")
    rid = recipes.create_recipe(
        {"name": "demo", "base_url": "https://x.test", "flow": [{"step_id": "s1", "label": "open", "url": "https://x.test"}]}, db)

    class FakePM:
        def __init__(self, *a, **kw):
            pass

        def get(self, name):
            return {"name": name, "engine": "patchright"}

    seen = []

    class FakeEngine:
        def launch_profile(self, persona, headless=True):
            seen.append(persona["engine"])
            return _Launched()

    monkeypatch.setattr(pm_mod, "ProfileManager", FakePM)
    monkeypatch.setattr(engines, "get_engine",
                        lambda name="camoufox": FakeEngine())
    mgr = RPAManager(db_path=db)
    job_id = mgr.run(rid, "p1")
    assert _wait_for(lambda: mgr.job_status(job_id)["status"] == "done")
    assert seen == ["patchright"]


# ---------------------------------------------------------------------------
# #21 synchronizer Patchright (same-engine, per-follower owner threads)
# ---------------------------------------------------------------------------

def test_sync_patchright_same_engine_and_replay():
    from src.sync.manager import SyncManager
    personas = {
        "master": {"name": "master", "engine": "patchright"},
        "fol1": {"name": "fol1", "engine": "patchright"},
        "fox": {"name": "fox", "engine": "camoufox"},
    }
    launched = {}

    def fake_launch(persona, headless=True):
        page = _Page(hits={"#btn"})
        launched[persona["name"]] = _Launched(page)
        return launched[persona["name"]]

    mgr = SyncManager(persona_getter=lambda n: personas[n],
                      launchers={"patchright": fake_launch})
    with pytest.raises(ValueError, match="same-engine"):
        mgr.create("master", ["fox"])

    sid = mgr.create("master", ["fol1"])
    try:
        assert _wait_for(lambda: mgr.status(sid)["master_ready"]
                         and mgr.status(sid)["followers"]["fol1"]["state"]
                         == "ready")
        assert mgr.status(sid)["engine"] == "patchright"
        # Simulate a captured master click through the binding.
        # Capture installs after launch_all (master_ready), so wait
        # for the binding instead of racing the session thread.
        assert _wait_for(
            lambda: launched["master"].browser.binding is not None)
        binding = launched["master"].browser.binding
        # Lane D: binding events must carry the session nonce.
        binding(None, json.dumps(
            {"t": "click", "x": 30, "y": 20, "button": "left",
             "sel": "#btn",
             "n": mgr._sessions[sid]._binding_nonce}))
        fol_page = launched["fol1"].page
        assert _wait_for(lambda: ("mouse_down",) in fol_page.calls)
        mgr.navigate(sid, "https://z.test/")
        assert _wait_for(
            lambda: ("goto", "https://z.test/") in fol_page.calls)
    finally:
        final = mgr.stop(sid)
    assert final["alive"] is False
    assert launched["master"].closed and launched["fol1"].closed
