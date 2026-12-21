"""Deep-audit lane F7 fixes: RPA / warmup / behavior honesty.

Covers C1 (humanize NameError), H1-H8 and the medium/low findings that
are unit-testable offline, plus a real-Chromium local-page proof:
builder create+run, humanize distribution, self-healing repair
promotion for an activity (builder) recipe.
"""

import src._vendor  # noqa: F401  (must be first)

import http.server
import json
import os
import sqlite3
import statistics
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path / "home"))


# ---------------------------------------------------------------------------
# C1 / M1 — humanize primitives
# ---------------------------------------------------------------------------

class _Mouse:
    def __init__(self):
        self.moves = []
        self.downs = 0

    def move(self, x, y):
        self.moves.append((x, y))

    def down(self):
        self.downs += 1

    def up(self):
        pass

    def wheel(self, dx, dy):
        raise RuntimeError("wheel dead")


class _Loc:
    def __init__(self, page, sel):
        self.page, self.sel = page, sel

    @property
    def first(self):
        return self

    def bounding_box(self):
        return {"x": 100, "y": 100, "width": 80, "height": 30}

    def scroll_into_view_if_needed(self, **kw):
        pass

    def click(self, **kw):
        self.page.clicked.append(self.sel)

    def get_attribute(self, name):
        return "password" if "pass" in self.sel else "text"


class _HumanPage:
    viewport_size = {"width": 1280, "height": 800}

    def __init__(self):
        self.mouse = _Mouse()
        self.clicked = []
        self.typed = []
        self.keyboard = SimpleNamespace(
            type=lambda ch: self.typed.append(ch),
            press=lambda k: self.typed.append("<%s>" % k))

    def locator(self, sel):
        return _Loc(self, sel)

    def evaluate(self, *a):
        return True


def test_humanize_never_raises_and_works(monkeypatch):
    from src.behavior import human
    monkeypatch.setattr(time, "sleep", lambda s: None)
    page = _HumanPage()
    assert human.human_click(page, "#go", seed=1) is True
    assert page.mouse.downs == 1 and len(page.mouse.moves) > 12
    assert human.ghost_click(page, "#go", seed=1) is True
    assert human.human_type(page, "#name", "hello", seed=1) is True
    assert "".join(c for c in page.typed if len(c) == 1) != ""

    class Bad:
        def locator(self, sel):
            raise RuntimeError("nope")

    assert human.human_click(Bad(), "#x") is False
    assert human.human_type(Bad(), "#x", "hi") is False
    assert human.ghost_click(Bad(), "#x") is False
    assert human.human_scroll(Bad()) is False


def test_typing_cadence_distribution():
    from src.behavior import human
    rng = human.new_rng(7)
    vals = [human._typing_interval(rng, 200.0) for _ in range(20000)]
    mean_ms = statistics.mean(vals) * 1000
    # 60 wpm target = 200ms mean (old uniform-from-zero averaged ~100ms).
    assert 185 < mean_ms < 215
    assert sorted(vals)[1000] * 1000 > 60  # p5 not near-zero


def test_no_typos_in_password_field(monkeypatch):
    from src.behavior import human
    monkeypatch.setattr(time, "sleep", lambda s: None)
    for seed in range(30):
        page = _HumanPage()
        assert human.human_type(page, "#password", "secret123",
                                seed=seed) is True
        assert "<Backspace>" not in page.typed


# ---------------------------------------------------------------------------
# H1/H2 — legacy step honesty
# ---------------------------------------------------------------------------

class _FailLoc(_Loc):
    def wait_for(self, **kw):
        raise RuntimeError("missing")

    def count(self):
        return 0


class _StepPage:
    frames = []
    main_frame = None
    url = "https://example.test/"

    def __init__(self, hits=()):
        self.hits = set(hits)
        self.clicked = []
        self.filled = {}

    def locator(self, sel):
        page = self

        class Loc(_Loc):
            def count(self):
                return 1 if sel in page.hits else 0

            def wait_for(self, **kw):
                if sel not in page.hits:
                    raise RuntimeError("missing " + sel)

            def click(self, **kw):
                if sel not in page.hits:
                    raise RuntimeError("missing " + sel)
                page.clicked.append(sel)

            def fill(self, value, **kw):
                if sel not in page.hits:
                    raise RuntimeError("missing " + sel)
                page.filled[sel] = value

            def select_option(self, **kw):
                raise RuntimeError("no such option")

            def inner_text(self, **kw):
                return "err text"

            def is_visible(self):
                return sel in page.hits

        return Loc(self, sel)

    def goto(self, url, **kw):
        self.url = url
        return SimpleNamespace(status=200)

    def wait_for_load_state(self, *a, **kw):
        pass

    def wait_for_url(self, *a, **kw):
        pass

    def wait_for_selector(self, sel, **kw):
        if sel not in self.hits:
            raise RuntimeError(sel)


def test_legacy_field_failure_fails_step():
    from src.rpa import engine
    page = _StepPage(hits={"#go"})
    ok, _ = engine.execute_step(page, {
        "step_id": "s1", "label": "S", "url": "",
        "field_mappings": [{"selector": "#missing",
                            "field_type": "text", "source": "literal",
                            "literal_value": "x"}],
        "submit_selector": "#go",
    }, {}, {}, "f7-h1")
    assert ok is False
    assert page.clicked == []  # never submitted a half-filled form


def test_unknown_step_type_and_on_error_fail():
    from src.rpa import engine
    page = _StepPage()
    ok, _ = engine.execute_step(page, {"type": "clik", "selector": "#x"},
                                {}, {}, "f7-h2")
    assert ok is False
    ok, _ = engine.execute_step(page, {
        "step_id": "s", "label": "S", "url": "https://example.test/",
        "field_mappings": [], "on_error": "bogus",
        "error_selector": "#err"}, {}, {}, "f7-h2")
    assert ok is False


def test_select_failure_and_empty_file_upload_fail():
    from src.rpa import engine
    page = _StepPage(hits={"#sel", "#file"})
    with pytest.raises(engine.FieldError):
        engine.fill_field(page, {
            "selector": "#sel", "field_type": "select",
            "source": "literal", "literal_value": "nope"}, {}, {})
    with pytest.raises(engine.FieldError):
        engine.fill_field(page, {
            "selector": "#file", "field_type": "file_upload",
            "source": "literal", "literal_value": ""}, {}, {})


def test_login_failure_raises():
    from src.rpa import engine
    page = _StepPage(hits=set())
    with pytest.raises(Exception):
        engine.execute_login_steps(page, [{
            "url": "https://example.test/login",
            "fields": [{"selector": "#u", "field_type": "text",
                        "source": "literal", "literal_value": "bob"}],
            "submit_selector": "#go"}], {}, "f7-login")


def test_recipe_validation_rejects_bogus(tmp_path):
    from src.rpa import recipes
    db = str(tmp_path / "r.db")
    bad = [
        {"name": "", "base_url": "https://x",
         "flow": [{"step_id": "s", "label": "l", "url": "https://x"}]},
        {"name": "a", "base_url": "https://x",
         "flow": [{"step_id": "s", "label": "l", "type": "clik",
                   "selector": "#x"}]},
        {"name": "a", "base_url": "https://x",
         "flow": [{"step_id": "s", "label": "l", "url": "https://x",
                   "on_error": "bogus"}]},
        {"name": "a", "base_url": "https://x",
         "flow": [{"step_id": "s", "label": "l", "url": "https://x",
                   "bogus_key": 1}]},
        {"name": "a", "base_url": "https://x",
         "delay": {"action_timeout_ms": 0},
         "flow": [{"step_id": "s", "label": "l", "url": "https://x"}]},
        {"name": "a", "steps": [{"type": "fill", "selector": "#q"}]},
        {"name": "a", "steps": [{"type": "evaluate"}]},
        {"name": "a", "steps": [{"type": "press"}]},
        {"name": "a", "steps": [{"type": "goto", "url": "https://x"}],
         "flow": []},
    ]
    for recipe in bad:
        with pytest.raises(Exception):
            recipes.create_recipe(recipe, db)
    rid = recipes.create_recipe(
        {"name": "ok", "steps": [
            {"type": "goto", "url": "https://x"},
            {"type": "fill", "selector": "#q", "value": ""}]}, db)
    assert recipes.get_recipe(rid, db)["flow"][1]["value"] == ""
    with pytest.raises(ValueError):
        recipes.create_recipe(
            {"name": "OK", "steps": [{"type": "goto",
                                      "url": "https://y"}]}, db)


# ---------------------------------------------------------------------------
# H3 — self-healing promotion for activity recipes
# ---------------------------------------------------------------------------

def test_activity_repair_promotion(tmp_path):
    from src.rpa import engine, recipes
    from src.rpa.self_healing import DbRecipeVersionStore
    db = str(tmp_path / "rpa.db")
    rid = recipes.create_recipe({
        "name": "builder", "steps": [
            {"type": "goto", "url": "https://x.test"},
            {"type": "fill", "selector": "#username", "value": "bob",
             "heal_hints": {"role": "textbox", "name": "Username"},
             "promote_repairs": True}]}, db)
    page = _StepPage(hits={"role=textbox[name='Username']"})
    page.get_by_role = lambda role, name=None: page.locator(
        "role=%s[name=%r]" % (role, name))
    engine.reset_job_state("f7-heal")
    step = recipes.get_recipe(rid, db)["flow"][1]
    ok, _ = engine.execute_step(page, step, {}, {}, "f7-heal")
    assert ok, engine.get_logs("f7-heal")
    patches = engine.get_repair_patches("f7-heal")
    assert len(patches) == 1 and patches[0]["target"] == "activity"
    updated = DbRecipeVersionStore(db).promote_patch(rid, patches[0])
    assert updated["flow"][1]["selector"] == \
        "role=textbox[name='Username']"
    assert updated["flow"][1]["fallbacks"][0] == "#username"


# ---------------------------------------------------------------------------
# H4 — pending payload contract, no image persistence/logging
# ---------------------------------------------------------------------------

def test_pending_payload_and_no_image_persistence(tmp_path):
    from src.rpa import engine
    from src.rpa.job_store import JobStore
    store = JobStore(str(tmp_path / "j.db"))
    store.create("j1")
    engine.reset_job_state("j1")
    engine.register_job_store("j1", store)
    engine.set_pending_action("j1", {
        "type": "captcha", "question": "Solve it",
        "input_type": "text", "options": [],
        "image_b64": "QUJD", "image_mime": "image/png"})
    live = engine.get_pending_action("j1")
    assert live["image_b64"] == "QUJD" and live["question"]
    stored = store.get("j1")["pending_action"]
    assert "image_b64" not in stored
    assert stored["question"] == "Solve it"
    # Empty answer is an answer.
    assert engine.answer_action("j1", "") is True
    assert engine._wait_for_answer("j1", 0.1) == ""
    engine.reset_job_state("j1")


# ---------------------------------------------------------------------------
# H7 — manager / job store / resume
# ---------------------------------------------------------------------------

def test_second_manager_does_not_interrupt_live(tmp_path):
    from src.rpa.job_store import JobStore
    from src.rpa.manager import RPAManager
    db = str(tmp_path / "m.db")
    store = JobStore(db)
    store.create("live1")
    store.set_status("live1", "running")
    RPAManager._live_job_ids.add("live1")
    try:
        RPAManager(db_path=db)
        RPAManager(db_path=db)
        assert store.get("live1")["status"] == "running"
    finally:
        RPAManager._live_job_ids.discard("live1")


def test_resume_preserves_summary_and_merges(tmp_path):
    from src.rpa import engine
    from src.rpa.job_store import JobStore
    db = str(tmp_path / "j.db")
    store = JobStore(db)
    store.create("job1", start_row=1)
    store.set_summary("job1", {"success": 1, "failed": 1,
                               "failed_ids": [1]})
    store.set_progress("job1", 2, total_rows=2)
    # Re-arm for resume: summary/total survive.
    store.create("job1", start_row=2)
    rec = store.get("job1")
    assert rec["summary"]["success"] == 1 and rec["total_rows"] == 2
    assert rec["ended_at"] is None

    data = tmp_path / "rows.csv"
    data.write_text("id\n1\n2\n")
    page = _StepPage(hits={"#go"})
    recipe = {"name": "r", "base_url": "https://x.test",
              "delay": {"between_records_ms": 0, "between_steps_ms": 0},
              "flow": [{"step_id": "s", "label": "S", "url": "",
                        "submit_selector": "#go"}]}
    engine.run_job("job1", recipe, str(data), start_row=2, page=page,
                   job_store=store)
    summary = engine.get_summary("job1")
    # Lane D: prior success was row 2 itself (row 1 failed), so
    # rerunning row 2 must not double-count it: 1 success / 1
    # failed over the 2 distinct rows (was 2/1 under aggregate
    # carry-over).
    assert summary["success"] == 1 and summary["failed"] == 1
    assert summary["failed_ids"] == [1]


def test_failed_row_is_resume_point(tmp_path):
    from src.rpa import engine
    from src.rpa.job_store import JobStore
    store = JobStore(str(tmp_path / "j.db"))
    store.create("job2")
    data = tmp_path / "rows.csv"
    data.write_text("name\nbad\ngood\n")
    page = _StepPage(hits={"#name", "#go"})

    orig_fill = engine.fill_field

    def fill(page_, cfg, row, delay, job_id=None, **kw):
        if row.get("name") == "bad":
            raise engine.FieldError("bad row")
        return orig_fill(page_, cfg, row, delay, job_id, **kw)

    engine.fill_field = fill
    try:
        recipe = {"name": "r", "base_url": "https://x.test",
                  "delay": {"between_records_ms": 0,
                            "between_steps_ms": 0,
                            "between_fields_ms": 0},
                  "flow": [{"step_id": "s", "label": "S", "url": "",
                            "field_mappings": [{
                                "selector": "#name", "field_type": "text",
                                "source": "csv_column",
                                "csv_column": "name"}],
                            "submit_selector": "#go"}]}
        engine.run_job("job2", recipe, str(data), page=page,
                       job_store=store)
    finally:
        engine.fill_field = orig_fill
    assert engine.get_summary("job2")["failed_ids"] == [1]
    assert store.get("job2")["resume_row"] == 1


def test_empty_batch_is_error(tmp_path):
    from src.rpa import engine
    data = tmp_path / "empty.csv"
    data.write_text("id\n")
    engine.run_job("job-empty", {"flow": [{"step_id": "s", "label": "S",
                                           "url": "https://x"}]},
                   str(data), page=_StepPage())
    assert engine.get_status("job-empty") == "error"
    assert engine.get_summary("job-empty")["empty"] is True


def test_stop_finished_job_not_live(tmp_path, monkeypatch):
    from src.rpa import recipes
    from src.rpa.manager import RPAManager
    import src.profiles.manager as pm_mod

    class FakePM:
        def __init__(self, *a, **kw):
            pass

        def get(self, name):
            return {"name": name, "engine": "camoufox"}

    monkeypatch.setattr(pm_mod, "ProfileManager", FakePM)
    db = str(tmp_path / "m.db")
    mgr = RPAManager(db_path=db)
    mgr._jobs["done1"] = {"job_id": "done1", "status": "done"}
    verdict = mgr.stop_job("done1")
    assert verdict["live"] is False and verdict["status"] == "done"
    # Unknown profile refused synchronously.
    rid = recipes.create_recipe(
        {"name": "r", "steps": [{"type": "goto", "url": "https://x"}]},
        db)

    class NoPM(FakePM):
        def get(self, name):
            raise KeyError(name)

    monkeypatch.setattr(pm_mod, "ProfileManager", NoPM)
    with pytest.raises(KeyError):
        mgr.run(rid, "ghost")


# ---------------------------------------------------------------------------
# H8 — file_upload bounds
# ---------------------------------------------------------------------------

def _serve(files):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body, disposition = files.get(
                self.path, (b"not found", None))
            self.send_response(200 if self.path in files else 404)
            if disposition:
                self.send_header("Content-Disposition", disposition)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_file_upload_bounded_and_confined(tmp_path, monkeypatch):
    from src.rpa import engine
    monkeypatch.setattr(engine, "TEMP_ATTACHMENTS_DIR", tmp_path)
    server = _serve({
        "/big": (b"x" * 5000, 'attachment; filename="../../evil.txt"'),
        "/small": (b"hello", 'attachment; filename="../note.txt"'),
    })
    port = server.server_address[1]
    page = _StepPage(hits={"#file"})
    page.locator("#file").set_input_files = lambda path, **kw: None
    # Make set_input_files record on the fake locator class instance:
    orig_locator = page.locator

    def locator(sel):
        loc = orig_locator(sel)
        loc.set_input_files = lambda path, **kw: page.filled.update(
            {sel: path})
        return loc

    page.locator = locator
    try:
        # SSRF: loopback refused without explicit opt-in.
        with pytest.raises(engine.FieldError):
            engine.fill_field(page, {
                "selector": "#file", "field_type": "file_upload",
                "source": "literal",
                "literal_value": "http://127.0.0.1:%d/small" % port,
                "file_source": "external_url"}, {}, {})
        # Size cap enforced during download.
        with pytest.raises(engine.FieldError):
            engine.fill_field(page, {
                "selector": "#file", "field_type": "file_upload",
                "source": "literal",
                "literal_value": "http://127.0.0.1:%d/big" % port,
                "file_source": "external_url",
                "allow_private_url": True, "file_max_mb": 0.001}, {}, {})
        # Traversal filename confined to the temp dir.
        engine.fill_field(page, {
            "selector": "#file", "field_type": "file_upload",
            "source": "literal",
            "literal_value": "http://127.0.0.1:%d/small" % port,
            "file_source": "external_url",
            "allow_private_url": True}, {}, {})
        uploaded = Path(page.filled["#file"])
        assert uploaded.parent == tmp_path
        assert "note.txt" in uploaded.name
        assert not (tmp_path.parent / "note.txt").exists()
    finally:
        server.shutdown()


# ---------------------------------------------------------------------------
# H5/H6 — warmup honesty + history
# ---------------------------------------------------------------------------

class _WarmPage:
    def __init__(self, goto_status=200, eval_result=""):
        self.gotos = []
        self.eval_result = eval_result
        self.goto_status = goto_status
        self.mouse = SimpleNamespace(
            wheel=lambda dx, dy: (_ for _ in ()).throw(
                RuntimeError("dead wheel")))

    def goto(self, url, **kw):
        self.gotos.append(url)
        return SimpleNamespace(status=self.goto_status)

    def evaluate(self, expr, *args):
        if callable(self.eval_result):
            return self.eval_result(expr)
        return self.eval_result


def test_warmup_steps_honest(monkeypatch):
    from src.warmup.engine import ScenarioExecutor, ScenarioStep, \
        WarmupScenario
    monkeypatch.setattr(time, "sleep", lambda s: None)
    ex = ScenarioExecutor(seed=1)
    # 404 navigation fails.
    assert ex.execute_step(_WarmPage(goto_status=404),
                           ScenarioStep("open_url",
                                        {"url": "http://x/"})) is False
    # Dead wheel scroll fails.
    assert ex.execute_step(_WarmPage(),
                           ScenarioStep("human_scroll",
                                        {"duration_sec": 1})) is False
    # Watch with no video fails; page=None fails.
    assert ex.execute_step(_WarmPage(eval_result=""),
                           ScenarioStep("watch_youtube",
                                        {"watch_seconds": 1})) is False
    assert ex.execute_step(None, ScenarioStep(
        "watch_youtube", {"watch_seconds": 1,
                          "url": "http://x/v"})) is False
    # Cookie dialog present but unmatched fails; absent passes.
    assert ex.execute_step(_WarmPage(eval_result="dialog-present"),
                           ScenarioStep("accept_cookie_dialog",
                                        {})) is False
    assert ex.execute_step(_WarmPage(eval_result=""),
                           ScenarioStep("accept_cookie_dialog",
                                        {})) is True
    # Missing url/query and template without {q} fail.
    assert ex.execute_step(_WarmPage(),
                           ScenarioStep("open_url", {})) is False
    assert ex.execute_step(_WarmPage(),
                           ScenarioStep("google_search", {})) is False
    assert ex.execute_step(_WarmPage(), ScenarioStep(
        "google_search", {"query": "x",
                          "search_url_template": "http://x/"})) is False
    # Empty scenario is not success; completed counts successes only.
    out = ex.execute(_WarmPage(), WarmupScenario(steps=[]))
    assert out["success"] is False and out["completed_steps"] == 0
    out = ex.execute(_WarmPage(), WarmupScenario(steps=[
        ScenarioStep("dwell", {"min_sec": 0.5, "max_sec": 0.5}),
        ScenarioStep("nope", {})]))
    assert out["success"] is False and out["completed_steps"] == 1
    # Malformed step dict rejected.
    with pytest.raises(ValueError):
        ScenarioStep.from_dict({"params": {}})
    with pytest.raises(ValueError):
        ScenarioStep.from_dict({"action": "open_url", "params": []})


def test_watch_youtube_plays_video(monkeypatch):
    from src.warmup.engine import ScenarioExecutor, ScenarioStep
    monkeypatch.setattr(time, "sleep", lambda s: None)
    state = {"t": 0.0}

    def evaluate(expr):
        if "a[href" in expr:
            return ""
        state["t"] += 2.0
        return {"ok": True, "paused": False, "ended": False,
                "currentTime": state["t"], "readyState": 4}

    page = _WarmPage(eval_result=evaluate)
    ex = ScenarioExecutor(seed=3)
    assert ex.execute_step(page, ScenarioStep(
        "watch_youtube", {"watch_seconds": 2,
                          "url": "http://x/watch"})) is True


def test_history_no_future_visits(tmp_path):
    from src.warmup.history import seed_firefox_history
    for seed in range(10):
        target = tmp_path / ("p%d" % seed)
        n = seed_firefox_history(target, entries_count=30, seed=seed)
        assert n == 30
        conn = sqlite3.connect(str(target / "places.sqlite"))
        try:
            now_us = time.time() * 1_000_000
            assert conn.execute(
                "SELECT MAX(visit_date) FROM moz_historyvisits"
            ).fetchone()[0] < now_us
            assert conn.execute(
                "SELECT COUNT(*) FROM moz_places p WHERE "
                "p.last_visit_date < (SELECT MAX(visit_date) FROM "
                "moz_historyvisits v WHERE v.place_id = p.id)"
            ).fetchone()[0] == 0
            assert conn.execute(
                "SELECT COUNT(*) FROM moz_origins").fetchone()[0] > 0
            assert conn.execute(
                "SELECT COUNT(*) FROM moz_places WHERE origin_id "
                "IS NULL").fetchone()[0] == 0
        finally:
            conn.close()


def test_warmup_runner_lock_refusal(tmp_path, monkeypatch):
    from src.profiles.locks import acquire_profile_lock
    from src.warmup.runner import WarmupRunner
    monkeypatch.setattr(time, "sleep", lambda s: None)
    held = acquire_profile_lock("locked-p", owner="gui")
    launched = []
    try:
        runner = WarmupRunner(
            profile_manager=SimpleNamespace(
                get=lambda name: {"name": name, "engine": "camoufox"}),
            launch_function=lambda persona, headless=True:
                launched.append(persona))
        result = runner.run("locked-p", scenario="finance",
                            seed_history=False)
        assert result["success"] is False
        assert launched == []
        assert any("already in use" in e for e in result["errors"])
    finally:
        held.release()


# ---------------------------------------------------------------------------
# Inspector honesty
# ---------------------------------------------------------------------------

def test_inspector_no_values_and_coverage():
    from src.rpa.inspector import inspect_page

    class Page:
        url = "https://x.test/"
        frames = []
        main_frame = None

        def evaluate(self, js):
            return {
                "inputs": [{"type": "password", "name": "pw",
                            "id": "pw", "selector": "#pw",
                            "visible": True, "value_present": True}],
                "selects": [], "textareas": [],
                "buttons": [{"text": "Go", "selector": "#go",
                             "visible": True}],
                "links": [{"text": "Home", "href": "/",
                           "selector": "a", "visible": True}],
                "editables": [{"selector": "#ed", "visible": True}],
            }

    result = inspect_page(Page())
    assert result["inputs"][0]["value_present"] is True
    assert "value" not in result["inputs"][0]
    assert result["links"] and result["editables"]


# ---------------------------------------------------------------------------
# Real Chromium local-page proof
# ---------------------------------------------------------------------------

_PAGE = """<!doctype html><title>t</title>
<label>Username <input id="user2" name="username"></label>
<input id="q">
<button id="go" onclick="document.getElementById('out').textContent=
  'clicked:'+document.getElementById('q').value">Go</button>
<div id="out"></div>
"""


@pytest.fixture(scope="module")
def local_server():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = _PAGE.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d/" % server.server_address[1]
    server.shutdown()


@pytest.fixture(scope="module")
def chromium_page():
    try:
        from playwright.sync_api import sync_playwright
        pw = sync_playwright().start()
        try:
            browser = pw.chromium.launch(headless=True)
        except Exception:
            import glob
            candidates = sorted(glob.glob(os.path.expanduser(
                "~/.cache/ms-playwright/chromium-*/chrome-linux64/chrome")))
            if not candidates:
                raise
            browser = pw.chromium.launch(
                headless=True, executable_path=candidates[-1])
    except Exception as exc:
        pytest.skip("chromium unavailable: %s" % exc)
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    yield page
    browser.close()
    pw.stop()


def test_builder_create_and_run_local_page(local_server, chromium_page,
                                           tmp_path):
    from src.rpa import engine, recipes
    db = str(tmp_path / "rpa.db")
    rid = recipes.create_recipe({
        "name": "builder-proof", "steps": [
            {"type": "goto", "url": local_server},
            {"type": "fill", "selector": "#q", "value": "hello"},
            {"type": "click", "selector": "#go"},
            {"type": "get_text", "selector": "#out"}]}, db)
    recipe = recipes.get_recipe(rid, db)
    recipe["delay"] = {"between_records_ms": 0, "between_steps_ms": 0,
                       "between_fields_ms": 0}
    engine.run_job("f7-proof", recipe, page=chromium_page)
    assert engine.get_status("f7-proof") == "done", \
        engine.get_logs("f7-proof")
    summary = engine.get_summary("f7-proof")
    assert summary["success"] == 1
    assert summary["outputs"][0]["value"] == "clicked:hello"


def test_humanize_and_healing_on_local_page(local_server, chromium_page,
                                            tmp_path):
    from src.behavior.human import ghost_click, human_type
    from src.rpa import engine, recipes
    from src.rpa.self_healing import DbRecipeVersionStore
    chromium_page.goto(local_server)
    assert human_type(chromium_page, "#q", "hi there", seed=5) is True
    assert chromium_page.locator("#q").input_value() == "hi there"
    assert ghost_click(chromium_page, "#go", seed=5) is True
    assert chromium_page.locator("#out").inner_text() == \
        "clicked:hi there"

    # Self-healing repair on a renamed field + promotion (activity).
    db = str(tmp_path / "rpa.db")
    rid = recipes.create_recipe({
        "name": "heal-proof", "steps": [
            {"type": "goto", "url": local_server},
            {"type": "fill", "selector": "#username", "value": "bob",
             "heal_hints": {"role": "textbox", "name": "Username"},
             "promote_repairs": True}]}, db)
    recipe = recipes.get_recipe(rid, db)
    recipe["delay"] = {"between_records_ms": 0, "between_steps_ms": 0,
                       "between_fields_ms": 0}
    engine.run_job("f7-heal-proof", recipe, page=chromium_page)
    assert engine.get_status("f7-heal-proof") == "done", \
        engine.get_logs("f7-heal-proof")
    assert chromium_page.locator("#user2").input_value() == "bob"
    patches = engine.get_repair_patches("f7-heal-proof")
    assert patches
    updated = DbRecipeVersionStore(db).promote_patch(rid, patches[0])
    assert updated["flow"][1]["selector"] != "#username"
    assert updated["flow"][1]["fallbacks"][0] == "#username"
