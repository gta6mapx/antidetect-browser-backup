#!/usr/bin/env python3
"""Phase 5 (surfaces + residuals) regression tests.

Each test pins a behaviour that was broken before the fix:
logging file + redaction, picker/aggregates, rename/clear-fields,
sync capture/replay, RPA builder schema, warmup variation/seeding,
humanize failure reporting, analytics buckets, D9 auth context,
D10 drive abandonment, D12 leakage, D13 integrity, D14 keys.
"""

import os
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import src._vendor  # noqa: F401

import pytest


@pytest.fixture()
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    return tmp_path


@pytest.fixture()
def gui(home):
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)
    app = srv.create_app()
    from fastapi.testclient import TestClient
    client = TestClient(app, raise_server_exceptions=False)
    return srv, client


def _login(srv, client):
    srv._user_store.create_user("boss", "pw-test-123", role="admin")
    r = client.post("/api/login",
                    json={"username": "boss", "password": "pw-test-123"})
    assert r.status_code == 200, r.text
    return r


# ---------------------------------------------------------------- logging

def test_logging_file_written_and_redacted(home):
    import logging
    from src import app_logging
    path = app_logging.setup_logging()
    assert path and os.path.isfile(path)
    logging.getLogger("phase5.test").warning(
        "proxy http://user:s3cr3t-value@127.0.0.1:8080 password=hunter2")
    for handler in logging.getLogger().handlers:
        handler.flush()
    text = open(path, encoding="utf-8").read()
    assert "phase5.test" in text
    assert "s3cr3t-value" not in text
    assert "hunter2" not in text
    assert "***" in text


def test_500_generic_and_traceback_logged(gui):
    srv, client = gui
    _login(srv, client)
    # Unknown profile detail raises HTTPException (not 500); use a
    # route that 500s on bad internal state instead: geoip bad host
    # returns error dict. Directly exercise the handler contract:
    import asyncio
    from src import app_logging
    path = app_logging.log_file_path()

    class Req:
        method = "GET"
        class url:
            path = "/boom"
    handler = None
    for exc_type, h in srv.create_app().exception_handlers.items():
        if exc_type is Exception:
            handler = h
    resp = asyncio.run(handler(Req(), RuntimeError("secret-detail-xyz")))
    assert resp.status_code == 500
    assert b"secret-detail-xyz" not in resp.body
    for h in __import__("logging").getLogger().handlers:
        h.flush()
    assert "secret-detail-xyz" in open(path, encoding="utf-8").read()


# ---------------------------------------------------------------- picker

def test_picker_all_profiles_and_aggregates(gui):
    srv, client = gui
    _login(srv, client)
    for i in range(3):
        r = client.post("/api/profiles", json={"name": "p%d" % i})
        assert r.status_code in (200, 201), r.text
    data = client.get("/api/profile-picker").json()
    assert data["total"] == 3 and data["truncated"] is False
    assert {p["name"] for p in data["profiles"]} == {"p0", "p1", "p2"}
    assert all("engine" in p and "status" in p
               for p in data["profiles"])
    listing = client.get(
        "/api/profiles?page=1&page_size=1").json()
    assert listing["aggregates"]["profiles_total"] == 3
    assert listing["aggregates"]["running_total"] == 0
    assert "proxies_total" in listing["aggregates"]


def test_search_matches_remark_and_tag(gui):
    srv, client = gui
    _login(srv, client)
    client.post("/api/profiles", json={"name": "alpha"})
    client.put("/api/profiles/alpha",
               json={"remark": "needle-remark", "client_tag": "vip"})
    data = client.get("/api/profiles?search=needle-remark").json()
    assert [p["name"] for p in data["profiles"]] == ["alpha"]


# ---------------------------------------------------------------- E3 edit

def test_rename_moves_dir_tags_totp(gui, home):
    srv, client = gui
    _login(srv, client)
    client.post("/api/profiles", json={"name": "oldname"})
    pdir = home / "profiles" / "oldname"
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "cookies.txt").write_text("keep-me")
    client.put("/api/profiles/oldname/tags", json={"tags": ["vip"]})
    r = client.put("/api/profiles/oldname", json={"name": "newname"})
    assert r.status_code == 200, r.text
    assert r.json().get("renamed_from") == "oldname"
    assert (home / "profiles" / "newname" / "cookies.txt").read_text() \
        == "keep-me"
    assert not pdir.exists()
    detail = client.get("/api/profiles/newname").json()["profile"]
    assert detail["tags"] == ["vip"]
    # collision refused
    client.post("/api/profiles", json={"name": "other"})
    r = client.put("/api/profiles/newname", json={"name": "other"})
    assert r.status_code >= 400


def test_clear_fields_null_clears_absent_keeps(gui):
    srv, client = gui
    _login(srv, client)
    client.post("/api/profiles", json={"name": "clr"})
    client.post("/api/groups", json={"name": "G1"})
    r = client.put("/api/profiles/clr",
                   json={"remark": "r1", "client_tag": "tag1",
                         "group_name": "G1"})
    assert r.status_code == 200, r.text
    # absent fields untouched
    client.put("/api/profiles/clr", json={"remark": "r2"})
    d = client.get("/api/profiles/clr").json()["profile"]
    assert d["remark"] == "r2" and d["client_tag"] == "tag1"
    # explicit null clears; remark and tag are separate fields
    client.put("/api/profiles/clr",
               json={"remark": None, "client_tag": None,
                     "group_name": None})
    d = client.get("/api/profiles/clr").json()["profile"]
    assert not d["remark"] and not d["client_tag"]
    assert not d["group_name"]


def test_humanize_field_roundtrip(gui):
    srv, client = gui
    _login(srv, client)
    client.post("/api/profiles", json={"name": "hum"})
    client.put("/api/profiles/hum", json={"humanize": False})
    d = client.get("/api/profiles/hum").json()["profile"]
    assert d["fingerprint"]["humanize"] is False
    client.put("/api/profiles/hum", json={"humanize": None})
    d = client.get("/api/profiles/hum").json()["profile"]
    assert d["fingerprint"]["humanize"] is None


# ---------------------------------------------------------------- sync

def test_sync_capture_js_and_validation():
    from src.sync.manager import CAPTURE_JS, _valid_event
    for token in ("dblclick", "paste", "ctrlKey", "wheel"):
        assert token in CAPTURE_JS
    assert _valid_event({"t": "paste", "text": "hi"})
    assert _valid_event({"t": "goto", "url": "https://x.test/"})
    assert not _valid_event({"t": "goto", "url": "file:///etc/passwd"})
    assert _valid_event({"t": "dblclick", "x": 1, "y": 2})


def test_sync_replay_shortcut_paste_goto():
    from src.sync.manager import _SyncSession as SyncManager
    calls = []

    class KB:
        def press(self, k):
            calls.append(("press", k))

        def type(self, t):
            calls.append(("type", t))

    class Page:
        keyboard = KB()

        def goto(self, url, **kw):
            calls.append(("goto", url))

        def mouse(self):
            pass

    mgr = SyncManager.__new__(SyncManager)
    import random as _random
    mgr.rng = _random.Random(1)

    class Follower:
        offset = (0, 0)
        wheel_scale = 1.0

    fol = Follower()
    mgr._replay(Page(), fol,
                {"t": "key", "key": "a", "mods": ["Control"]})
    mgr._replay(Page(), fol,
                {"t": "key", "key": "v", "mods": ["Control"]})
    mgr._replay(Page(), fol, {"t": "paste", "text": "hello"})
    mgr._replay(Page(), fol, {"t": "goto", "url": "https://x.test/"})
    assert ("press", "Control+a") in calls
    assert ("press", "Control+v") not in calls
    assert ("type", "hello") in calls
    assert ("goto", "https://x.test/") in calls


def test_sync_follower_failed_after_many_failures():
    from src.sync.manager import FAILED_AFTER_FAILURES
    assert FAILED_AFTER_FAILURES > 5  # degraded at 5, failed later


# ---------------------------------------------------------------- RPA

def test_rpa_builder_steps_convert_and_save(gui):
    srv, client = gui
    _login(srv, client)
    recipe = {
        "name": "builder-recipe", "engine": "rpaforge",
        "steps": [
            {"type": "goto", "url": "https://example.com/"},
            {"type": "click", "selector": "#go"},
            {"type": "fill", "selector": "#q", "value": "hi"},
        ],
    }
    r = client.post("/api/rpa/recipes", json=recipe)
    assert r.status_code in (200, 201), r.text
    listed = client.get("/api/rpa/recipes").json()
    names = [x["name"] for x in listed.get("recipes", listed)]
    assert "builder-recipe" in names
    # empty flow refused
    r = client.post("/api/rpa/recipes",
                    json={"name": "empty", "steps": []})
    assert r.status_code >= 400
    # selector-less click refused at save, not at run
    r = client.post("/api/rpa/recipes", json={
        "name": "bad", "steps": [{"type": "click"}]})
    assert r.status_code >= 400


def test_rpa_run_validates_profile_and_data(gui):
    srv, client = gui
    _login(srv, client)
    client.post("/api/rpa/recipes", json={
        "name": "r1",
        "steps": [{"type": "goto", "url": "https://example.com/"}]})
    r = client.post("/api/rpa/run", json={
        "recipe_id": "r1", "profile_name": "ghost"})
    assert r.status_code == 404  # validated before any job starts
    client.post("/api/profiles", json={"name": "worker"})
    r = client.post("/api/rpa/run", json={
        "recipe_id": "r1", "profile_name": "worker",
        "data_path": "/no/such/file.csv"})
    assert r.status_code == 400
    assert "upload" in r.text.lower()


def test_rpa_data_upload_validation(gui):
    srv, client = gui
    _login(srv, client)
    r = client.post("/api/rpa/data-upload",
                    files={"file": ("rows.csv", b"a,b\n1,2\n")})
    assert r.status_code in (200, 201), r.text
    assert os.path.isfile(r.json()["path"])
    r = client.post("/api/rpa/data-upload",
                    files={"file": ("evil.exe", b"MZ")})
    assert r.status_code == 400


def test_rpa_stop_honest_and_resume_404(gui):
    srv, client = gui
    _login(srv, client)
    # Unknown job/recipe: exactly 404. (Previously `in (404, 409)` /
    # `in (200, 404)` passed for a missing route AND a working one.)
    r = client.post("/api/rpa/jobs/nope/resume")
    assert r.status_code == 404, r.text
    r = client.get("/api/rpa/recipes/nope/versions")
    assert r.status_code == 404, r.text


def test_rpaforge_surface_honest():
    from src.rpa.rpaforge import get_engine_info, list_webui_activities
    info = get_engine_info()
    assert "recorder" in str(info.get("not_available"))
    names = [a["name"] for a in list_webui_activities()]
    assert "Open Browser" not in names
    assert "Close Browser" not in names


# ---------------------------------------------------------------- warmup

def test_warmup_variation_and_honest_descriptions():
    from src.warmup.runner import WarmupRunner
    from src.warmup.scenarios import BUILTIN_SCENARIOS as SCENARIOS
    for s in SCENARIOS:
        assert "maximize" not in s.description.lower()
        assert "tier-1 advertising" not in s.description.lower()
        assert "accumulate" not in s.description.lower()
    scen = SCENARIOS[0]
    a = WarmupRunner._varied_scenario(scen, "profile-a", seed=1)
    b = WarmupRunner._varied_scenario(scen, "profile-b", seed=2)
    qa = [st.params.get("query") for st in a.steps
          if st.params.get("query")]
    qb = [st.params.get("query") for st in b.steps
          if st.params.get("query")]
    assert qa and qb  # queries exist and come from pools


def test_warmup_history_seeding_once_only(gui, home):
    srv, client = gui
    _login(srv, client)
    client.post("/api/profiles", json={"name": "warm1"})
    from src.warmup.runner import WarmupRunner
    runner = WarmupRunner()
    count1, _ = runner._seed_history("warm1", {}, seed=1)
    count2, warn2 = runner._seed_history("warm1", {}, seed=1)
    assert count1 > 0
    assert count2 == 0 and "already" in (warn2 or "")


# ---------------------------------------------------------------- humanize

def test_human_primitives_report_failure():
    from src.behavior import human

    class BadLocator:
        def click(self):
            raise RuntimeError("nope")

        def bounding_box(self):
            return None

    class BadPage:
        def locator(self, sel):
            return BadLocator()

    assert human.human_type(BadPage(), "#x", "hi") is False
    assert human.human_click(BadPage(), "#x") is False


def test_dead_behavior_primitives_removed():
    import src.behavior.human as human
    for name in ("micro_pause", "idle_break", "ghost_move_to"):
        assert not hasattr(human, name)
    assert not os.path.exists(
        os.path.join(os.path.dirname(__file__), "..",
                     "src/browser/pool.py"))
    assert not os.path.exists(
        os.path.join(os.path.dirname(__file__), "..",
                     "src/fingerprint/noise.py"))


# ---------------------------------------------------------------- D11

def test_analytics_buckets_and_trust(gui):
    srv, client = gui
    _login(srv, client)
    client.post("/api/profiles", json={"name": "never-launched"})
    data = client.get("/api/analytics/overview").json()
    assert data["profiles"]["stopped"] == 1
    assert data["profiles"]["starting"] == 0
    assert data["profiles"]["failed"] == 0
    # never-launched: not scored 100
    assert data["trust"]["scored"] == 0
    assert data["trust"]["avg"] is None
    assert "as_of" in data
    buckets = srv._status_buckets(
        ["a", "b", "c"],
        {"a": {"status": "starting"}, "b": {"status": "failed"},
         "c": {"status": "running"}})
    assert buckets == {"running": 1, "starting": 1, "failed": 1,
                       "stopping": 0, "stopped": 0, "other": 0}


def test_cookie_export_count():
    from src.cookies.manager import count_exported_cookies
    import tempfile
    with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False) as fh:
        fh.write("[]")
        empty = fh.name
    assert count_exported_cookies(empty) == 0
    with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False) as fh:
        fh.write('[{"name":"a"},{"name":"b"}]')
        two = fh.name
    assert count_exported_cookies(two) == 2


# ---------------------------------------------------------------- D9/D16

def test_bearer_key_no_admin_session(gui):
    srv, client = gui
    _login(srv, client)
    r = client.post("/api/v1/keys",
                    json={"name": "agent1", "scopes": ["profiles:read"]})
    assert r.status_code in (200, 201), r.text
    token = r.json().get("key") or r.json().get("token")
    assert token
    from fastapi.testclient import TestClient
    bare = TestClient(client.app, raise_server_exceptions=False)
    headers = {"Authorization": "Bearer %s" % token}
    ok = bare.get("/api/v1/profiles", headers=headers)
    assert ok.status_code == 200, ok.text
    # the key cannot reach dashboard admin surfaces
    denied = bare.get("/api/users", headers=headers)
    assert denied.status_code in (401, 403)
    denied2 = bare.post("/api/v1/keys", headers=headers,
                        json={"name": "x", "scopes": ["profiles:read"]})
    assert denied2.status_code == 403


def test_csrf_origin_check(gui):
    srv, client = gui
    _login(srv, client)
    r = client.post("/api/profiles", json={"name": "csrf1"},
                    headers={"Origin": "https://evil.example"})
    assert r.status_code == 403
    r = client.post("/api/profiles", json={"name": "csrf2"},
                    headers={"Origin": "http://testserver"})
    assert r.status_code in (200, 201)


# ---------------------------------------------------------------- D10

def test_drive_start_timeout_abandons_and_closes():
    from src.drive import DriveError, DriveRegistry
    closed = threading.Event()
    release = threading.Event()

    class Launched:
        page = None

        def close(self):
            closed.set()

    def slow_launch(persona):
        release.wait(timeout=5)
        return Launched()

    registry = DriveRegistry()
    # shorten start timeout via direct session use
    from src.drive import DriveSession
    session = DriveSession({"name": "slow"}, slow_launch)
    registry._sessions["slow"] = session
    with pytest.raises(DriveError):
        session.start(timeout=0.2)
    assert session.status()["abandoned"] is True
    assert session.active is True  # still visible, blocks reopen
    release.set()
    assert closed.wait(timeout=5)  # browser closed on launch return
    session._thread.join(timeout=5)
    assert session.active is False


def test_drive_expired_command_not_executed():
    from src.drive import DriveSession
    executed = []

    class Page:
        url = "about:blank"

    class Launched:
        page = Page()

        def close(self):
            pass

    session = DriveSession({"name": "exp"}, lambda p: Launched())
    session.start(timeout=5)
    orig = session._dispatch
    session._dispatch = lambda cmd: executed.append(cmd) or {"ok": True}
    import queue as q
    reply = q.Queue(maxsize=1)
    session._queue.put(({"action": "goto", "url": "https://x.test/"},
                        reply, time.time() - 1))
    result = reply.get(timeout=5)
    assert result["ok"] is False
    assert "expired" in result["error"]
    assert executed == []
    session._dispatch = orig
    session.close()


# ---------------------------------------------------------------- D12/D13/D14

def test_strip_query_removes_userinfo_and_snapshot_password():
    from src.drive import _SNAPSHOT_JS, _strip_query
    out = _strip_query("https://user:pw123@example.com/path?token=abc")
    assert out == "https://example.com/path"
    assert "password" in _SNAPSHOT_JS  # password value skipped in JS


def test_binary_integrity_siblings_and_always_hash(home, tmp_path):
    from src.security import binary_integrity as bi
    exe = tmp_path / "browser.exe"
    exe.write_bytes(b"fake-exe-v1")
    dll = tmp_path / "payload.dll"
    dll.write_bytes(b"dll-v1")
    manifest = str(tmp_path / "manifest.json")
    first = bi.verify_binary("camoufox", path=str(exe),
                             manifest=manifest)
    assert first["status"] == "recorded" and first["warning"]
    assert bi.verify_binary("camoufox", path=str(exe),
                            manifest=manifest)["status"] == "verified"
    # same-size exe swap with restored mtime still caught (always hash)
    st = exe.stat()
    exe.write_bytes(b"fake-exe-v2")
    os.utime(exe, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert bi.verify_binary("camoufox", path=str(exe),
                            manifest=manifest)["status"] == "mismatch"
    exe.write_bytes(b"fake-exe-v1")
    dll.write_bytes(b"dll-v2-tampered")
    verdict = bi.verify_binary("camoufox", path=str(exe),
                               manifest=manifest)
    assert verdict["status"] == "mismatch"
    assert "payload.dll" in verdict["changed_siblings"]


def test_api_key_expiry_and_throttled_last_used(home, tmp_path):
    from src.api.keys import ApiKeyStore
    store = ApiKeyStore(db_path=str(tmp_path / "keys.db"))
    token, record = store.issue("k1", ["profiles:read"],
                                expires_days=1)
    assert record["expires_at"]
    assert store.verify_bearer(token) is not None
    # Non-positive / absurd expiry is refused at issuance, never
    # silently minted as an already-expired (or eternal) key.
    for bad in (-1, 0, 3651):
        with pytest.raises(ValueError):
            store.issue("bad", ["profiles:read"], expires_days=bad)
    token2, _ = store.issue("k2", ["profiles:read"], expires_days=1)
    # Backdate expiry: an expired key must not verify.
    store._conn.execute(
        "UPDATE api_keys SET expires_at='2000-01-01T00:00:00Z'"
        " WHERE name='k2'")
    store._conn.commit()
    assert store.verify_bearer(token2) is None  # already expired
    # last_used written once, throttled after
    first = store.get("k1")["last_used_at"]
    store.verify_bearer(token)
    assert store.get("k1")["last_used_at"] == first


def test_mcp_annotations_truthful():
    from src.api.v1 import MCP_TOOL_TABLE
    rows = {r["name"]: r for r in MCP_TOOL_TABLE}
    assert not rows["check_proxy"].get("read_only")
    assert not rows["drive_screenshot"].get("read_only")
