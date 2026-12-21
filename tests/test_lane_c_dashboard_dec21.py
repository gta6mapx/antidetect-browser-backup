#!/usr/bin/env python3
"""Lane C dashboard/server fixes (Dec 21 audit):

1. DELETE /api/profiles/{name} retry (or bulk duplicate) permanently
   purged a profile the UI had promised was only in Trash.
2. An external lock whose owner PID is alive but with NO browser
   evidence showed running/Close; conversely an orphan browser
   pinning the exact profile dir (recorded identities dead) could
   read stopped and its lock could be "recovered" (cleared) under
   the live window.
3. POST /api/profiles/bulk-launch needed no confirm token, and any
   dashboard caller could spoof X-Launch-Source: api/bulk-api/queue
   to bypass the bulk-token + burst guards.
4. A member could GET a full RPA recipe (typed secrets in steps).
5. Slow calls (proxy test, scraper check/fetch, webhook test,
   backups) aborted at the 20s frontend default while the backend
   budget was longer; Stop toasted "Stopped" for any status.
"""
import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import src._vendor  # noqa: F401

APP_JS = os.path.join(os.path.dirname(__file__), "..",
                      "src", "gui", "static", "app.js")


def _app(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)
    from src import api as api_pkg
    from src.api import v1 as v1mod
    v1mod._stores.clear()
    api_pkg._bearer_store = None
    app = srv.create_app()

    class FakeEngine:
        def binary_present(self):
            return True

        def launch_profile(self, persona, headless=False):
            return object()

    monkeypatch.setattr(srv, "_engine_for",
                        lambda persona: FakeEngine())
    import src.security.binary_integrity as bi
    monkeypatch.setattr(bi, "verify_binary",
                        lambda name: {"ok": True, "status": "ok"})
    routes = {(r.path, m): r.endpoint for r in app.routes
              for m in (getattr(r, "methods", None) or [])}
    return srv, routes


class Req:
    def __init__(self, headers=None, user="admin", role="admin"):
        self.headers = headers or {}
        self.state = type("S", (), {
            "user": {"username": user, "role": role}})()
        self.client = None


def _expect_refused(fn, status):
    from fastapi import HTTPException
    try:
        fn()
    except HTTPException as exc:
        assert exc.status_code == status, exc.detail
        return exc
    raise AssertionError("call was not refused")


def _write_lock(name, owner_pid, browser_pid=None, owner="gui"):
    from src.profiles.locks import lock_path
    browser = []
    if browser_pid:
        import psutil
        browser = [{"pid": browser_pid,
                    "create_time": psutil.Process(
                        browser_pid).create_time()}]
    info = {"profile": name, "pid": owner_pid, "owner": owner,
            "engine": "patchright", "acquired_at": time.time() - 600,
            "process_create_time": None,
            "browser_processes": browser, "token": "deadbeef"}
    path = lock_path(name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(info, fh)
    return path


def _clear_live_scan():
    from src.profiles import locks
    if hasattr(locks, "_live_scan_cache_clear"):
        locks._live_scan_cache_clear()


# -- 1: delete retry / bulk duplicate never purges -------------------

def test_delete_retry_is_trash_idempotent_never_purge(
        tmp_path, monkeypatch):
    srv, routes = _app(tmp_path, monkeypatch)
    delete = routes[("/api/profiles/{name}", "DELETE")]
    srv._profile_manager.create("prof-a", os="windows")
    out = delete(Req(), "prof-a")
    assert out["trashed"] is True
    # Retry as admin (double-click / lost response): still trash.
    out = delete(Req(), "prof-a")
    assert out["trashed"] is True
    assert not out.get("permanent")
    assert srv._profile_manager.get("prof-a")["deleted_at"] is not None
    # Retry as member: idempotent trash, not a purge refusal/purge.
    out = delete(Req(user="mem", role="member"), "prof-a")
    assert out["trashed"] is True
    assert srv._profile_manager.get("prof-a")["deleted_at"] is not None
    # Purge happens ONLY via the trash endpoint.
    purge = routes[("/api/trash/{name}", "DELETE")]
    assert purge(Req(), "prof-a")["deleted"] is True
    try:
        srv._profile_manager.get("prof-a")
        raise AssertionError("purged profile still exists")
    except KeyError:
        pass


def test_bulk_delete_dedupes_names(tmp_path, monkeypatch):
    srv, routes = _app(tmp_path, monkeypatch)
    for name in ("prof-a", "prof-b"):
        srv._profile_manager.create(name, os="windows")
    out = routes[("/api/profiles/bulk-delete", "POST")](
        Req(), {"names": ["prof-a", "prof-a", "prof-b", "prof-a"]})
    assert out["total"] == 2 and out["ok"] == 2 and out["failed"] == 0
    # Both are in trash, neither purged by the duplicate.
    for name in ("prof-a", "prof-b"):
        assert srv._profile_manager.get(name)["deleted_at"] is not None


# -- 2: external lock / orphan exact-dir -----------------------------

def test_external_lock_owner_alive_no_browser_not_running(
        tmp_path, monkeypatch):
    srv, _routes = _app(tmp_path, monkeypatch)
    srv._profile_manager.create("ext-prof", os="windows",
                                engine="patchright")
    sleeper = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        # Another process holds the lock, but no browser evidence:
        # not a running browser, no Close button.
        _write_lock("ext-prof", owner_pid=sleeper.pid)
        _clear_live_scan()
        assert srv._external_lock_info("ext-prof") is None
        view = srv._profile_view(srv._profile_manager.get("ext-prof"))
        assert view["status"] == "stopped"
    finally:
        sleeper.kill()


def test_orphan_exact_dir_live_shows_running_lock_kept(
        tmp_path, monkeypatch):
    srv, _routes = _app(tmp_path, monkeypatch)
    srv._profile_manager.create("orphan-prof", os="windows",
                                engine="patchright")
    pdir = srv._paths.profile_dir("orphan-prof")
    orphan = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)",
         "--user-data-dir=" + pdir])
    try:
        # Recorded identities empty/dead, owner is THIS pid (gui):
        # exact-dir evidence alone must show running, and stranded
        # recovery must not clear the lock under the live window.
        path = _write_lock("orphan-prof", owner_pid=os.getpid())
        _clear_live_scan()
        assert srv._external_lock_info("orphan-prof") is not None
        view = srv._profile_view(
            srv._profile_manager.get("orphan-prof"))
        assert view["status"] == "running"
        assert view["held_by"] == "external"
        assert srv._recover_stranded_lock("orphan-prof") is False
        assert os.path.exists(path)
        # Busy check agrees the browser window is still open.
        assert srv._profile_busy("orphan-prof")
        assert os.path.exists(path)
    finally:
        orphan.kill()
        _clear_live_scan()


def test_stranded_own_gui_lock_without_browser_still_recovers(
        tmp_path, monkeypatch):
    srv, _routes = _app(tmp_path, monkeypatch)
    srv._profile_manager.create("stranded-prof", os="windows",
                                engine="patchright")
    path = _write_lock("stranded-prof", owner_pid=os.getpid())
    _clear_live_scan()
    assert srv._external_lock_info("stranded-prof") is None
    assert srv._recover_stranded_lock("stranded-prof") is True
    assert not os.path.exists(path)


# -- 3: bulk-launch token + source spoof -----------------------------

def test_bulk_launch_endpoint_requires_confirm_token(
        tmp_path, monkeypatch):
    srv, routes = _app(tmp_path, monkeypatch)
    bulk = routes[("/api/profiles/bulk-launch", "POST")]
    confirm = routes[("/api/profiles/bulk-launch-confirm", "POST")]
    for name in ("prof-a", "prof-b"):
        srv._profile_manager.create(name, os="windows")
    # No token: refused, nothing launched.
    _expect_refused(
        lambda: bulk(Req(), {"names": ["prof-a", "prof-b"]}), 403)
    assert srv._running == {}
    # Token covering only one name: refused before any launch.
    token = confirm(Req(), {"names": ["prof-a"]})["confirm_token"]
    _expect_refused(
        lambda: bulk(Req(), {"names": ["prof-a", "prof-b"],
                             "confirm_token": token}), 403)
    assert srv._running == {}
    # Token for the exact names (header form): launches, deduped.
    token = confirm(Req(), {"names": ["prof-a", "prof-b"]})[
        "confirm_token"]
    out = bulk(Req({"x-bulk-confirm": token}),
               {"names": ["prof-a", "prof-a", "prof-b"]})
    assert out["ok"] == 2 and out["total"] == 2
    assert set(srv._running) == {"prof-a", "prof-b"}
    # Replay after close: token names were spent.
    for name in ("prof-a", "prof-b"):
        srv._release_entry_lock(srv._running.pop(name))
    _expect_refused(
        lambda: bulk(Req({"x-bulk-confirm": token}),
                     {"names": ["prof-a"]}), 403)
    assert srv._running == {}


def test_launch_source_header_spoof_refused_internal_ok(
        tmp_path, monkeypatch):
    srv, routes = _app(tmp_path, monkeypatch)
    launch = routes[("/api/profiles/{name}/launch", "POST")]
    for name in ("prof-a", "prof-b"):
        srv._profile_manager.create(name, os="windows")
    # Internal-only sources arriving as a dashboard header = spoof:
    # they must not bypass the bulk-token/burst guards.
    for spoof in ("api", "bulk-api", "queue"):
        _expect_refused(
            lambda s=spoof: launch(
                Req({"x-launch-source": s}), "prof-a"), 403)
    assert srv._running == {}
    # The real internal v1/MCP adapter still launches as api.
    launch(srv._v1_request(), "prof-b")
    assert set(srv._running) == {"prof-b"}


# -- 4: member cannot read full RPA recipe ---------------------------

def test_member_cannot_get_full_rpa_recipe(tmp_path, monkeypatch):
    srv, _routes = _app(tmp_path, monkeypatch)
    allowed, _ = srv._role_allows(
        "member", "GET", "/api/rpa/recipes/abc123")
    assert not allowed
    allowed, _ = srv._role_allows("admin", "GET",
                                  "/api/rpa/recipes/abc123")
    assert allowed
    # Metadata list + version numbers carry no step secrets.
    allowed, _ = srv._role_allows("member", "GET", "/api/rpa/recipes")
    assert allowed
    allowed, _ = srv._role_allows(
        "member", "GET", "/api/rpa/recipes/abc123/versions")
    assert allowed
    allowed, _ = srv._role_allows(
        "viewer", "GET", "/api/rpa/recipes/abc123")
    assert not allowed


# -- 5: slow-call timeouts + honest stop toast -----------------------

def _api_line(js, key):
    m = re.search(r"^\s*%s:.*(?:\n.*)?" % re.escape(key), js, re.M)
    assert m, key
    # The api entry may wrap lines; stop at the next entry.
    rest = js[m.start():m.start() + 600]
    nxt = re.search(r"\n  [A-Za-z]+:", rest[10:])
    return rest[:10 + nxt.start()] if nxt else rest


def _timeout_ms(fragment):
    m = re.search(r"timeout:\s*(\d+)", fragment)
    return int(m.group(1)) if m else None


def test_slow_calls_frontend_timeout_covers_backend_budget():
    js = open(APP_JS, encoding="utf-8").read()
    # check_endpoint timeout=10 has a ~2x hard cap = 20s backend;
    # the old 20s frontend default raced it exactly.
    for key in ("testProxy", "testCustomProxy", "scraperCheck"):
        assert (_timeout_ms(_api_line(js, key)) or 0) >= 45000, key
    # Scraper fetch: 30s feed fallback + 45s library path.
    assert (_timeout_ms(_api_line(js, "scraperFetch")) or 0) >= 105000
    # Scraper stats: 30s feed fetch.
    assert (_timeout_ms(_api_line(js, "scraperStats")) or 0) >= 45000
    # Bulk check scales with waves: workers=10, per-check cap 2x.
    frag = _api_line(js, "scraperBulkCheck")
    assert "Math.ceil" in frag and "timeout" in frag
    # Free fetch: 2x15s sources + 200 candidates/10 workers x 2x5s.
    assert (_timeout_ms(_api_line(js, "fetchFree")) or 0) >= 270000
    # Webhook test: 3 attempts x 10s + backoff.
    assert (_timeout_ms(_api_line(js, "testWebhook")) or 0) >= 60000
    # Backups zip whole profile dirs (unbounded): long budget.
    for path in ("/api/backups/run-due", "/api/backups/checkpoint",
                 "/api/backups/restore"):
        at = js.index(path)
        assert (_timeout_ms(js[at:at + 300]) or 0) >= 600000, path
    # Stop: backend confirm wait is 12s; frontend must outlast it.
    assert (_timeout_ms(_api_line(js, "stop")) or 0) >= 45000


def test_stop_toast_is_honest_about_unconfirmed_close():
    js = open(APP_JS, encoding="utf-8").read()
    # Single Close: success toast only when status is really stopped.
    at = js.index('act === "stop"')
    frag = js[at:at + 900]
    assert 'status === "stopped"' in frag
    assert "not confirmed" in frag
    # Bulk stop: fulfilled-but-still-stopping is not counted stopped.
    at = js.index("async function bulkStop()")
    frag = js[at:at + 1600]
    assert 'status === "stopped"' in frag
