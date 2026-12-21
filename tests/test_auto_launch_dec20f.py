#!/usr/bin/env python3
"""Dec 20 late: a7c2b5d par phir multiple profiles open.

Detailed audit findings reproduced here:
1. A stale dashboard tab (pre-guard app.js) sends NO
   X-Launch-Source header; the server defaulted that to "single",
   so old bulk waves (3 at once, then every 2s) bypassed the
   confirm-token guard entirely.
2. A bulk confirm token was reusable for 10 minutes: the same
   token could relaunch the same confirmed names again.
3. /api/profiles/bulk-launch and the v1/MCP adapter both logged
   source=single, so the log could not attribute who launched.
4. Nothing stopped a burst of distinct single-source launches
   (script/double-tab clicking Open on many rows).
"""
import os
import sys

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
    def __init__(self, headers=None, user="admin"):
        self.headers = headers or {}
        self.state = type("S", (), {
            "user": {"username": user, "role": "admin"}})()
        self.client = None


def _expect_refused(fn, status):
    from fastapi import HTTPException
    try:
        fn()
    except HTTPException as exc:
        assert exc.status_code == status, exc.detail
        return exc
    raise AssertionError("launch was not refused")


def test_stale_dashboard_wave_without_source_header_refused(
        tmp_path, monkeypatch):
    srv, routes = _app(tmp_path, monkeypatch)
    launch = routes[("/api/profiles/{name}/launch", "POST")]
    for name in ("prof-a", "prof-b", "prof-c"):
        srv._profile_manager.create(name, os="windows")
    # Old cached app.js bulk wave: no source header at all.
    for name in ("prof-a", "prof-b", "prof-c"):
        exc = _expect_refused(lambda n=name: launch(Req({}), n), 403)
        assert "refresh" in str(exc.detail).lower()
    assert srv._running == {}
    # Current dashboard single Open (explicit source) still works.
    launch(Req({"x-launch-source": "single"}), "prof-a")
    assert set(srv._running) == {"prof-a"}


def test_bulk_confirm_token_single_use_per_name(tmp_path, monkeypatch):
    srv, routes = _app(tmp_path, monkeypatch)
    launch = routes[("/api/profiles/{name}/launch", "POST")]
    confirm = routes[("/api/profiles/bulk-launch-confirm", "POST")]
    srv._profile_manager.create("prof-b", os="windows")
    token = confirm(Req({}), {"names": ["prof-b"]})["confirm_token"]
    launch(Req({"x-launch-source": "bulk",
                "x-bulk-confirm": token}), "prof-b")
    assert set(srv._running) == {"prof-b"}
    # Simulate the browser having been closed again; replaying the
    # same token must not relaunch without a fresh confirm.
    entry = srv._running.pop("prof-b")
    srv._release_entry_lock(entry)
    _expect_refused(
        lambda: launch(Req({"x-launch-source": "bulk",
                            "x-bulk-confirm": token}), "prof-b"), 403)
    assert srv._running == {}


def test_bulk_token_bound_to_confirming_actor(tmp_path, monkeypatch):
    srv, routes = _app(tmp_path, monkeypatch)
    launch = routes[("/api/profiles/{name}/launch", "POST")]
    confirm = routes[("/api/profiles/bulk-launch-confirm", "POST")]
    srv._profile_manager.create("prof-b", os="windows")
    token = confirm(Req({}, user="admin"),
                    {"names": ["prof-b"]})["confirm_token"]
    _expect_refused(
        lambda: launch(Req({"x-launch-source": "bulk",
                            "x-bulk-confirm": token},
                           user="someone-else"), "prof-b"), 403)
    assert srv._running == {}


def test_single_source_burst_of_distinct_profiles_refused(
        tmp_path, monkeypatch):
    srv, routes = _app(tmp_path, monkeypatch)
    launch = routes[("/api/profiles/{name}/launch", "POST")]
    names = ["burst-%d" % i for i in range(5)]
    for name in names:
        srv._profile_manager.create(name, os="windows")
    for name in names[:3]:
        launch(Req({"x-launch-source": "single"}), name)
    # 4th distinct profile inside the burst window: refused, so a
    # wave/script cannot open the whole list as "single" clicks.
    _expect_refused(
        lambda: launch(Req({"x-launch-source": "single"}),
                       names[3]), 429)
    assert set(srv._running) == set(names[:3])


def test_bulk_endpoint_and_api_source_attributed_in_log(
        tmp_path, monkeypatch, capsys):
    srv, routes = _app(tmp_path, monkeypatch)
    for name in ("prof-a", "prof-b"):
        srv._profile_manager.create(name, os="windows")
    # Lane C: bulk-launch endpoint requires a confirm token.
    token = routes[("/api/profiles/bulk-launch-confirm", "POST")](
        Req({}), {"names": ["prof-a"]})["confirm_token"]
    out = routes[("/api/profiles/bulk-launch", "POST")](
        Req({}), {"names": ["prof-a"], "confirm_token": token})
    assert out["ok"] == 1
    # v1/MCP adapter launch (its request stand-in): source must
    # read api, not single.
    routes[("/api/profiles/{name}/launch", "POST")](
        srv._v1_request(), "prof-b")
    log = capsys.readouterr().out
    assert "requested profile='prof-a'" in log
    assert "source=bulk-api" in log
    assert "requested profile='prof-b'" in log
    assert "source=api" in log


def test_frontend_bulk_reentry_focus_and_stop_names():
    src = open(APP_JS, encoding="utf-8").read()
    # Bulk Launch cannot be re-entered while waves are running.
    assert "_bulkLaunching" in src
    # Confirm dialog for bulk launch focuses Cancel, so a stray
    # Enter/Space cannot confirm launching many profiles.
    assert "focusCancel" in src
    # Stop can cancel server-queued bulk launches even though the
    # selection was cleared when the waves started.
    assert "_bulkLaunchNames" in src
