#!/usr/bin/env python3
"""Dec 20 (9712dd4): Husnain opens 1 profile, others auto-launch
1 by 1, yet the log shows ONE [LAUNCH] requested and
app.js?v=20261215a — the static version was never bumped, so the
dashboard browser can run a CACHED old app.js (bulk waves without
confirm/cancel). Updates must always load fresh assets, and bulk
launches must carry a server-issued confirm token.
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import src._vendor  # noqa: F401

STATIC = os.path.join(os.path.dirname(__file__), "..",
                      "src", "gui", "static")
APP_JS = os.path.join(STATIC, "app.js")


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
    return srv, srv.create_app()


def test_index_asset_version_is_content_hash_not_stale_constant(
        tmp_path, monkeypatch):
    srv, app = _app(tmp_path, monkeypatch)
    from fastapi.testclient import TestClient
    tc = TestClient(app, raise_server_exceptions=False)
    # Unauthenticated / redirects to login; ask the asset-version
    # helper directly and via the login-free static files.
    version = srv._static_asset_version()
    assert version and version != "20261215a"
    assert re.fullmatch(r"[0-9a-f]{8,}", version)
    for path in ("/app.js?v=20261215a", "/style.css?v=20261215a"):
        resp = tc.get(path, follow_redirects=False)
        assert resp.status_code in (200, 302, 401)
        if resp.status_code == 200:
            assert "no-store" in resp.headers.get(
                "cache-control", ""), path
    # Security-header layer must no-store the shell + assets by
    # path, whatever query string the browser cached.
    for path in ("/", "/index.html", "/app.js", "/style.css"):
        headers = dict(srv._security_header_list({"path": path}))
        assert b"no-store" in headers.get(b"cache-control", b""), path


def test_index_html_served_with_fresh_asset_version(
        tmp_path, monkeypatch):
    srv, app = _app(tmp_path, monkeypatch)
    html = srv._index_html()
    assert "20261215a" not in html
    assert "app.js?v=%s" % srv._static_asset_version() in html
    assert "style.css?v=%s" % srv._static_asset_version() in html


def test_bulk_source_launch_requires_confirm_token(
        tmp_path, monkeypatch):
    srv, app = _app(tmp_path, monkeypatch)
    routes = {(r.path, m): r.endpoint for r in app.routes
              for m in (getattr(r, "methods", None) or [])}
    launched = []

    class FakeEngine:
        def binary_present(self):
            return True

        def launch_profile(self, persona, headless=False):
            launched.append(persona["name"])
            return object()

    monkeypatch.setattr(srv, "_engine_for",
                        lambda persona: FakeEngine())
    import src.security.binary_integrity as bi
    monkeypatch.setattr(bi, "verify_binary",
                        lambda name: {"ok": True, "status": "ok"})
    for name in ("prof-a", "prof-b"):
        srv._profile_manager.create(name, os="windows")

    class Req:
        def __init__(self, headers):
            self.headers = headers
            self.state = type("S", (), {"actor": "admin"})()
            self.client = None

    from fastapi import HTTPException
    launch = routes[("/api/profiles/{name}/launch", "POST")]
    # Bulk-wave launch without a confirm token: refused, no start.
    try:
        launch(Req({"x-launch-source": "bulk"}), "prof-b")
        raise AssertionError("bulk launch without token accepted")
    except HTTPException as exc:
        assert exc.status_code == 403
    assert "prof-b" not in srv._running

    # Token issued only for the exact confirmed names.
    confirm = routes[("/api/profiles/bulk-launch-confirm", "POST")]
    out = confirm(Req({}), {"names": ["prof-b"]})
    token = out["confirm_token"]
    try:
        launch(Req({"x-launch-source": "bulk",
                    "x-bulk-confirm": token}), "prof-a")
        raise AssertionError("token accepted for unconfirmed name")
    except HTTPException as exc:
        assert exc.status_code == 403
    assert "prof-a" not in srv._running

    # Confirmed bulk name launches; single launch still works and
    # never queues anyone else.
    launch(Req({"x-launch-source": "bulk",
                "x-bulk-confirm": token}), "prof-b")
    assert set(srv._running) == {"prof-b"}


def test_frontend_bulk_uses_confirm_token_and_source_tag():
    src = open(APP_JS, encoding="utf-8").read()
    assert "bulk-launch-confirm" in src
    assert "x-launch-source" in src.lower()
    assert "x-bulk-confirm" in src.lower()
    # Single Open is tagged single; no timer launches profiles.
    assert '"single"' in src or "'single'" in src
    for m in re.finditer(r"setInterval\((\w+)", src):
        assert "launch" not in m.group(1).lower()
