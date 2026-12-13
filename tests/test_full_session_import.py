#!/usr/bin/env python3
"""Tests for the Full Session Import build (service + endpoints).

The integration tests reuse the spike's pattern: a FAKE AdsPower
Local API server (stdlib HTTP) whose /browser/start returns the
debug port of a REAL source Chromium (persistent context, remote
debugging) pre-loaded with the test server's login cookie, a
localStorage marker and three tabs. The shared service
(``src.migrate.full_session.run_full_session_import``) must import
that profile so it relaunches logged in, with the AdsPower profile
stopped again only when the service started it.

Endpoint tests monkeypatch the service (no AdsPower, no browser) and
check the GUI + v1 surfaces' status/scope behaviour.

All cookie/marker values are throwaway constants created by this
test. Runnable with pytest:
``.venv/bin/python -m pytest tests/test_full_session_import.py``
"""

import os
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import pytest

COOKIE_NAME = "spike_session"
COOKIE_VALUE = "spike-test-token"
MARKER_NAME = "spike_marker"
MARKER_VALUE = "spike-marker-42"
ADS_NAME = "fs imported"
ADS_ID = "ads-1"
ADS_NO = "7"


# ---------------------------------------------------------------------------
# Test web server (login/app/other), same shape as the spike's
# ---------------------------------------------------------------------------

class _WebHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body, extra_headers=()):
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for key, value in extra_headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/login":
            cookie = self.headers.get("Cookie") or ""
            if "%s=%s" % (COOKIE_NAME, COOKIE_VALUE) in cookie:
                self._send("<title>Login</title><body>LOGGED IN</body>")
            else:
                self._send(
                    "<title>Login</title><body>COOKIE SET</body>",
                    [("Set-Cookie",
                      "%s=%s; Path=/" % (COOKIE_NAME, COOKIE_VALUE))])
        elif self.path == "/app":
            self._send("<title>Spike App</title><body>app</body>")
        elif self.path == "/other":
            self._send("<title>Other Tab</title><body>other</body>")
        else:
            self._send("<title>Root</title><body>root</body>")


@pytest.fixture()
def web_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _WebHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:%d" % server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# Fake AdsPower Local API server
# ---------------------------------------------------------------------------

class _FakeAdsPower:
    """Documented v1 shapes; start returns a REAL Chromium's port."""

    def __init__(self, debug_port, initially_active=False):
        self.debug_port = debug_port
        self.active = initially_active
        self.start_calls = 0
        self.stop_calls = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _json(self, payload):
                import json as _json
                data = _json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                parsed = urlparse(self.path)
                if parsed.path == "/api/v1/user/list":
                    self._json({
                        "code": 0, "msg": "success",
                        "data": {"list": [{
                            "user_id": ADS_ID, "profile_no": ADS_NO,
                            "name": ADS_NAME, "group_name": "Test Group",
                            "os_type": "Windows",
                        }], "page": 1, "page_size": 100, "total": 1}})
                elif parsed.path == "/api/v1/browser/active":
                    qs = parse_qs(parsed.query)
                    assert qs.get("user_id") == [ADS_ID]
                    self._json({"code": 0, "data": {
                        "status": "Active" if outer.active
                        else "Inactive"}})
                else:
                    self._json({"code": -1, "msg": "unknown path"})

            def do_POST(self):
                parsed = urlparse(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                if parsed.path == "/api/v1/browser/start":
                    outer.start_calls += 1
                    outer.active = True
                    self._json({"code": 0, "data": {
                        "ws": {"puppeteer": "ws://127.0.0.1:%d/x"
                               % outer.debug_port,
                               "selenium": "127.0.0.1:%d"
                               % outer.debug_port},
                        "debug_port": str(outer.debug_port),
                        "webdriver": "/fake/chromedriver"}})
                elif parsed.path == "/api/v1/browser/stop":
                    outer.stop_calls += 1
                    outer.active = False
                    self._json({"code": 0, "data": {}})
                else:
                    self._json({"code": -1, "msg": "unknown path"})

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever,
                                        daemon=True)
        self._thread.start()
        self.base_url = "http://127.0.0.1:%d" % self._server.server_address[1]

    def close(self):
        self._server.shutdown()
        self._server.server_close()


def _free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


# ---------------------------------------------------------------------------
# Service integration: fake AdsPower + real source Chromium
# ---------------------------------------------------------------------------

def _run_scenario(web_base, tmp_path, monkeypatch, initially_active):
    from src.engines.patchright_engine import (
        _ensure_node, chromium_binary_present, chromium_executable)
    if not chromium_binary_present():
        pytest.skip("patchright chromium binary missing — "
                    "real-browser proof cannot run in this environment")
    _ensure_node()
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)

    from patchright.sync_api import sync_playwright

    from src.migrate.full_session import run_full_session_import
    from src.profiles.manager import ProfileManager
    from src.proxy.manager import ProxyManager

    pm = ProfileManager()
    pxm = ProxyManager()
    expected_tabs = [web_base + "/login", web_base + "/app",
                     web_base + "/other"]
    debug_port = _free_port()
    fake = _FakeAdsPower(debug_port, initially_active=initially_active)

    pw = sync_playwright().start()
    context = None
    try:
        context = pw.chromium.launch_persistent_context(
            str(tmp_path / "source-profile"), headless=True,
            executable_path=chromium_executable(),
            args=["--remote-debugging-port=%d" % debug_port])
        p1 = context.pages[0] if context.pages else context.new_page()
        p1.goto(web_base + "/login")
        p1.goto(web_base + "/login")
        assert "LOGGED IN" in p1.content()
        p2 = context.new_page()
        p2.goto(web_base + "/app")
        p2.evaluate("(kv) => localStorage.setItem(kv[0], kv[1])",
                    [MARKER_NAME, MARKER_VALUE])
        p3 = context.new_page()
        p3.goto(web_base + "/other")

        # The service runs on its OWN thread — exactly like the real
        # surfaces invoke it (GUI request thread / MCP worker thread).
        # It also keeps the test's source-browser driver from sharing a
        # thread with the service's extraction/apply drivers (the sync
        # Playwright API forbids two live drivers in one thread).
        outcome = {}

        def _call_service():
            try:
                outcome["result"] = run_full_session_import(
                    ADS_NO, base_url=fake.base_url,
                    profile_manager=pm, proxy_manager=pxm)
            except Exception as exc:  # re-raised on the test thread
                outcome["error"] = exc

        worker = threading.Thread(target=_call_service)
        worker.start()
        worker.join(timeout=180)
        assert not worker.is_alive(), "service call hung"
        if "error" in outcome:
            raise outcome["error"]
        result = outcome["result"]
    finally:
        if context is not None:
            try:
                context.close()
            except Exception:
                pass
        pw.stop()

    assert result["profile"] == ADS_NAME
    assert result["tabs"] == 3
    assert result["cookies"] >= 1
    assert result["origins"] == 1
    assert fake.start_calls == 1
    if initially_active:
        assert fake.stop_calls == 0  # was running: left running
    else:
        assert fake.stop_calls == 1  # we started it: we stop it

    # The on-disk session package (secrets) is gone after the import.
    from src.migrate.session_package import default_package_path
    assert not os.path.exists(default_package_path(ADS_NAME))

    persona = pm.get(ADS_NAME)
    assert persona["engine"] == "patchright"
    assert persona["client_tag"] == "Test Group"
    assert sorted(persona["startup_urls"]) == sorted(expected_tabs)

    # Relaunch via the normal engine path: still logged in, marker kept.
    from src.engines import get_engine
    launched = get_engine(persona["engine"]).launch_profile(
        persona, headless=True)
    try:
        ctx = launched.browser
        names = [c["name"] for c in ctx.cookies()]
        assert COOKIE_NAME in names
        page = launched.page
        page.goto(web_base + "/login")
        assert "LOGGED IN" in page.content()
        page.goto(web_base + "/app")
        assert page.evaluate(
            "(k) => localStorage.getItem(k)", MARKER_NAME) == MARKER_VALUE
    finally:
        launched.close()
    fake.close()


def test_full_session_import_starts_and_stops_adspower(
        web_server, tmp_path, monkeypatch):
    _run_scenario(web_server, tmp_path, monkeypatch,
                  initially_active=False)


def test_full_session_import_leaves_running_adspower_alone(
        web_server, tmp_path, monkeypatch):
    _run_scenario(web_server, tmp_path, monkeypatch,
                  initially_active=True)


def test_full_session_name_collision_fails_cleanly(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)

    from src.migrate.full_session import (
        ProfileExistsError, run_full_session_import)
    from src.profiles.manager import ProfileManager
    from src.proxy.manager import ProxyManager

    pm = ProfileManager()
    pm.create(ADS_NAME, os="windows")
    fake = _FakeAdsPower(_free_port())
    try:
        with pytest.raises(ProfileExistsError):
            run_full_session_import(ADS_ID, base_url=fake.base_url,
                                    profile_manager=pm,
                                    proxy_manager=ProxyManager())
    finally:
        fake.close()
    assert fake.start_calls == 0  # refused before touching AdsPower
    assert pm.get(ADS_NAME)["engine"] == "camoufox"  # original untouched


def test_full_session_unknown_profile_and_unreachable(tmp_path,
                                                      monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)

    from src.migrate.full_session import (
        AdsPowerProfileNotFoundError, FullSessionError,
        run_full_session_import)
    from src.profiles.manager import ProfileManager
    from src.proxy.manager import ProxyManager

    pm = ProfileManager()
    fake = _FakeAdsPower(_free_port())
    try:
        with pytest.raises(AdsPowerProfileNotFoundError):
            run_full_session_import("no-such-id", base_url=fake.base_url,
                                    profile_manager=pm,
                                    proxy_manager=ProxyManager())
    finally:
        fake.close()

    closed = _free_port()
    with pytest.raises(FullSessionError) as excinfo:
        run_full_session_import(
            ADS_ID, base_url="http://127.0.0.1:%d" % closed,
            profile_manager=pm, proxy_manager=ProxyManager())
    assert "not reachable" in str(excinfo.value)


# ---------------------------------------------------------------------------
# Endpoint tests (service monkeypatched)
# ---------------------------------------------------------------------------

@pytest.fixture()
def gui(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)
    app = srv.create_app()
    routes = {}
    for r in app.routes:
        path = getattr(r, "path", "")
        if path.startswith("/api/migrate/adspower"):
            routes[(path, tuple(sorted(getattr(r, "methods", set())
                                       or set())))] = r.endpoint
    return srv, routes


def _route(routes, path, method):
    for (p, methods), fn in routes.items():
        if p == path and method in methods:
            return fn
    raise AssertionError("route %s %s not found" % (method, path))


def test_gui_profiles_endpoint(gui, monkeypatch):
    import src.migrate.full_session as fs
    _srv, routes = gui
    fn = _route(routes, "/api/migrate/adspower/profiles", "GET")
    monkeypatch.setattr(fs, "list_adspower_profiles",
                        lambda **kw: [{"id": "a1", "no": "3", "name": "P",
                                       "group_name": "G",
                                       "running": True}])
    assert fn() == {"profiles": [{"id": "a1", "no": "3", "name": "P",
                                  "group_name": "G", "running": True}]}

    def _boom(**kw):
        raise fs.FullSessionError(fs.UNREACHABLE_HINT)
    monkeypatch.setattr(fs, "list_adspower_profiles", _boom)
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as excinfo:
        fn()
    assert excinfo.value.status_code == 502
    assert "not reachable" in str(excinfo.value.detail)


def test_gui_full_session_endpoint(gui, monkeypatch):
    import src.migrate.full_session as fs
    _srv, routes = gui
    fn = _route(routes, "/api/migrate/adspower/full-session", "POST")
    request = SimpleNamespace(state=SimpleNamespace())
    body = SimpleNamespace(profile_id="a1", profile_no=None)

    monkeypatch.setattr(
        fs, "run_full_session_import",
        lambda ref, **kw: {"profile": "P", "tabs": 2, "cookies": 5,
                           "origins": 1, "notes": []})
    assert fn(request, body) == {"profile": "P", "tabs": 2,
                                 "cookies": 5, "origins": 1, "notes": []}

    from fastapi import HTTPException

    def _collision(ref, **kw):
        raise fs.ProfileExistsError("already exists here")
    monkeypatch.setattr(fs, "run_full_session_import", _collision)
    with pytest.raises(HTTPException) as excinfo:
        fn(request, body)
    assert excinfo.value.status_code == 409

    def _missing(ref, **kw):
        raise fs.AdsPowerProfileNotFoundError("not found")
    monkeypatch.setattr(fs, "run_full_session_import", _missing)
    with pytest.raises(HTTPException) as excinfo:
        fn(request, body)
    assert excinfo.value.status_code == 404

    empty = SimpleNamespace(profile_id=None, profile_no=None)
    with pytest.raises(HTTPException) as excinfo:
        fn(request, empty)
    assert excinfo.value.status_code == 400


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

    class _Mgr:
        def list(self):
            return []

        def get(self, name):
            raise KeyError(name)

        def get_setting(self, key, default=None):
            return default

    app = FastAPI()

    async def _fake_session(request, call_next):
        if not request.headers.get("authorization", "").lower().startswith(
                "bearer "):
            request.state.user = {"username": "admin", "role": "admin"}
        return await call_next(request)

    app.add_middleware(BaseHTTPMiddleware, dispatch=_fake_session)
    api_pkg.mount_api(app, lambda: _Mgr())
    return TestClient(app), v1mod


def _issue(v1mod, name, scopes):
    raw, _record = v1mod.get_key_store().issue(name, scopes)
    return {"Authorization": "Bearer " + raw}


def test_v1_adspower_endpoints(v1_client, monkeypatch):
    import src.migrate.full_session as fs
    client, v1mod = v1_client
    read = _issue(v1mod, "fs-read", ["profiles:read"])
    write = _issue(v1mod, "fs-write",
                   ["profiles:read", "profiles:write"])

    monkeypatch.setattr(fs, "list_adspower_profiles",
                        lambda **kw: [{"id": "a1", "no": "3", "name": "P",
                                       "group_name": "", "running": False}])
    r = client.get("/api/v1/migrate/adspower/profiles")
    assert r.status_code == 401
    # Listing another app's profiles is write-scope now (it reveals
    # account names/ids to the key holder); read-only is refused.
    r = client.get("/api/v1/migrate/adspower/profiles", headers=read)
    assert r.status_code == 403
    r = client.get("/api/v1/migrate/adspower/profiles", headers=write)
    assert r.status_code == 200
    assert r.json()["profiles"][0]["name"] == "P"

    seen = {}

    def _run(ref, **kw):
        seen["ref"] = ref
        return {"profile": "P", "tabs": 1, "cookies": 2, "origins": 1,
                "notes": []}
    monkeypatch.setattr(fs, "run_full_session_import", _run)
    r = client.post("/api/v1/migrate/adspower/full-session",
                    json={"profile_id": "a1"}, headers=read)
    assert r.status_code == 403  # read-only key cannot import
    r = client.post("/api/v1/migrate/adspower/full-session",
                    json={"profile_no": "3"}, headers=write)
    assert r.status_code == 200
    assert r.json()["cookies"] == 2
    assert seen["ref"] == "3"

    def _collision(ref, **kw):
        raise fs.ProfileExistsError("already exists here")
    monkeypatch.setattr(fs, "run_full_session_import", _collision)
    r = client.post("/api/v1/migrate/adspower/full-session",
                    json={"profile_id": "a1"}, headers=write)
    assert r.status_code == 409
