#!/usr/bin/env python3
"""Tests for the hosted MCP server (src/mcp_host.py) at ``/mcp``.

The real dashboard app (and, for drive tools, a bare app wired like
tests/test_agent_drive.py) is served by uvicorn on an ephemeral port
and driven with the official MCP streamable-HTTP client — a real
client round-trip, no ASGI shortcuts.

Runnable with pytest: ``.venv/bin/python -m pytest tests/test_mcp_host.py``
"""

import asyncio
import contextlib
import json
import os
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import httpx
import pytest
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

EXPECTED_TOOLS = {
    "list_profiles", "create_profile", "edit_profile", "delete_profile",
    "launch_profile", "stop_profile", "profile_status",
    "list_adspower_profiles", "import_adspower_full_session",
    "drive_open", "drive_close", "drive_goto", "drive_click",
    "drive_fill", "drive_type", "drive_press", "drive_wait_for",
    "drive_content", "drive_screenshot", "drive_eval",
    # Improvement #11 expansion (see src/api/v1.MCP_TOOL_TABLE):
    "drive_snapshot", "drive_back", "drive_forward", "drive_tabs",
    "drive_tab_new", "drive_tab_select", "drive_tab_close",
    "drive_scroll", "drive_hover", "drive_select", "drive_upload",
    "drive_request_human", "drive_human_status",
    "cookie_export", "cookie_import", "warmup_run", "warmup_status",
    # Lane G expansion (see src/api/v1.MCP_TOOL_TABLE):
    "get_profile", "create_profiles_bulk", "clone_profile",
    "list_extensions", "set_proxies", "check_proxy",
    "check_profile_ip", "check_fingerprint",
    "drive_reload", "drive_drag", "drive_keyboard_type",
    "drive_click_at", "drive_fill_form", "drive_console_logs",
    "drive_network_log", "drive_get_storage", "drive_set_storage",
}

_ALL_SCOPES = ["profiles:read", "profiles:write",
               "profiles:launch", "profiles:drive"]


# ---------------------------------------------------------------------------
# Serving helpers
# ---------------------------------------------------------------------------

def _serve(app):
    """Run ``app`` under uvicorn (own thread) on a free port."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    server = uvicorn.Server(uvicorn.Config(
        app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base = "http://127.0.0.1:%d" % port
    deadline = time.time() + 30
    with httpx.Client(trust_env=False) as client:
        while time.time() < deadline:
            try:
                client.post(base + "/mcp", json={}, timeout=2)
                break  # any HTTP answer means the app is up
            except Exception:
                time.sleep(0.2)
        else:
            raise RuntimeError("test server did not start")
    return base, server, thread


def _stop(server, thread):
    server.should_exit = True
    thread.join(timeout=10)


def _issue_key(name, scopes):
    from src.api import v1 as v1mod
    raw, _ = v1mod.get_key_store().issue(name, list(scopes))
    return raw


# ---------------------------------------------------------------------------
# MCP client helpers (official client, Bearer header)
# ---------------------------------------------------------------------------

def _httpx_factory(headers=None, timeout=None, auth=None):
    # trust_env=False: the sandbox exports proxy env vars that break
    # httpx URL parsing for local addresses; real deployments don't.
    kwargs = {"follow_redirects": True, "trust_env": False}
    if headers:
        kwargs["headers"] = headers
    if timeout:
        kwargs["timeout"] = timeout
    if auth:
        kwargs["auth"] = auth
    return httpx.AsyncClient(**kwargs)


async def _session(base, key, fn):
    headers = {"Authorization": "Bearer " + key}
    async with streamablehttp_client(
            base + "/mcp", headers=headers,
            httpx_client_factory=_httpx_factory) as (read, write, _gs):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return await fn(session)


def _run_client(base, key, fn):
    return asyncio.run(_session(base, key, fn))


def _text(result):
    return result.content[0].text


# ---------------------------------------------------------------------------
# Real dashboard app fixture
# ---------------------------------------------------------------------------

@pytest.fixture()
def dashboard(tmp_path, monkeypatch):
    """The real create_app() (temp home) served over HTTP."""
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)  # rebind module-level managers to the temp home
    from src import api as api_pkg
    from src.api import v1 as v1mod
    v1mod._stores.clear()
    api_pkg._bearer_store = None

    app = srv.create_app()
    assert getattr(app.state, "mcp_server", None) is not None
    base, server, thread = _serve(app)
    yield base
    _stop(server, thread)


def test_mcp_requires_a_valid_key(dashboard):
    with httpx.Client(trust_env=False) as client:
        r = client.post(dashboard + "/mcp", json={})
        assert r.status_code == 401  # no login redirect, no dashboard page
        r = client.post(dashboard + "/mcp", json={},
                        headers={"Authorization": "Bearer sk_bogus"})
        assert r.status_code == 401


def test_mcp_tools_and_profile_flow(dashboard):
    key = _issue_key("mcp-full", _ALL_SCOPES)

    async def flow(session):
        tools = await session.list_tools()
        assert {t.name for t in tools.tools} == EXPECTED_TOOLS

        res = await session.call_tool("list_profiles", {})
        assert not res.isError
        assert json.loads(_text(res))["total"] == 0

        res = await session.call_tool(
            "create_profile", {"name": "mcp-one", "os": "windows"})
        assert not res.isError
        assert json.loads(_text(res))["profile"]["name"] == "mcp-one"

        res = await session.call_tool("list_profiles", {})
        names = [p["name"] for p in json.loads(_text(res))["profiles"]]
        assert names == ["mcp-one"]

        res = await session.call_tool(
            "edit_profile",
            {"name": "mcp-one",
             "fields_json": '{"client_tag": "via-mcp"}'})
        assert not res.isError
        assert json.loads(_text(res))["profile"]["client_tag"] == "via-mcp"

        res = await session.call_tool(
            "profile_status", {"name": "mcp-one"})
        assert not res.isError
        assert json.loads(_text(res))["status"] == "stopped"

        res = await session.call_tool("delete_profile", {"name": "mcp-one"})
        assert not res.isError
        assert json.loads(_text(res))["deleted"] is True

        res = await session.call_tool("list_profiles", {})
        assert json.loads(_text(res))["total"] == 0

    _run_client(dashboard, key, flow)


def test_mcp_list_profiles_leaks_no_secrets(dashboard):
    """Phase 3: the hosted MCP list_profiles tool delegates to the v1
    handlers, so it must return the same shaped public view — proxy
    host/port present, proxy password and cookie_json nowhere in the
    returned text, even for a read-only key."""
    import src.gui.server as srv
    srv._profile_manager.create(
        "mcp-secret", os="windows",
        proxy={"type": "socks5", "host": "203.0.113.30", "port": 1082,
               "username": "mcpuser", "password": "mcp-pw-secret"})
    with srv._profile_manager._connect() as conn:
        conn.execute(
            "UPDATE profiles SET cookie_json = ? WHERE name = ?",
            ('[{"name": "s", "value": "mcp-cookie-secret"}]', "mcp-secret"))
    key = _issue_key("mcp-ro-secrets", ["profiles:read"])

    async def flow(session):
        res = await session.call_tool("list_profiles", {})
        assert not res.isError
        text = _text(res)
        assert "mcp-pw-secret" not in text
        assert "mcp-cookie-secret" not in text
        assert "cookie_json" not in text
        assert "password" not in text
        profiles = json.loads(text)["profiles"]
        by_name = {p["name"]: p for p in profiles}
        assert by_name["mcp-secret"]["proxy"]["host"] == "203.0.113.30"
        assert by_name["mcp-secret"]["proxy"]["port"] == 1082

    _run_client(dashboard, key, flow)


def test_mcp_readonly_key_cannot_write(dashboard):
    key = _issue_key("mcp-ro", ["profiles:read"])

    async def flow(session):
        res = await session.call_tool("list_profiles", {})
        assert not res.isError
        res = await session.call_tool(
            "create_profile", {"name": "nope", "os": "windows"})
        assert res.isError
        assert "scope" in _text(res)
        res = await session.call_tool("drive_open", {"name": "nope"})
        assert res.isError
        assert "scope" in _text(res)

    _run_client(dashboard, key, flow)


def test_mcp_adspower_tools(dashboard):
    """The full-session tools are registered, scope-checked, and —
    with no AdsPower app in the test environment — surface the
    plain-language unreachable error instead of a stack trace."""
    key = _issue_key("mcp-ads", _ALL_SCOPES)
    ro_key = _issue_key("mcp-ads-ro", ["profiles:read"])

    async def flow(session):
        res = await session.call_tool("list_adspower_profiles", {})
        assert res.isError
        assert "AdsPower" in _text(res)
        res = await session.call_tool(
            "import_adspower_full_session", {"profile_id": "x1"})
        assert res.isError
        assert "AdsPower" in _text(res)

    _run_client(dashboard, key, flow)

    async def ro_flow(session):
        res = await session.call_tool(
            "import_adspower_full_session", {"profile_id": "x1"})
        assert res.isError
        assert "scope" in _text(res)

    _run_client(dashboard, ro_key, ro_flow)


# ---------------------------------------------------------------------------
# Drive tools (bare app + fake browser, pattern from test_agent_drive.py)
# ---------------------------------------------------------------------------

class _FakeKeyboard:
    def __init__(self, page):
        self._page = page

    def press(self, key):
        self._page.calls.append(("press", key))


class _FakePage:
    def __init__(self):
        self.url = "about:blank"
        self.calls = []
        self.keyboard = _FakeKeyboard(self)
        self.closed = False

    def goto(self, url, wait_until=None, timeout=None):
        self.calls.append(("goto", url))
        self.url = url

    def title(self):
        return "Fake Title"

    def click(self, selector, timeout=None):
        self.calls.append(("click", selector))

    def fill(self, selector, text, timeout=None):
        self.calls.append(("fill", selector, text))

    def press_sequentially(self, selector, text, delay=None, timeout=None):
        self.calls.append(("type", selector, text))

    def wait_for_selector(self, selector, timeout=None):
        self.calls.append(("wait_for", selector))

    def wait_for_timeout(self, ms):
        self.calls.append(("wait", ms))

    def screenshot(self, full_page=False):
        return b"\x89PNG-fake"

    def inner_text(self, selector):
        return "hello page"

    def evaluate(self, script):
        return {"a": 1} if script == "obj" else "ran"


class _FakeLaunched:
    def __init__(self):
        self.page = _FakePage()
        self.closed = False

    def close(self):
        self.closed = True


def _launch_ok(persona):
    return _FakeLaunched()


class _FakeManager:
    def __init__(self):
        self._profiles = {
            "p1": {"name": "p1", "os": "windows", "engine": "camoufox"}}

    def list(self):
        return list(self._profiles.values())

    def get(self, name):
        if name not in self._profiles:
            raise KeyError(name)
        return self._profiles[name]


@pytest.fixture()
def drive_app(tmp_path, monkeypatch):
    """Bare FastAPI app: mount_api (fake manager/launcher) + mount_mcp."""
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from fastapi import FastAPI
    from starlette.middleware.base import BaseHTTPMiddleware
    from src import api as api_pkg
    from src.api import v1 as v1mod
    from src.mcp_host import mount_mcp

    v1mod._stores.clear()
    api_pkg._bearer_store = None

    @contextlib.asynccontextmanager
    async def _lifespan(app):
        async with app.state.mcp_server.session_manager.run():
            yield

    app = FastAPI(lifespan=_lifespan)

    async def _fake_session(request, call_next):
        if not request.headers.get("authorization", "").lower().startswith(
                "bearer "):
            request.state.user = {"username": "admin", "role": "admin"}
        return await call_next(request)

    app.add_middleware(BaseHTTPMiddleware, dispatch=_fake_session)
    api_pkg.mount_api(
        app, lambda: _FakeManager(),
        launch_profile=lambda n: "starting",
        stop_profile=lambda n: "stopped",
        profile_status=lambda n: "stopped",
        profile_view=lambda p: {"name": p["name"], "engine": p["engine"]},
        browser_launcher=_launch_ok,
    )
    mount_mcp(app)
    base, server, thread = _serve(app)
    yield base
    _stop(server, thread)


def test_mcp_drive_tools(drive_app):
    key = _issue_key("mcp-drive", _ALL_SCOPES)

    async def flow(session):
        res = await session.call_tool("drive_open", {"name": "p1"})
        assert not res.isError, _text(res)

        res = await session.call_tool(
            "drive_goto", {"name": "p1", "url": "https://example.test/"})
        assert not res.isError
        assert json.loads(_text(res))["title"] == "Fake Title"

        res = await session.call_tool("drive_content", {"name": "p1"})
        assert not res.isError
        data = json.loads(_text(res))
        assert data["text"] == "hello page"
        assert data["url"] == "https://example.test/"

        res = await session.call_tool("drive_screenshot", {"name": "p1"})
        assert not res.isError
        assert json.loads(_text(res))["screenshot_b64"]

        res = await session.call_tool("drive_close", {"name": "p1"})
        assert not res.isError

        res = await session.call_tool("drive_content", {"name": "p1"})
        assert res.isError  # session is gone

    _run_client(drive_app, key, flow)
