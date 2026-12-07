#!/usr/bin/env python3
"""Tests for agent drive sessions (src/drive.py) and the v1 drive
endpoints: a fake page/launcher stands in for the real browser, so no
browser binary is needed.

Runnable with pytest: ``.venv/bin/python -m pytest tests/test_agent_drive.py``
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import pytest

from src.api import keys as api_keys
from src.drive import DriveError, DriveRegistry, DriveSession


# ---------------------------------------------------------------------------
# Fakes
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
        if script == "obj":
            return {"a": 1}
        return object()  # not JSON-able -> must be stringified


class _FakeLaunched:
    def __init__(self):
        self.page = _FakePage()
        self.closed = False

    def close(self):
        self.closed = True


def _launch_ok(persona):
    return _FakeLaunched()


def _launch_fail(persona):
    raise RuntimeError("binary missing")


_PERSONA = {"name": "p1", "os": "windows", "engine": "camoufox"}


# ---------------------------------------------------------------------------
# DriveSession
# ---------------------------------------------------------------------------

def test_session_dispatch_and_content():
    session = DriveSession(dict(_PERSONA), _launch_ok).start()
    try:
        r = session.execute({"action": "goto", "url": "https://x.test/"})
        assert r["ok"] and r["url"] == "https://x.test/"
        assert r["title"] == "Fake Title"
        r = session.execute({"action": "content"})
        assert r["ok"] and r["text"] == "hello page"
        r = session.execute({"action": "screenshot"})
        assert r["ok"] and r["screenshot_b64"]
        r = session.execute({"action": "eval", "script": "obj"})
        assert r["ok"] and r["result"] == {"a": 1}
        r = session.execute({"action": "eval", "script": "other"})
        assert r["ok"] and isinstance(r["result"], str)
        r = session.execute({"action": "nope"})
        assert r["ok"] is False and "unknown action" in r["error"]
    finally:
        session.close()
    assert session.active is False
    with pytest.raises(DriveError):
        session.execute({"action": "content"})


def test_session_launch_failure_is_reported():
    with pytest.raises(DriveError, match="binary missing"):
        DriveSession(dict(_PERSONA), _launch_fail).start()


def test_registry_double_open_and_close():
    registry = DriveRegistry()
    registry.open(dict(_PERSONA), _launch_ok)
    assert registry.is_active("p1")
    with pytest.raises(DriveError, match="already has an active"):
        registry.open(dict(_PERSONA), _launch_ok)
    registry.close("p1")
    assert not registry.is_active("p1")
    with pytest.raises(DriveError, match="no active drive session"):
        registry.get("p1")


# ---------------------------------------------------------------------------
# Scopes
# ---------------------------------------------------------------------------

def test_drive_scope_implications():
    drive = [api_keys.SCOPE_DRIVE]
    assert api_keys.has_scope(drive, api_keys.SCOPE_DRIVE)
    assert api_keys.has_scope(drive, api_keys.SCOPE_LAUNCH)
    assert api_keys.has_scope(drive, api_keys.SCOPE_READ)
    assert not api_keys.has_scope(drive, api_keys.SCOPE_WRITE)
    assert not api_keys.has_scope([api_keys.SCOPE_READ],
                                  api_keys.SCOPE_DRIVE)
    assert api_keys.SCOPE_DRIVE in api_keys.GRANTABLE_SCOPES


# ---------------------------------------------------------------------------
# v1 endpoints (TestClient, fake manager + fake browser launcher)
# ---------------------------------------------------------------------------

class _FakeManager:
    def __init__(self):
        self._profiles = {"p1": dict(_PERSONA)}

    def list(self):
        return list(self._profiles.values())

    def get(self, name):
        if name not in self._profiles:
            raise KeyError(name)
        return self._profiles[name]


@pytest.fixture()
def drive_client(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from starlette.middleware.base import BaseHTTPMiddleware
    from src import api as api_pkg
    from src.api import v1 as v1mod

    v1mod._stores.clear()
    api_pkg._bearer_store = None
    status_holder = {"status": "stopped"}

    app = FastAPI()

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
        profile_status=lambda n: status_holder["status"],
        profile_view=lambda p: {"name": p["name"], "engine": p["engine"]},
        browser_launcher=_launch_ok,
    )
    client = TestClient(app, raise_server_exceptions=False)
    client.status_holder = status_holder
    return client


def _drive_key(scopes=("profiles:drive",)):
    from src.api import v1 as v1mod
    raw, _ = v1mod.get_key_store().issue("agent", list(scopes))
    return {"Authorization": "Bearer " + raw}


def test_drive_endpoints_flow(drive_client):
    headers = _drive_key()
    r = drive_client.get("/api/v1/profiles/p1/drive/status",
                         headers=headers)
    assert r.status_code == 200 and r.json()["drive"] == "none"

    r = drive_client.post("/api/v1/profiles/p1/drive/open", headers=headers)
    assert r.status_code == 200 and r.json()["drive"] == "active"

    r = drive_client.post(
        "/api/v1/profiles/p1/drive/cmd", headers=headers,
        json={"action": "goto", "url": "https://example.test/"})
    assert r.status_code == 200
    assert r.json()["title"] == "Fake Title"

    r = drive_client.post("/api/v1/profiles/p1/drive/open", headers=headers)
    assert r.status_code == 409  # second open refused

    r = drive_client.post("/api/v1/profiles/p1/drive/close",
                          headers=headers)
    assert r.status_code == 200

    r = drive_client.post(
        "/api/v1/profiles/p1/drive/cmd", headers=headers,
        json={"action": "content"})
    assert r.status_code == 409  # session gone


def test_drive_open_requires_drive_scope(drive_client):
    headers = _drive_key(scopes=("profiles:read", "profiles:launch"))
    r = drive_client.post("/api/v1/profiles/p1/drive/open", headers=headers)
    assert r.status_code == 403


def test_drive_open_conflicts_with_dashboard_run(drive_client):
    drive_client.status_holder["status"] = "running"
    headers = _drive_key()
    r = drive_client.post("/api/v1/profiles/p1/drive/open", headers=headers)
    assert r.status_code == 409
