#!/usr/bin/env python3
"""Tests for PATCH/DELETE /api/v1/profiles/{name} (agent full control).

Uses a fake profile manager — no browser, no real database.
Runnable with pytest: ``.venv/bin/python -m pytest tests/test_api_profile_edit.py``
"""

import contextlib
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import pytest


class _FakeConn:
    def __init__(self, manager):
        self._manager = manager

    def execute(self, sql, params=()):
        self._manager.column_updates.append((sql, params))


class _FakeManager:
    def __init__(self):
        self._profiles = {
            "p1": {"name": "p1", "os": "windows", "engine": "camoufox",
                   "client_tag": None, "proxy": {"name": "old"},
                   "timezone": "UTC", "screen": {"width": 1920},
                   "fingerprint": {}},
        }
        self.column_updates = []
        self.deleted = []

    def list(self):
        return list(self._profiles.values())

    def get(self, name):
        if name not in self._profiles:
            raise KeyError(name)
        return self._profiles[name]

    def update(self, name, **fields):
        persona = self.get(name)
        persona.update(fields)
        return persona

    def delete(self, name, permanent=False):
        self.get(name)
        del self._profiles[name]
        self.deleted.append((name, permanent))

    def assign_group(self, name, group_name):
        self.get(name)["group"] = group_name

    @contextlib.contextmanager
    def _connect(self):
        yield _FakeConn(self)


@pytest.fixture()
def edit_client(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from starlette.middleware.base import BaseHTTPMiddleware
    from src import api as api_pkg
    from src.api import v1 as v1mod

    v1mod._stores.clear()
    api_pkg._bearer_store = None
    manager = _FakeManager()
    status_holder = {"status": "stopped"}

    app = FastAPI()

    async def _fake_session(request, call_next):
        if not request.headers.get("authorization", "").lower().startswith(
                "bearer "):
            request.state.user = {"username": "admin", "role": "admin"}
        return await call_next(request)

    app.add_middleware(BaseHTTPMiddleware, dispatch=_fake_session)
    api_pkg.mount_api(
        app, lambda: manager,
        launch_profile=lambda n: "starting",
        stop_profile=lambda n: "stopped",
        profile_status=lambda n: status_holder["status"],
        profile_view=lambda p: dict(p),
        browser_launcher=None,
    )
    client = TestClient(app, raise_server_exceptions=False)
    client.manager = manager
    client.status_holder = status_holder
    return client


_key_counter = [0]


def _key(scopes=("profiles:read", "profiles:write")):
    from src.api import v1 as v1mod
    _key_counter[0] += 1
    raw, _ = v1mod.get_key_store().issue(
        "agent-%d" % _key_counter[0], list(scopes))
    return {"Authorization": "Bearer " + raw}


def test_patch_edits_fields(edit_client):
    r = edit_client.patch(
        "/api/v1/profiles/p1", headers=_key(),
        json={"client_tag": "client-a", "os": "macos",
              "timezone": "Europe/Berlin", "screen_width": 1440})
    assert r.status_code == 200
    prof = edit_client.manager.get("p1")
    assert prof["client_tag"] == "client-a"
    assert prof["os"] == "macos"
    assert prof["timezone"] == "Europe/Berlin"
    assert prof["screen"]["width"] == 1440
    assert prof["viewport"]["width"] == 1440


def test_patch_proxy_detach_and_custom(edit_client):
    r = edit_client.patch("/api/v1/profiles/p1", headers=_key(),
                          json={"proxy_name": ""})
    assert r.status_code == 200
    assert edit_client.manager.get("p1")["proxy"] is None

    r = edit_client.patch(
        "/api/v1/profiles/p1", headers=_key(),
        json={"custom_proxy": {"type": "socks5", "host": "1.2.3.4",
                                "port": 1080}})
    assert r.status_code == 200
    proxy = edit_client.manager.get("p1")["proxy"]
    assert proxy["type"] == "socks5" and proxy["port"] == 1080

    r = edit_client.patch(
        "/api/v1/profiles/p1", headers=_key(),
        json={"custom_proxy": {"type": "weird", "host": "1.2.3.4",
                                "port": 1080}})
    assert r.status_code == 400
    r = edit_client.patch("/api/v1/profiles/p1", headers=_key(),
                          json={"proxy_name": "no-such-proxy"})
    assert r.status_code == 400


def test_patch_remark_goes_to_column_update(edit_client):
    r = edit_client.patch("/api/v1/profiles/p1", headers=_key(),
                          json={"remark": "hello"})
    assert r.status_code == 200
    assert any("remark" in sql for sql, _ in
               edit_client.manager.column_updates)


def test_patch_guards(edit_client):
    r = edit_client.patch("/api/v1/profiles/ghost", headers=_key(),
                          json={"os": "linux"})
    assert r.status_code == 404

    edit_client.status_holder["status"] = "running"
    r = edit_client.patch("/api/v1/profiles/p1", headers=_key(),
                          json={"os": "linux"})
    assert r.status_code == 409
    edit_client.status_holder["status"] = "stopped"

    r = edit_client.patch("/api/v1/profiles/p1",
                          headers=_key(scopes=("profiles:read",)),
                          json={"os": "linux"})
    assert r.status_code == 403

    r = edit_client.patch("/api/v1/profiles/p1", headers=_key(),
                          json={"os": "amiga"})
    assert r.status_code == 400


def test_delete_flow(edit_client):
    r = edit_client.delete("/api/v1/profiles/p1", headers=_key())
    assert r.status_code == 200 and r.json()["deleted"] is True
    assert edit_client.manager.deleted == [("p1", True)]
    r = edit_client.get("/api/v1/profiles/p1", headers=_key())
    assert r.status_code == 404


def test_delete_refused_while_running(edit_client):
    edit_client.status_holder["status"] = "running"
    r = edit_client.delete("/api/v1/profiles/p1", headers=_key())
    assert r.status_code == 409
    assert edit_client.manager.deleted == []
