#!/usr/bin/env python3
"""Phase 3 credential-leak fixes (audit §C items 1, 2, 3 + item 23).

- v1 REST list/get return the shaped public view: no proxy password,
  no ``cookie_json`` anywhere in the serialized JSON.
- GUI ``GET /api/profiles/{name}``: ``viewer`` AND ``member`` get the
  shaped view (SECURITY.md role model: member is an operator who
  cannot read stored secrets); only ``admin`` keeps the full detail
  the Edit dialog pre-fills from (proxy password included).
- Profile export strips the password from the persona TOP-level proxy
  (where it actually lives) as well as the nested fingerprint proxy.
- v1 drive/status returns only the requested profile's own session
  info, not every active drive-session name.

Runnable with pytest: ``.venv/bin/python -m pytest tests/test_credential_leaks.py``
"""

import json
import os
import sys
import types

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import pytest

PASSWORD = "topsecret-pw-value"
COOKIE_JSON = '[{"name": "sess", "value": "topsecret-cookie-value"}]'
PROXY = {"type": "socks5", "host": "203.0.113.20", "port": 1081,
         "username": "proxyuser", "password": PASSWORD}
READ_KEY = {"scopes": ["profiles:read"]}


@pytest.fixture()
def gui(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)  # rebind module-level managers to the temp home
    app = srv.create_app()
    routes = {}
    for r in app.routes:
        path = getattr(r, "path", "")
        for m in (getattr(r, "methods", set()) or set()):
            routes[(path, m)] = r.endpoint
    return srv, routes


@pytest.fixture()
def seeded(gui):
    srv, routes = gui
    srv._profile_manager.create("leak-p", os="windows", proxy=dict(PROXY))
    with srv._profile_manager._connect() as conn:
        conn.execute(
            "UPDATE profiles SET cookie_json = ? WHERE name = ?",
            (COOKIE_JSON, "leak-p"))
    return srv, routes


def _request(role, username="someone"):
    return types.SimpleNamespace(
        state=types.SimpleNamespace(
            user={"username": username, "role": role}))


def _assert_no_secrets(payload):
    text = payload if isinstance(payload, str) else json.dumps(payload)
    assert PASSWORD not in text
    assert "topsecret-cookie-value" not in text
    assert "cookie_json" not in text
    assert "password" not in text


# ---------------------------------------------------------------------------
# (a) v1 list + single GET with a read-scope key
# ---------------------------------------------------------------------------

def test_v1_list_and_get_leak_no_secrets(seeded):
    _srv, routes = seeded
    single = routes[("/api/v1/profiles/{name}", "GET")]
    listing = routes[("/api/v1/profiles", "GET")]

    view = single("leak-p", api_key=READ_KEY)
    _assert_no_secrets(view)
    proxy = view["profile"]["proxy"]
    assert proxy["host"] == "203.0.113.20"
    assert proxy["port"] == 1081
    assert proxy["type"] == "socks5"
    assert proxy["username"] == "proxyuser"

    out = listing(api_key=READ_KEY)
    _assert_no_secrets(out)
    by_name = {p["name"]: p for p in out["profiles"]}
    assert by_name["leak-p"]["proxy"]["host"] == "203.0.113.20"
    assert by_name["leak-p"]["status"] == "stopped"


# ---------------------------------------------------------------------------
# (c) GUI profile detail: viewer/member shaped, admin full
# ---------------------------------------------------------------------------

def test_gui_detail_viewer_strips_secrets(seeded):
    _srv, routes = seeded
    fn = routes[("/api/profiles/{name}", "GET")]
    out = fn("leak-p", _request("viewer"))
    _assert_no_secrets(out)
    profile = out["profile"]
    # The viewer still gets a usable detail view.
    assert profile["name"] == "leak-p"
    assert profile["fingerprint"]["proxy"]["host"] == "203.0.113.20"
    assert profile["fingerprint"]["proxy"]["username"] == "proxyuser"


def test_gui_detail_admin_full_member_shaped(seeded):
    # Phase 4 / D4: member no longer reads stored secrets; admin
    # keeps full detail (edit-dialog pre-fill).
    _srv, routes = seeded
    fn = routes[("/api/profiles/{name}", "GET")]
    profile = fn("leak-p", _request("admin"))["profile"]
    assert profile["fingerprint"]["proxy"]["password"] == PASSWORD
    assert profile["cookie_json"] == COOKIE_JSON
    profile = fn("leak-p", _request("member"))["profile"]
    assert "password" not in profile["fingerprint"]["proxy"]
    assert profile["fingerprint"]["proxy"]["pw_set"] is True
    assert "cookie_json" not in profile


# ---------------------------------------------------------------------------
# (d) Export: no password value, re-import fields kept
# ---------------------------------------------------------------------------

def test_export_strips_top_level_proxy_password(seeded):
    _srv, routes = seeded
    fn = routes[("/api/profiles/export", "POST")]
    resp = fn(_request("admin"), {"names": ["leak-p"]})
    body = json.loads(resp.body)
    _assert_no_secrets({**body, "profiles": [
        {k: v for k, v in p.items() if k != "cookie_json"}
        for p in body["profiles"]]})
    assert PASSWORD not in resp.body.decode()
    exported = body["profiles"][0]
    proxy = exported["proxy"]
    assert proxy["host"] == "203.0.113.20"
    assert proxy["port"] == 1081
    assert proxy["type"] == "socks5"
    assert proxy["username"] == "proxyuser"
    assert "password" not in proxy


def test_export_strips_nested_fingerprint_proxy_password(seeded):
    srv, routes = seeded
    # A persona whose fingerprint ALSO carries a proxy (legacy shape).
    srv._profile_manager.update(
        "leak-p", fingerprint={"proxy": dict(PROXY)})
    fn = routes[("/api/profiles/export", "POST")]
    resp = fn(_request("admin"), {"names": ["leak-p"]})
    assert PASSWORD not in resp.body.decode()


# ---------------------------------------------------------------------------
# Item 23: drive/status exposes only the requested profile's own info
# ---------------------------------------------------------------------------

def test_drive_status_lists_no_other_sessions(seeded):
    _srv, routes = seeded
    from src.api import v1 as v1mod
    v1mod._stores.clear()
    registry = v1mod.get_drive_registry()

    class _Session:
        pass

    # Register two foreign sessions directly in the registry's store
    # so names() would list them if the endpoint still leaked them.
    registry._sessions["other-a"] = _Session()
    registry._sessions["other-b"] = _Session()
    try:
        fn = routes[("/api/v1/profiles/{name}/drive/status", "GET")]
        out = fn("leak-p", api_key=READ_KEY)
        assert out == {"profile": "leak-p", "drive": "none"}
        text = json.dumps(out)
        assert "other-a" not in text and "other-b" not in text
        assert "sessions" not in out
    finally:
        registry._sessions.clear()
        v1mod._stores.clear()
