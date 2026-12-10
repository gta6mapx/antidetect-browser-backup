#!/usr/bin/env python3
"""Regression: v1 GET /profiles/{name} must return the profile's proxy
— shaped, never raw.

Bug 1 (found Dec 9, 2026): v1's ``_view()`` calls the dashboard's
``profile_view`` hook with the persona dict, but the adapter
``_v1_profile_view`` treated its argument as a profile NAME and
called ``manager.get(dict)``. That raised, ``_view()`` swallowed it
and returned the minimal fallback view (name/os/engine/client_tag) —
so the endpoint never returned the proxy at all, and a remote check
of the profile's proxy wrongly read "no proxy".

Bug 2 (Phase 3, Dec 10, 2026): the adapter fix overshot — it returned
the RAW persona, leaking the plaintext proxy password and the stored
``cookie_json`` to any key holding only ``profiles:read`` (audit §C.1).
The adapter now returns the shaped public view: proxy host/port/type/
username present, password and cookie payload absent everywhere.

Runnable with pytest: ``.venv/bin/python -m pytest tests/test_v1_profile_view.py``
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import pytest


@pytest.fixture()
def gui(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)  # rebind module-level managers to the temp home
    app = srv.create_app()
    fn = None
    for r in app.routes:
        if getattr(r, "path", "") == "/api/v1/profiles/{name}" and "GET" in (
                getattr(r, "methods", set()) or set()):
            fn = r.endpoint
            break
    assert fn is not None
    return srv, fn


PROXY = {"type": "socks5", "host": "203.0.113.10", "port": 1080,
         "username": "user1", "password": "pw1-secret-value"}
COOKIE_JSON = '[{"name": "sess", "value": "cookie-secret-value"}]'


def _seed_with_cookie(srv, name="p1"):
    srv._profile_manager.create(name, os="windows", proxy=dict(PROXY))
    with srv._profile_manager._connect() as conn:
        conn.execute(
            "UPDATE profiles SET cookie_json = ? WHERE name = ?",
            (COOKIE_JSON, name))


def test_v1_get_profile_returns_proxy(gui):
    srv, fn = gui
    srv._profile_manager.create("p1", os="windows", proxy=dict(PROXY))
    view = fn("p1", api_key={"scopes": ["profiles:read"]})
    proxy = view["profile"].get("proxy")
    assert proxy is not None, "v1 profile view dropped the proxy"
    assert proxy["type"] == "socks5"
    assert proxy["host"] == "203.0.113.10"
    assert proxy["port"] == 1080
    assert proxy["username"] == "user1"
    assert view["profile"]["engine"] == "camoufox"


def test_v1_get_profile_without_proxy(gui):
    srv, fn = gui
    srv._profile_manager.create("p2", os="windows")
    view = fn("p2", api_key={"scopes": ["profiles:read"]})
    assert view["profile"].get("proxy") is None
    assert view["profile"]["name"] == "p2"


def test_v1_get_profile_leaks_no_secrets(gui):
    """Phase 3: the shaped view carries neither the proxy password nor
    the stored cookie payload — checked against the serialized JSON
    text, not just key absence."""
    srv, fn = gui
    _seed_with_cookie(srv)
    view = fn("p1", api_key={"scopes": ["profiles:read"]})
    text = json.dumps(view)
    assert "pw1-secret-value" not in text
    assert "cookie-secret-value" not in text
    assert "cookie_json" not in text
    assert "password" not in text
    # The stored persona itself is untouched (launch/edit still get
    # the real values from the manager).
    persona = srv._profile_manager.get("p1")
    assert persona["proxy"]["password"] == "pw1-secret-value"
    assert persona["cookie_json"] == COOKIE_JSON
