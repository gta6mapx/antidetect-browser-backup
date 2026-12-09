#!/usr/bin/env python3
"""Regression: v1 GET /profiles/{name} must return the full persona,
including the proxy.

Bug (found Dec 9, 2026): v1's ``_view()`` calls the dashboard's
``profile_view`` hook with the persona dict, but the adapter
``_v1_profile_view`` treated its argument as a profile NAME and
called ``manager.get(dict)``. That raised, ``_view()`` swallowed it
and returned the minimal fallback view (name/os/engine/client_tag) —
so the endpoint never returned the proxy at all, and a remote check
of the profile's proxy wrongly read "no proxy".

Runnable with pytest: ``.venv/bin/python -m pytest tests/test_v1_profile_view.py``
"""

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
         "username": "user1", "password": "pw1"}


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
