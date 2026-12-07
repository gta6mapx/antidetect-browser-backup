#!/usr/bin/env python3
"""Tests for ``platform_acct`` in the GET /api/profiles list response.

Phase-2 dashboard fix (audit B5): the profiles table's Platform column
was hardcoded to "—" in renderTable() because the list view
(``_profile_view``) never carried the profile's platform account, even
though the value exists on the persona (set from the Edit dialog's
Platform tab). The list view now includes ``platform_acct`` so the
column can render it. These tests drive the real GUI endpoint function
against a temp home, following tests/test_profiles_tag_filter.py's
harness pattern.

Runnable with pytest: ``.venv/bin/python -m pytest tests/test_profiles_platform_column.py``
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
        if getattr(r, "path", "") == "/api/profiles" and "GET" in (
                getattr(r, "methods", set()) or set()):
            fn = r.endpoint
            break
    assert fn is not None
    return srv, fn


NAMES = ["plat-fb", "plat-none"]


@pytest.fixture()
def seeded(gui):
    srv, fn = gui
    mgr = srv._profile_manager
    mgr.create("plat-fb", os="windows")
    mgr.create("plat-none", os="windows")
    # platform_acct is a top-level column (same write path the GUI's
    # PUT /api/profiles/{name} endpoint uses).
    with mgr._connect() as conn:
        conn.execute(
            "UPDATE profiles SET platform_acct = ? WHERE name = ?",
            ("facebook", "plat-fb"))
    yield srv, fn
    for name in NAMES:
        try:
            mgr.delete(name, permanent=True)
        except KeyError:
            pass


def test_list_view_carries_platform_acct(seeded):
    _srv, fn = seeded
    data = fn()
    by_name = {p["name"]: p for p in data["profiles"]}
    assert by_name["plat-fb"]["platform_acct"] == "facebook"
    assert by_name["plat-none"]["platform_acct"] is None


def test_platform_acct_key_always_present(seeded):
    _srv, fn = seeded
    data = fn()
    assert data["profiles"], "expected seeded profiles in the list"
    for p in data["profiles"]:
        assert "platform_acct" in p
