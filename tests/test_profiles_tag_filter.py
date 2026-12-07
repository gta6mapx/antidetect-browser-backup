#!/usr/bin/env python3
"""Tests for server-side tag filtering + tag counts on GET /api/profiles.

Phase-1 dashboard fix (audit A2/A1): the sidebar tag list used to be
computed from the current 100-row page only, so counts were wrong and
profiles past page 1 were invisible to tag filtering. The list endpoint
now accepts a ``tag`` query param (with ``__untagged__`` selecting
tagless profiles) and always returns ``tag_counts`` across ALL
profiles. These tests drive the real GUI endpoint function against a
temp home, following tests/test_scale_p11.py's harness pattern.

Runnable with pytest: ``.venv/bin/python -m pytest tests/test_profiles_tag_filter.py``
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


NAMES = ["tag-alpha-1", "tag-alpha-2", "tag-beta-1",
         "tag-none-1", "tag-none-2", "tag-none-3"]


@pytest.fixture()
def seeded(gui):
    srv, fn = gui
    mgr = srv._profile_manager
    mgr.create("tag-alpha-1", os="windows", client_tag="alpha")
    mgr.create("tag-alpha-2", os="windows", client_tag="alpha")
    mgr.create("tag-beta-1", os="windows", client_tag="beta")
    mgr.create("tag-none-1", os="windows")
    mgr.create("tag-none-2", os="windows")
    mgr.create("tag-none-3", os="windows")
    yield srv, fn
    for name in NAMES:
        try:
            mgr.delete(name, permanent=True)
        except KeyError:
            pass


def test_tag_counts_cover_all_profiles(seeded):
    _srv, fn = seeded
    data = fn()
    assert data["tag_counts"] == {
        "alpha": 2, "beta": 1, "__untagged__": 3}
    assert data["total"] == 6


def test_tag_filter_exact_match(seeded):
    _srv, fn = seeded
    data = fn(tag="alpha")
    assert data["total"] == 2
    assert [p["name"] for p in data["profiles"]] == [
        "tag-alpha-1", "tag-alpha-2"]
    # Counts stay global even while a filter is active.
    assert data["tag_counts"]["beta"] == 1
    assert data["tag_counts"]["__untagged__"] == 3


def test_tag_filter_untagged_magic_value(seeded):
    _srv, fn = seeded
    data = fn(tag="__untagged__")
    assert data["total"] == 3
    assert all(p["client_tag"] is None for p in data["profiles"])


def test_tag_filter_unknown_tag_is_empty(seeded):
    _srv, fn = seeded
    data = fn(tag="no-such-tag")
    assert data["total"] == 0
    assert data["profiles"] == []


def test_tag_filter_combines_with_search_and_pagination(seeded):
    _srv, fn = seeded
    data = fn(tag="alpha", search="alpha-2")
    assert data["total"] == 1
    assert data["profiles"][0]["name"] == "tag-alpha-2"
    # Pagination still applies after filtering.
    page2 = fn(tag="__untagged__", page=2, page_size=2)
    assert page2["total"] == 3
    assert page2["total_pages"] == 2
    assert len(page2["profiles"]) == 1


def test_no_tag_param_is_backward_compatible(seeded):
    _srv, fn = seeded
    data = fn(page=1, page_size=4)
    assert data["total"] == 6
    assert len(data["profiles"]) == 4
    assert "tag_counts" in data
