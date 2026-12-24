#!/usr/bin/env python3
"""Lane D: analytics numbers must agree with the rest of the dashboard
and with each other (external-lock running, cache coherence, disk
trash/avg, engine aliases, session-error issues, UI omissions).

Runnable: ``.venv/bin/python -m pytest tests/test_lane_d_analytics_numbers.py``
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401

import pytest

REPO = os.path.join(os.path.dirname(__file__), "..")


@pytest.fixture()
def gui(tmp_path, monkeypatch):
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
    app = srv.create_app()
    routes = {}
    for r in app.routes:
        for m in (getattr(r, "methods", set()) or set()):
            routes[(getattr(r, "path", ""), m)] = r.endpoint
    return srv, routes, paths


def _analytics(routes, **kw):
    return routes[("/api/analytics/overview", "GET")](**kw)


def test_external_lock_profile_counts_running(gui, monkeypatch):
    """Profiles page passes names to _live_status_map so an orphan /
    external browser counts running; analytics did not, so the same
    profile read running there and stopped here."""
    srv, routes, _paths = gui
    srv._profile_manager.create("ext-p")
    srv._profile_manager.create("plain-p")
    monkeypatch.setattr(
        srv, "_external_lock_info",
        lambda name: {"owner": "external"} if name == "ext-p" else None)
    data = _analytics(routes)
    assert data["profiles"]["total"] == 2
    assert data["profiles"]["running"] == 1
    assert data["profiles"]["stopped"] == 1
    # Cached path must agree too.
    data2 = _analytics(routes)
    assert data2["profiles"]["running"] == 1


def test_cache_stays_coherent_when_profile_added(gui):
    """Within the 60s cache window the total was refreshed but
    gmail/sessions/engines denominators stayed at the old fleet, so
    the page's own numbers did not add up."""
    srv, routes, _paths = gui
    srv._profile_manager.create("one-p")
    first = _analytics(routes)
    assert first["profiles"]["total"] == 1
    srv._profile_manager.create("two-p")
    data = _analytics(routes)
    assert data["profiles"]["total"] == 2
    assert data["gmail"]["total"] == 2
    assert sum(data["sessions"].values()) == 2
    assert sum(data["engines"].values()) == 2
    assert data["trust"]["total"] == 2


def test_refresh_forces_recompute(gui):
    """The Refresh button must be able to bypass the 60s cache."""
    srv, routes, _paths = gui
    srv._profile_manager.create("one-p")
    first = _analytics(routes)
    assert first["groups"]["total"] == 0
    srv._profile_manager.create_group("grp-a")
    forced = _analytics(routes, refresh=True)
    assert forced["cached"] is False
    assert forced["groups"]["total"] == 1


def test_disk_includes_trash_and_avg_per_profile_with_dir(gui):
    """Disk Used excluded trashed profile dirs (still on disk) and
    avg divided by all profiles incl. never-launched ones with no
    dir, understating both numbers."""
    srv, routes, paths = gui
    srv._profile_manager.create("live-p")
    srv._profile_manager.create("never-p")
    srv._profile_manager.create("trash-p")
    live_dir = str(paths.profile_dir("live-p"))
    os.makedirs(live_dir, exist_ok=True)
    with open(os.path.join(live_dir, "blob.bin"), "wb") as fh:
        fh.write(b"x" * (2 * 1024 * 1024))
    trash_dir = str(paths.profile_dir("trash-p"))
    os.makedirs(trash_dir, exist_ok=True)
    with open(os.path.join(trash_dir, "blob.bin"), "wb") as fh:
        fh.write(b"x" * (3 * 1024 * 1024))
    srv._profile_manager.delete("trash-p")  # soft delete -> trash
    data = _analytics(routes)
    assert data["profiles"]["total"] == 2  # trash not a live profile
    assert data["disk"]["trash_mb"] == pytest.approx(3.0, abs=0.2)
    assert data["disk"]["total_mb"] == pytest.approx(5.0, abs=0.2)
    # avg over profiles that actually have a dir (live-p only here:
    # never-p has none), live bytes only.
    assert data["disk"]["profiles_with_dir"] == 1
    assert data["disk"]["avg_mb"] == pytest.approx(2.0, abs=0.2)


def test_engine_aliases_fold_to_canonical(gui, monkeypatch):
    """A profile stored with an engine alias (chromium, e.g. a legacy
    or imported row) split the Engines bars from patchright, the
    same engine."""
    srv, routes, _paths = gui
    srv._profile_manager.create("alias-p")
    srv._profile_manager.create("canon-p", engine="patchright")
    real_list = srv._profile_manager.list

    def aliased(*a, **k):
        rows = [dict(p) for p in real_list(*a, **k)]
        for p in rows:
            if p["name"] == "alias-p":
                p["engine"] = "chromium"
        return rows

    monkeypatch.setattr(srv._profile_manager, "list", aliased)
    data = _analytics(routes)
    assert data["engines"] == {"patchright": 2}


def test_session_error_still_reports_launch_error(gui, monkeypatch):
    """When the session audit errored, the loop `continue`d before
    the launch-error check, so that profile's launch error vanished
    from Issues."""
    srv, routes, _paths = gui
    srv._profile_manager.create("real-p")
    real_list = srv._profile_manager.list
    ghost = dict(real_list()[0], name="ghost-p")
    monkeypatch.setattr(srv._profile_manager, "list",
                        lambda *a, **k: [ghost])
    with srv._running_lock:
        srv._running["ghost-p"] = {"status": "failed",
                                   "error": "proxy refused"}
    try:
        data = _analytics(routes)
    finally:
        with srv._running_lock:
            srv._running.clear()
    assert data["sessions"]["error"] == 1
    launch_errors = [i for i in data["issues"]
                     if i["type"] == "launch_error"]
    assert launch_errors and launch_errors[0]["profile"] == "ghost-p"


def test_analytics_ui_shows_every_bucket():
    """Hero line omitted stopping/other and the session donut/legend
    omitted error, so displayed buckets could sum below the total
    with no explanation. Issue list cap (50) was silent too."""
    with open(os.path.join(REPO, "src/gui/static/app.js"),
              encoding="utf-8") as fh:
        js = fh.read()
    start = js.index("async function renderAnalytics(")
    end = js.index('if ($("analytics-refresh"))', start)
    body = js[start:end]
    assert "stopping" in body
    assert "s.error" in body
    assert "more" in body  # "+N more" when issues list is capped
    # Refresh button forces a recompute past the 60s cache.
    assert "renderAnalytics(true)" in js
    assert "?refresh=1" in js
