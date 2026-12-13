#!/usr/bin/env python3
"""Tests for the six analysis-issue fixes.

1. pc/PARHO-MUJHE.md pointed its one-time setup download at the
   suspended repo -> repointed to the backup repo, and
2. GET /api/update-check compared against the same suspended repo ->
   repointed; no tracked file may reference the suspended account any more.
3. Preferences' default startup URLs never reached the New Profile
   form (dead prefill at a nonexistent field) -> prefill now targets
   the real tabs field (#np-tabs, one URL per line).
4. The /api/users management endpoints had no dashboard UI -> sidebar
   Users modal (list / create / role / delete) wired to them.
5. Five GUI routes had no frontend caller -> bulk-assign-group,
   session-status (single + bulk) and rpa/inspect are now wired into
   the UI; the per-profile pinned-proxy route was removed (the Proxies
   modal already shows all pins via /api/proxies/pins, and the route
   returned full proxy dicts from a getter that can re-pin).
6. Orphan diag.html -> deleted, with no references left.

Runnable with pytest: ``.venv/bin/python -m pytest tests/test_issue_fixes.py``
"""

import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import pytest

REPO = os.path.join(os.path.dirname(__file__), "..")

# The suspended account name, joined at runtime so this test file
# itself never matches the repo-wide grep it performs.
NEEDLE = "protect" "vibe14"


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


def _read(rel):
    with open(os.path.join(REPO, rel), encoding="utf-8") as fh:
        return fh.read()


# ---------------------------------------------------------------------------
# Issues 1 + 2: no suspended-account reference anywhere in tracked files
# ---------------------------------------------------------------------------

def test_no_suspended_repo_in_tracked_files():
    out = subprocess.run(
        ["git", "grep", "-n", NEEDLE, "--", "."],
        cwd=REPO, capture_output=True, text=True)
    # git grep exits 1 when nothing matches.
    assert out.returncode == 1, out.stdout


def test_guide_and_update_check_point_at_backup_repo():
    guide = _read("pc/PARHO-MUJHE.md")
    assert "gta6mapx/antidetect-browser-backup" in guide
    server = _read("src/gui/server.py")
    assert "gta6mapx/antidetect-browser-backup" in server


def test_update_check_route_still_exists(gui):
    _srv, routes = gui
    assert ("/api/update-check", "GET") in routes


# ---------------------------------------------------------------------------
# Issue 4: user-management endpoints (the UI drives exactly these)
# ---------------------------------------------------------------------------

def test_users_endpoints_crud_and_guards(gui):
    srv, routes = gui
    list_fn = routes[("/api/users", "GET")]
    create_fn = routes[("/api/users", "POST")]
    delete_fn = routes[("/api/users/{username}", "DELETE")]
    role_fn = routes[("/api/users/{username}/role", "POST")]

    # First boot seeds exactly the admin user.
    users = list_fn()["users"]
    assert [u["username"] for u in users] == ["admin"]
    assert users[0]["role"] == "admin"
    assert "password" not in str(users[0]).lower()

    # Create.
    made = create_fn(srv.UserCreateBody(
        username="teammate", password="pw-12345", role="member"))
    assert made["user"]["username"] == "teammate"
    assert made["user"]["role"] == "member"
    assert [u["username"] for u in list_fn()["users"]] == [
        "admin", "teammate"]

    from fastapi import HTTPException

    # Duplicate -> 409; bad role -> 400; short password -> 400.
    # (Valid-length passwords here so each guard is isolated: the
    # >=8 rule is checked before the duplicate lookup.)
    with pytest.raises(HTTPException) as exc:
        create_fn(srv.UserCreateBody(
            username="teammate", password="pw-12345", role="member"))
    assert exc.value.status_code == 409
    with pytest.raises(HTTPException) as exc:
        create_fn(srv.UserCreateBody(
            username="other", password="pw-12345", role="root"))
    assert exc.value.status_code == 400
    with pytest.raises(HTTPException) as exc:
        create_fn(srv.UserCreateBody(
            username="other", password="x", role="member"))
    assert exc.value.status_code == 400

    # Role change works for a member; the last admin can be neither
    # demoted nor deleted.
    out = role_fn("teammate", srv.UserRoleBody(role="viewer"))
    assert out["user"]["role"] == "viewer"
    with pytest.raises(HTTPException) as exc:
        role_fn("admin", srv.UserRoleBody(role="member"))
    assert exc.value.status_code == 409
    with pytest.raises(HTTPException) as exc:
        delete_fn("admin")
    assert exc.value.status_code == 409

    # Unknown user -> 404; normal delete works.
    with pytest.raises(HTTPException) as exc:
        delete_fn("ghost")
    assert exc.value.status_code == 404
    assert delete_fn("teammate") == {"deleted": True}
    assert [u["username"] for u in list_fn()["users"]] == ["admin"]


# ---------------------------------------------------------------------------
# Issue 5: wired routes work; the removed route is gone
# ---------------------------------------------------------------------------

def test_bulk_assign_group_endpoint(gui):
    srv, routes = gui
    fn = routes[("/api/profiles/bulk-assign-group", "POST")]
    mgr = srv._profile_manager
    mgr.create_group("clients")
    mgr.create("bg-1", os="windows")
    mgr.create("bg-2", os="windows")
    try:
        res = fn({"names": ["bg-1", "bg-2", "ghost"],
                  "group_name": "clients"})
        assert res["assigned"] == 2
        assert set(res["errors"]) == {"ghost"}
        assert mgr.get("bg-1")["group_name"] == "clients"
        # Empty group name ungroups.
        res = fn({"names": ["bg-1"], "group_name": ""})
        assert res["assigned"] == 1
        assert mgr.get("bg-1")["group_name"] is None
        # Unknown group is reported per profile, not fatal.
        res = fn({"names": ["bg-2"], "group_name": "nope"})
        assert res["assigned"] == 0
        assert "bg-2" in res["errors"]
    finally:
        for n in ("bg-1", "bg-2"):
            try:
                mgr.delete(n, permanent=True)
            except KeyError:
                pass


def test_session_status_endpoints(gui):
    srv, routes = gui
    single = routes[("/api/profiles/{name}/session-status", "GET")]
    bulk = routes[("/api/profiles/session-status-bulk", "POST")]
    mgr = srv._profile_manager
    mgr.create("ss-1", os="windows")
    try:
        one = single("ss-1")
        assert one["status"] in ("never", "empty")
        out = bulk({"names": ["ss-1", "ghost"]})
        assert out["statuses"]["ss-1"]["status"] == one["status"]
        assert out["statuses"]["ghost"]["status"] == "error"
    finally:
        mgr.delete("ss-1", permanent=True)


def test_pinned_proxy_route_removed_but_pins_list_kept(gui):
    _srv, routes = gui
    assert ("/api/profiles/{name}/pinned-proxy", "GET") not in routes
    assert ("/api/proxies/pins", "GET") in routes
    assert ("/api/rpa/inspect", "POST") in routes


# ---------------------------------------------------------------------------
# Issues 3–6: frontend wiring (grep-verifiable)
# ---------------------------------------------------------------------------

def test_frontend_wiring():
    js = _read("src/gui/static/app.js")
    html = _read("src/gui/static/index.html")

    # Issue 3: dead prefill gone; the real tabs field is prefilled in
    # the newline format its submit path splits on.
    assert "np-startup-urls" not in js
    assert '$("np-tabs").value = p.default_startup_urls.replace(/;/g, "\\n")' in js
    assert 'id="np-tabs"' in html

    # Issue 4: Users sidebar item + modal + endpoint calls.
    assert 'id="nav-users"' in html and 'id="modal-users"' in html
    assert '"/api/users"' in js

    # Issue 5: bulk group modal, session surfaces, RPA inspect pane.
    assert 'id="modal-bulk-group"' in html
    assert 'id="bulk-move-group"' in html and 'id="bulk-session"' in html
    assert "/api/profiles/bulk-assign-group" in js
    assert "/api/profiles/session-status-bulk" in js
    assert "/api/rpa/inspect" in js and 'id="btn-rpa-inspect"' in html

    # No duplicate element ids after the additions.
    import re
    from collections import Counter
    ids = re.findall(r'id="([^"]+)"', html)
    assert [i for i, c in Counter(ids).items() if c > 1] == []


def test_diag_html_deleted_and_unreferenced():
    assert not os.path.exists(
        os.path.join(REPO, "src/gui/static/diag.html"))
    for rel in ("src/gui/static/index.html", "src/gui/static/app.js",
                "src/gui/server.py"):
        assert "diag.html" not in _read(rel)
