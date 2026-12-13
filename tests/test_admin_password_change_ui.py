#!/usr/bin/env python3
"""Seeded-admin password-change lockout regressions (Dec 13 2026).

The middleware gate (must_change_password while <data>/.admin_seed
exists) shipped with no frontend path: /api/me did not report the
flag and app.js never called /api/me/password, so legacy installs
carrying the marker were locked out of every API with a dead error.
These tests pin the whole loop: marker -> blocked -> change ->
unblocked + marker gone, plus the dialog wiring inventory.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401

import pytest

STATIC = os.path.join(os.path.dirname(__file__), "..",
                      "src", "gui", "static")


@pytest.fixture()
def seeded(tmp_path, monkeypatch):
    """Dashboard home with a known-password admin + seed marker."""
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)
    # Known admin BEFORE create_app so first-boot seeding is a no-op,
    # then plant the legacy marker exactly as an old install has it.
    srv._user_store.create_user("admin", "seeded-pw1234", role="admin")
    srv._user_store.create_user("mem", "mem-pw1234", role="member")
    marker = srv._admin_seed_file()
    os.makedirs(os.path.dirname(marker), exist_ok=True)
    with open(marker, "w") as fh:
        fh.write("admin password must be changed\n")
    app = srv.create_app()
    from fastapi.testclient import TestClient

    def client_for(name, password):
        tc = TestClient(app, raise_server_exceptions=False)
        resp = tc.post("/api/login", json={
            "username": name, "password": password})
        assert resp.status_code == 200, resp.text
        return tc, resp.json()

    return srv, marker, client_for


def test_marker_blocks_admin_until_password_change(seeded):
    srv, marker, client_for = seeded
    adm, login_body = client_for("admin", "seeded-pw1234")
    assert login_body["must_change_password"] is True

    # Boot check reports the flag (the missing piece).
    me = adm.get("/api/me")
    assert me.status_code == 200, me.text
    assert me.json()["must_change_password"] is True

    # Everything else is refused with the gate error.
    blocked = adm.get("/api/profiles")
    assert blocked.status_code == 403, blocked.text
    assert blocked.json()["error"].startswith("must_change_password")

    # Error shapes the dialog must handle inline.
    wrong = adm.post("/api/me/password", json={
        "current_password": "not-the-password",
        "new_password": "brand-new-pw1234"})
    assert wrong.status_code == 401, wrong.text
    assert wrong.json()["error"] == "current password is wrong"
    short = adm.post("/api/me/password", json={
        "current_password": "seeded-pw1234", "new_password": "short"})
    assert short.status_code == 400, short.text
    assert "at least 8" in short.json()["error"]
    assert os.path.exists(marker)  # failures never lift the gate

    # Correct change: gate lifts, marker deleted, data loads.
    ok = adm.post("/api/me/password", json={
        "current_password": "seeded-pw1234",
        "new_password": "brand-new-pw1234"})
    assert ok.status_code == 200, ok.text
    assert not os.path.exists(marker)
    assert adm.get("/api/me").json()["must_change_password"] is False
    assert adm.get("/api/profiles").status_code == 200

    # Old password dead, new password logs in without the flag.
    from fastapi.testclient import TestClient
    tc = TestClient(srv.create_app(), raise_server_exceptions=False)
    assert tc.post("/api/login", json={
        "username": "admin",
        "password": "seeded-pw1234"}).status_code == 401
    fresh = tc.post("/api/login", json={
        "username": "admin", "password": "brand-new-pw1234"})
    assert fresh.status_code == 200, fresh.text
    assert fresh.json()["must_change_password"] is False


def test_marker_does_not_block_non_admin(seeded):
    srv, marker, client_for = seeded
    mem, login_body = client_for("mem", "mem-pw1234")
    assert login_body["must_change_password"] is False
    assert mem.get("/api/me").json()["must_change_password"] is False
    assert mem.get("/api/profiles").status_code == 200
    assert os.path.exists(marker)


def test_permanent_change_password_entry_works_without_marker(seeded):
    srv, marker, client_for = seeded
    os.unlink(marker)  # steady state: no gate
    adm, _ = client_for("admin", "seeded-pw1234")
    assert adm.get("/api/me").json()["must_change_password"] is False
    ok = adm.post("/api/me/password", json={
        "current_password": "seeded-pw1234",
        "new_password": "another-pw1234"})
    assert ok.status_code == 200, ok.text
    assert adm.get("/api/profiles").status_code == 200


def test_frontend_dialog_wiring_inventory():
    html = open(os.path.join(STATIC, "index.html"),
                encoding="utf-8").read()
    js = open(os.path.join(STATIC, "app.js"), encoding="utf-8").read()
    # Dialog + fields + permanent entry exist exactly once.
    for element_id in ("modal-change-password", "form-change-password",
                       "cp-current", "cp-new", "cp-confirm", "cp-error",
                       "cp-submit", "cp-cancel", "cp-close",
                       "btn-change-password"):
        assert html.count('id="%s"' % element_id) == 1, element_id
    assert "Change Password" in html
    # Wiring: endpoint, boot gate, blocking dismissal guards, and the
    # 401-redirect opt-out (wrong current password must not bounce
    # the dialog to /login).
    assert '"/api/me/password"' in js
    assert "must_change_password" in js
    assert "openChangePassword({ blocking: true })" in js
    assert "noAuthRedirect" in js
    assert "modal-change-password" in js
    assert "dataset.blocking" in js
    assert "submitChangePassword" in js
