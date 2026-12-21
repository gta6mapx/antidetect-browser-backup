#!/usr/bin/env python3
"""Integration gaps after the 4 fix lanes (Dec 21):

1. Bulk proxy preview: supplied proxies/proxy_text/proxy_names
   that parse to nothing must refuse (400), never silently draw
   from the spare pool; None (spare pool) only when nothing was
   supplied. Sync start passes lock_map via create() param, not
   the manager-global.
2. Create over a trashed name: plain create refuses with a
   clear trash message (UI toast shows it verbatim); purge+
   recreate only on explicit purge_trashed=true, admin only.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import src._vendor  # noqa: F401
import pytest


@pytest.fixture()
def gui(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    monkeypatch.setenv("ANTIDETECT_BACKUP_SCHEDULER", "0")
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)
    srv._login_failures.clear()
    app = srv.create_app()
    for name, role in (("adm", "admin"), ("mem", "member")):
        srv._user_store.create_user(name, name + "-pw1234", role=role)
    from fastapi.testclient import TestClient

    def client_for(name):
        tc = TestClient(app, raise_server_exceptions=False)
        resp = tc.post("/api/login", json={
            "username": name, "password": name + "-pw1234"})
        assert resp.status_code == 200, resp.text
        return tc
    return srv, client_for


def test_preview_supplied_invalid_never_uses_spares(gui):
    srv, cf = gui
    adm = cf("adm")
    assert adm.post("/api/profiles",
                    json={"name": "p1"}).status_code == 201
    r = adm.post("/api/proxy-tools/spares",
                 json={"proxy_text": "10.9.0.1:8080"})
    assert r.status_code == 201, r.text
    # Supplied but unparseable -> 400, spare untouched.
    for payload in ({"proxy_text": "not-a-proxy"},
                    {"proxies": ["garbage"]},
                    {"proxy_names": ["no-such-saved-proxy"]}):
        r = adm.post("/api/proxy-tools/preview",
                     json={"mode": "assign_pool", "names": ["p1"],
                           **payload})
        assert r.status_code == 400, (payload, r.text)
    # Nothing supplied (UI sends empty proxy_text) -> spare pool.
    r = adm.post("/api/proxy-tools/preview",
                 json={"mode": "assign_pool", "names": ["p1"],
                       "proxy_text": ""})
    assert r.status_code == 200, r.text
    assert r.json()["rows"][0]["target"]["host"] == "10.9.0.1"


def test_create_over_trashed_refuses_then_explicit_purge(gui):
    srv, cf = gui
    adm, mem = cf("adm"), cf("mem")
    assert adm.post("/api/profiles",
                    json={"name": "victim"}).status_code == 201
    assert adm.delete("/api/profiles/victim").status_code == 200
    # Plain create: clear trash message, trash untouched.
    r = adm.post("/api/profiles", json={"name": "victim"})
    assert r.status_code == 409, r.text
    assert "is in trash" in r.text
    assert srv._profile_manager.get("victim")["deleted_at"] is not None
    # Member cannot purge through create (admin-only purge).
    r = mem.post("/api/profiles",
                 json={"name": "victim", "purge_trashed": True})
    assert r.status_code == 403, r.text
    assert srv._profile_manager.get("victim")["deleted_at"] is not None
    # Explicit confirm (admin) purges + recreates fresh.
    r = adm.post("/api/profiles",
                 json={"name": "victim", "purge_trashed": True})
    assert r.status_code == 201, r.text
    assert srv._profile_manager.get("victim")["deleted_at"] is None


def test_sync_start_passes_lock_map_param(gui, monkeypatch):
    srv, cf = gui
    adm = cf("adm")
    for n in ("master1", "fol1"):
        assert adm.post("/api/profiles",
                        json={"name": n}).status_code == 201
    seen = {}

    def fake_create(master, followers, headless=True,
                    typing_enabled=True, lock_map=None):
        seen.update(master=master, followers=followers,
                    lock_map=lock_map)
        return "sess-test"

    monkeypatch.setattr(srv._sync_manager, "create", fake_create)
    monkeypatch.setattr(srv._sync_manager, "status",
                        lambda sid=None: {"state": "running",
                                          "alive": False})
    before = dict(srv._sync_manager.lock_map)
    r = adm.post("/api/sync/start",
                 json={"master": "master1", "followers": ["fol1"]})
    assert r.status_code == 201, r.text
    assert set(seen["lock_map"]) == {"master1", "fol1"}
    # Manager-global never overwritten by the endpoint.
    assert srv._sync_manager.lock_map == before
    srv._release_sync_locks("sess-test")
