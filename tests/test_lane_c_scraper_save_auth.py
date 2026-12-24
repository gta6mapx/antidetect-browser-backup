#!/usr/bin/env python3
"""Lane C: /api/scraper/save auth + save-failure regressions.

Root causes covered:
1. Role matrix must hold: anon 401, viewer 403 (read-only + scraper
   denied), member/admin may save public proxies; a member's
   loopback/private proxy is skipped (never saved), admin keeps
   full local use (existing behaviour).
2. Name generation used ``n = len(existing)`` with no collision
   check: with only ``scraped-2`` in the store (scraped-1 deleted)
   the next save generated ``scraped-2`` again, hit "already
   exists" and silently skipped — dashboard toasted
   "Saved 0 proxies" as success.
3. Proxy auth (username/password) in the payload was silently
   dropped, so an authenticated proxy was stored credential-free
   and would 407 at use time. Credentials must be preserved
   (manager encrypts at rest; list API never exposes them), and
   invalid credentials must skip the item, never save it bare.
4. Malformed payloads (proxies not a list, non-dict item, non-string
   host, bool port) raised 500 instead of 400/skip; one bad item
   must not sink valid siblings. Type case ("SOCKS5") must
   normalize like /api/scraper/check does.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import src._vendor  # noqa: F401
import pytest


@pytest.fixture()
def gui(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)
    srv._login_failures.clear()
    app = srv.create_app()
    for name, role in (("adm", "admin"), ("mem", "member"),
                       ("view", "viewer")):
        srv._user_store.create_user(name, name + "-pw1234", role=role)
    from fastapi.testclient import TestClient

    def client_for(name):
        tc = TestClient(app, raise_server_exceptions=False)
        resp = tc.post("/api/login", json={
            "username": name, "password": name + "-pw1234"})
        assert resp.status_code == 200, resp.text
        return tc
    return srv, client_for, TestClient(app, raise_server_exceptions=False)


PUBLIC = {"host": "93.184.216.10", "port": 8080, "type": "http"}


def test_scraper_save_role_matrix(gui):
    srv, cf, anon = gui
    # Anonymous: no session -> 401, nothing saved.
    r = anon.post("/api/scraper/save", json={"proxies": [PUBLIC]})
    assert r.status_code == 401
    # Viewer: read-only and scraper-denied -> 403 on save/fetch/stats.
    view = cf("view")
    assert view.post("/api/scraper/save",
                     json={"proxies": [PUBLIC]}).status_code == 403
    assert view.post("/api/scraper/fetch",
                     json={"limit": 1}).status_code == 403
    assert view.get("/api/scraper/stats").status_code == 403
    assert srv._proxy_manager.list() == []
    # Member (operator) and admin may save a public proxy.
    mem = cf("mem")
    r = mem.post("/api/scraper/save", json={"proxies": [PUBLIC]})
    assert r.status_code == 200, r.text
    assert len(r.json()["added"]) == 1 and r.json()["skipped"] == 0
    adm = cf("adm")
    r = adm.post("/api/scraper/save", json={"proxies": [
        {"host": "93.184.216.11", "port": 3128, "type": "socks5"}]})
    assert r.status_code == 200, r.text
    assert len(r.json()["added"]) == 1


def test_member_private_proxy_skipped_admin_allowed(gui):
    srv, cf, _anon = gui
    mem = cf("mem")
    r = mem.post("/api/scraper/save", json={"proxies": [
        {"host": "127.0.0.1", "port": 8765, "type": "http"},
        {"host": "192.168.1.5", "port": 8080, "type": "http"},
        PUBLIC]})
    assert r.status_code == 200, r.text
    assert len(r.json()["added"]) == 1 and r.json()["skipped"] == 2
    hosts = {p["host"] for p in srv._proxy_manager.list()}
    assert hosts == {"93.184.216.10"}
    # Admin keeps full local use (pre-existing behaviour).
    adm = cf("adm")
    r = adm.post("/api/scraper/save", json={"proxies": [
        {"host": "127.0.0.1", "port": 9999, "type": "http"}]})
    assert len(r.json()["added"]) == 1


def test_save_name_collision_after_delete(gui):
    srv, cf, _anon = gui
    # Store holds only scraped-2 (scraped-1 was deleted earlier):
    # len(existing)==1 used to regenerate "scraped-2" -> collision
    # -> silent skip, "Saved 0 proxies".
    srv._proxy_manager.add("scraped-2", "93.184.216.20", 8080)
    mem = cf("mem")
    r = mem.post("/api/scraper/save", json={"proxies": [PUBLIC]})
    assert r.status_code == 200, r.text
    assert len(r.json()["added"]) == 1, r.text
    assert r.json()["skipped"] == 0
    names = {p["name"] for p in srv._proxy_manager.list()}
    assert len(names) == 2 and "scraped-2" in names


def test_save_preserves_proxy_auth(gui):
    srv, cf, _anon = gui
    mem = cf("mem")
    r = mem.post("/api/scraper/save", json={"proxies": [
        {"host": "93.184.216.30", "port": 1080, "type": "socks5",
         "username": "lane-c-user", "password": "lane-c-pass"}]})
    assert r.status_code == 200, r.text
    assert len(r.json()["added"]) == 1
    saved = srv._proxy_manager.get(r.json()["added"][0])
    assert saved["username"] == "lane-c-user"
    assert saved["password"] == "lane-c-pass"
    # List API still never exposes credentials.
    listed = mem.get("/api/proxies").json()["proxies"]
    assert all("password" not in p and "username" not in p
               for p in listed)


def test_save_bad_auth_skips_never_saves_bare(gui):
    srv, cf, _anon = gui
    mem = cf("mem")
    # Password without username: refused at add time (fail-closed);
    # the item must be skipped, not stored unauthenticated.
    r = mem.post("/api/scraper/save", json={"proxies": [
        {"host": "93.184.216.31", "port": 1080, "type": "http",
         "password": "lane-c-pass"}]})
    assert r.status_code == 200, r.text
    assert r.json()["added"] == [] and r.json()["skipped"] == 1
    assert srv._proxy_manager.list() == []


def test_save_malformed_payloads_no_500(gui):
    srv, cf, _anon = gui
    mem = cf("mem")
    for bad in ({"proxies": "93.184.216.10:8080"},
                {"proxies": {"host": "93.184.216.10"}},
                {"proxies": 42}):
        r = mem.post("/api/scraper/save", json=bad)
        assert r.status_code == 400, (bad, r.status_code, r.text)
    # Bad items are skipped; valid siblings still save.
    r = mem.post("/api/scraper/save", json={"proxies": [
        "not-a-dict",
        {"host": 12345, "port": 8080, "type": "http"},
        {"host": "93.184.216.40", "port": True, "type": "http"},
        {"host": "93.184.216.41", "port": 8080, "type": "SOCKS5"},
        PUBLIC]})
    assert r.status_code == 200, r.text
    assert len(r.json()["added"]) == 2, r.text
    assert r.json()["skipped"] == 3
    types = {p["host"]: p["type"] for p in srv._proxy_manager.list()}
    assert types["93.184.216.41"] == "socks5"
