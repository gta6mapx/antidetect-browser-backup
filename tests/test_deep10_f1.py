#!/usr/bin/env python3
"""Deep10 lane F1 (server/API+security) regressions.

Live-probe style: real dashboard app on a temp ANTIDETECT_HOME with
admin/member/viewer + API keys. Canaries only, no real credentials.
Covers lane1 #1-31 + lane7 H1/M1-M5/L1-L8 fix points that are
deterministically testable without a browser/Windows.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401

import pytest

CANARY = "CANARY-F1-9d2e"


@pytest.fixture()
def gui(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)
    from src.api import v1 as _v1
    _v1._stores.clear()
    import src.api as _api
    _api._bearer_store = None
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

    return srv, client_for, app


def _key(srv, scopes, name="k1", expires_days=None):
    from src.api import v1
    raw, _rec = v1.get_key_store().issue(
        name, scopes, expires_days=expires_days)
    return {"Authorization": "Bearer " + raw}


# ---------------------------------------------------------- lane1 #1/#2/#3
def test_trash_purge_refuses_live_profile(gui):
    srv, client_for, _app = gui
    adm, mem = client_for("adm"), client_for("mem")
    assert adm.post("/api/profiles",
                    json={"name": "victim"}).status_code == 201
    # Member: admin-only now. Admin: live profile still refused.
    assert mem.delete("/api/trash/victim").status_code == 403
    assert adm.delete("/api/trash/victim").status_code == 409
    assert adm.get("/api/profiles/victim").status_code == 200


def test_member_import_cookie_and_identity_overrides(gui):
    srv, client_for, _app = gui
    adm, mem = client_for("adm"), client_for("mem")
    body = {"profiles": [{
        "name": "imp1", "cookie_json": CANARY,
        "validator_override": True, "canvas_seed": 123,
        "group_name": "NoSuchGroup"}]}
    resp = mem.post("/api/profiles/import", json=body)
    assert resp.status_code == 201
    assert resp.json()["created"] == []
    assert adm.get("/api/profiles/imp1").status_code == 404
    # Admin import: group validated, overrides dropped.
    resp = adm.post("/api/profiles/import", json={"profiles": [{
        "name": "imp2", "validator_override": True,
        "canvas_seed": 123}]})
    assert resp.json()["created"], resp.text
    persona = srv._profile_manager.get("imp2")
    assert not persona.get("validator_override")
    assert persona.get("canvas_seed") != 123


def test_trashed_profile_refused_v1_and_compat(gui):
    srv, client_for, _app = gui
    adm = client_for("adm")
    assert adm.post("/api/profiles",
                    json={"name": "trashme"}).status_code == 201
    srv._profile_manager.delete("trashme")  # soft -> trash
    from fastapi.testclient import TestClient
    anon = TestClient(_app, raise_server_exceptions=False,
                      client=("127.0.0.1", 12345),
                      base_url="http://127.0.0.1")
    hdr = _key(srv, ["profiles:read", "profiles:write",
                     "profiles:drive", "profiles:launch"])
    assert anon.get("/api/v1/profiles/trashme",
                    headers=hdr).status_code == 409
    assert anon.patch("/api/v1/profiles/trashme", headers=hdr,
                      json={"client_tag": "x"}).status_code == 409
    assert anon.get("/api/v1/profiles/trashme/status",
                    headers=hdr).status_code == 409
    assert anon.post("/api/v1/profiles/trashme/drive/open",
                     headers=hdr).status_code == 409
    assert anon.get("/api/v1/profiles/trashme/extensions",
                    headers=hdr).status_code == 409
    # Compat facade: enable, trashed resolves to not-found.
    from src.api import adspower_compat as compat
    compat.set_enabled(True)
    r = anon.get("/api/v1/browser/active?user_id=trashme")
    assert r.json()["code"] == -1
    r = anon.post("/api/v2/browser-profile/delete-cache",
                  json={"profile_id": ["trashme"]})
    assert r.json()["data"]["cleared"] == []


# ------------------------------------------------------------- lane7 H1
def test_facade_host_forgery_and_forwarding_refused(gui):
    srv, client_for, _app = gui
    adm = client_for("adm")
    assert adm.post("/api/profiles",
                    json={"name": "facade1"}).status_code == 201
    from src.api import adspower_compat as compat
    compat.set_enabled(True)
    from fastapi.testclient import TestClient
    anon = TestClient(_app, raise_server_exceptions=False,
                      client=("127.0.0.1", 12345),
                      base_url="http://127.0.0.1")
    # Direct loopback works.
    assert anon.get("/api/v1/user/list").status_code == 200
    # Forged Host behind a proxy + forwarding headers: refused.
    r = anon.get("/api/v1/user/list", headers={
        "host": "127.0.0.1", "x-forwarded-for": "100.64.0.9",
        "x-forwarded-host": "pc.tailnet.ts.net"})
    assert r.status_code == 403
    r = anon.get("/api/v1/user/list",
                 headers={"tailscale-user-login": "someone"})
    assert r.status_code == 403
    # Strict Host parse: trailing junk is not loopback.
    r = anon.get("/api/v1/user/list", headers={"host": "[::1]junk"})
    assert r.status_code == 403
    r = anon.get("/api/v1/user/list", headers={"host": "evil.example"})
    assert r.status_code == 403


def test_compat_rename_no_plaintext_secrets(gui):
    srv, client_for, _app = gui
    adm = client_for("adm")
    srv._profile_manager.create(
        "ren1", cookie_json=CANARY,
        proxy={"type": "http", "host": "h", "port": 8080,
               "username": "u", "password": CANARY})
    from src.api import adspower_compat as compat
    compat.set_enabled(True)
    from fastapi.testclient import TestClient
    anon = TestClient(_app, raise_server_exceptions=False,
                      client=("127.0.0.1", 12345),
                      base_url="http://127.0.0.1")
    r = anon.post("/api/v1/user/update",
                  json={"user_id": "ren1", "name": "ren2"})
    assert r.json()["code"] == 0, r.text
    raw = open(srv._profile_manager.db_path, "rb").read()
    assert CANARY.encode() not in raw
    assert srv._profile_manager.get("ren2")["cookie_json"] == CANARY


# ------------------------------------------------------- lane1 #4 pin sync
def test_v1_proxy_edit_syncs_sticky_pin(gui):
    srv, client_for, _app = gui
    adm = client_for("adm")
    srv._proxy_manager.add("px-a", "1.2.3.4", 8080)
    srv._proxy_manager.add("px-b", "5.6.7.8", 8080)
    assert adm.post("/api/profiles", json={
        "name": "pin1", "proxy_name": "px-a"}).status_code == 201
    pool = srv._proxy_manager.sticky_pool
    assert pool.pinned_name("pin1") == "px-a"
    from fastapi.testclient import TestClient
    anon = TestClient(_app, raise_server_exceptions=False,
                      client=("127.0.0.1", 12345),
                      base_url="http://127.0.0.1")
    hdr = _key(srv, ["profiles:write"])
    r = anon.patch("/api/v1/profiles/pin1", headers=hdr,
                   json={"proxy_name": "px-b"})
    assert r.status_code == 200, r.text
    assert pool.pinned_name("pin1") == "px-b"
    r = anon.patch("/api/v1/profiles/pin1", headers=hdr,
                   json={"proxy_name": ""})
    assert r.status_code == 200
    assert pool.pinned_name("pin1") is None


# ---------------------------------------------- lane1 #6/#7/#8, lane7 M3/M5
def test_session_status_space_name_and_viewer_surface(gui, tmp_path):
    srv, client_for, _app = gui
    adm, view = client_for("adm"), client_for("view")
    assert adm.post("/api/profiles",
                    json={"name": "gta6 germany"}).status_code == 201
    from src import paths
    pdir = paths.profile_dir("gta6 germany")
    os.makedirs(pdir, exist_ok=True)
    with open(os.path.join(pdir, "cookies.sqlite"), "wb") as fh:
        fh.write(b"x" * 4096)
    r = adm.get("/api/profiles/gta6 germany/session-status")
    assert r.json()["status"] != "never"
    # Viewer trimmed surface.
    for path in ("/api/profiles/gta6 germany/totp",
                 "/api/profiles/gta6 germany/relay-status",
                 "/api/profiles/gta6 germany/cache",
                 "/api/proxies/pins", "/api/proxies/pool-stats",
                 "/api/rpa/recipes", "/api/update-check",
                 "/api/geoip/8.8.8.8", "/openapi.json"):
        assert view.get(path).status_code == 403, path
    # Viewer CAN change its own password.
    r = view.post("/api/me/password", json={
        "current_password": "view-pw1234",
        "new_password": "view-new-pw1234"})
    assert r.status_code == 200, r.text


def test_member_admin_gates(gui):
    srv, client_for, _app = gui
    mem = client_for("mem")
    assert mem.get("/api/activity").status_code == 403
    assert mem.post("/api/migrate/adspower/full-session",
                    json={"profile_id": "x"}).status_code == 403
    assert mem.post("/api/browsers/download/camoufox").status_code == 403
    assert mem.post("/api/rpa/recipes",
                    json={"name": "r"}).status_code == 403
    assert mem.post("/api/scraper/check", json={
        "host": "127.0.0.1", "port": 9}).status_code == 403
    assert mem.post("/api/sync/navigate", json={
        "session_id": "x",
        "url": "http://0177.0.0.1:8765/"}).status_code == 400


# ------------------------------------------- lane1 #9/#10/#11, lane7 L2/L8
def test_webhook_secret_returned_once_and_key_expiry(gui):
    srv, client_for, _app = gui
    adm = client_for("adm")
    r = adm.post("/api/v1/webhooks",
                 json={"url": "https://example.com/hook"})
    assert r.status_code == 201, r.text
    assert r.json()["webhook"].get("secret")
    listed = adm.get("/api/v1/webhooks").json()["webhooks"]
    assert all("secret" not in w for w in listed)
    r = adm.post("/api/v1/keys", json={
        "name": "exp1", "scopes": ["profiles:read"],
        "expires_days": 1})
    assert r.status_code == 201, r.text
    assert r.json()["record"]["expires_at"]
    # Unknown fields refused, not silently dropped.
    assert adm.put("/api/profiles/whatever",
                   json={"nonexistent_field_xyz": 1}).status_code == 422
    assert adm.post("/api/v1/keys", json={
        "name": "exp2", "bogus": 1}).status_code == 422


def test_preferences_atomic(gui):
    srv, client_for, _app = gui
    adm = client_for("adm")
    r = adm.post("/api/preferences", json={"preferences": {
        "default_os": "linux",
        "adspower_base_url": "https://evil.example"}})
    assert r.status_code == 400
    prefs = adm.get("/api/preferences").json()["preferences"]
    assert prefs.get("default_os") != "linux"
    r = adm.post("/api/preferences", json={"preferences": {
        "default_startup_urls": "file:///etc/passwd"}})
    assert r.status_code == 400


# ------------------------------------------------------------- unit-level
def test_agent_guard_aton_spellings():
    from src.agent_guard import GuardError, check_url
    for url in ("http://0177.0.0.1:8765/", "http://0x7f.0.0.1/",
                "http://127.1/", "http://0x7f.1/", "http://0177.1/",
                "http://127.0.1/", "http://2130706433/"):
        with pytest.raises(GuardError):
            check_url(url)
    assert check_url("https://example.com/").startswith("https://")


def test_redact_dict_and_bearer():
    from src.app_logging import redact
    out = redact("{'password': '%s'} Authorization: Bearer %s"
                 % (CANARY, CANARY))
    assert CANARY not in out


def test_cli_mask_secrets_recursive():
    from src.cli import _mask_secrets
    out = _mask_secrets({"cookie_json": CANARY, "proxy": {
        "password": CANARY, "change_ip_url": CANARY, "host": "h"}})
    assert CANARY not in str(out)


def test_keys_empty_and_duplicate_scopes(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.api.keys import ApiKeyStore
    store = ApiKeyStore(str(tmp_path / "api.db"))
    with pytest.raises(ValueError):
        store.issue("empty", [])
    _raw, rec = store.issue(
        "dup", ["profiles:read", "profiles:read"])
    assert rec["scopes"] == ["profiles:read"]


def test_v1_read_scope_cannot_probe(gui):
    srv, client_for, _app = gui
    srv._proxy_manager.add("px-r", "1.2.3.4", 8080)
    from fastapi.testclient import TestClient
    anon = TestClient(_app, raise_server_exceptions=False,
                      client=("127.0.0.1", 12345),
                      base_url="http://127.0.0.1")
    hdr = _key(srv, ["profiles:read"])
    assert anon.post("/api/v1/proxies/px-r/check",
                     headers=hdr).status_code == 403
    assert anon.get("/api/v1/migrate/adspower/profiles",
                    headers=hdr).status_code == 403
