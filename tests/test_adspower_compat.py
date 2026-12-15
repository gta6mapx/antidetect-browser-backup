#!/usr/bin/env python3
"""Tests for the AdsPower Local API compatibility facade
(src/api/adspower_compat.py): envelope shape, op mapping, the
opt-in/loopback/Origin security gate, and start/stop/cookies with a
mocked launcher (no real browser; the CDP-attach experiment evidence
lives in the module docstring).

Runnable: ``.venv/bin/python -m pytest tests/test_adspower_compat.py``
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.api import adspower_compat as compat
from src.drive import DriveRegistry
from src.profiles.manager import ProfileManager


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------

class _FakeContext:
    def __init__(self):
        self.pages = []
        self._cookies = [{"name": "sid", "value": "sekrit",
                          "domain": ".example.com", "path": "/"}]

    def cookies(self, urls=None):
        return list(self._cookies)


class _FakePage:
    def __init__(self, context):
        self.url = "about:blank"
        self.context = context
        self.closed = False

    def goto(self, url, wait_until=None, timeout=None):
        self.url = url

    def title(self):
        return "Fake"

    def is_closed(self):
        return self.closed


class _FakeLaunched:
    def __init__(self, persona):
        self.persona = persona
        self.browser = _FakeContext()
        self.page = _FakePage(self.browser)
        self.browser.pages = [self.page]
        self.closed = False

    def close(self):
        self.closed = True


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    manager = ProfileManager(db_path=str(tmp_path / "profiles.db"))
    registry = DriveRegistry()
    launched = []
    dash_status = {}

    def fake_launcher(persona):
        item = _FakeLaunched(persona)
        launched.append(item)
        return item

    compat.configure(compat.CompatContext(
        lambda: manager,
        stop_profile=lambda name: dash_status.update({name: "stopped"}),
        profile_status=lambda name: dash_status.get(name, "stopped"),
        browser_launcher=fake_launcher,
        drive_registry_getter=lambda: registry,
    ))
    compat._sessions.clear()
    app = FastAPI()
    app.include_router(compat.router)
    client = TestClient(app, base_url="http://127.0.0.1:8765",
                        client=("127.0.0.1", 50000),
                        raise_server_exceptions=False)
    yield {"manager": manager, "registry": registry, "client": client,
           "launched": launched, "dash": dash_status, "tmp": tmp_path}
    for name in list(registry.names()):
        registry.close(name)
    compat._sessions.clear()


def enable(env):
    compat.set_enabled(True, manager=env["manager"])


def make_profile(env, name="alpha", engine="patchright", **kw):
    return env["manager"].create(name, engine=engine, **kw)


# ---------------------------------------------------------------------------
# Security gate
# ---------------------------------------------------------------------------

def test_toggle_off_by_default_404(env):
    make_profile(env)
    resp = env["client"].get("/status")
    assert resp.status_code == 404
    assert resp.json()["code"] == -1
    resp = env["client"].get("/api/v1/user/list")
    assert resp.status_code == 404


def test_origin_and_host_and_client_checks(env):
    enable(env)
    c = env["client"]
    assert c.get("/status").status_code == 200
    # Cross-origin browser request (CSRF): refused.
    resp = c.get("/api/v1/browser/start", params={"user_id": "x"},
                 headers={"Origin": "https://evil.example"})
    assert resp.status_code == 403
    # Loopback Origin (local tool page) is fine.
    resp = c.get("/status", headers={"Origin": "http://127.0.0.1:3000"})
    assert resp.status_code == 200
    # DNS rebinding: non-loopback Host refused even from loopback.
    resp = c.get("/status", headers={"Host": "evil.example:8765"})
    assert resp.status_code == 403
    # Sec-Fetch-Site cross-site refused.
    resp = c.get("/status", headers={"Sec-Fetch-Site": "cross-site"})
    assert resp.status_code == 403
    # POST without JSON content type refused (simple-request CSRF).
    resp = c.post("/api/v1/group/create", content="group_name=x",
                  headers={"Content-Type": "text/plain"})
    assert resp.status_code == 403


def test_non_loopback_client_refused(env):
    enable(env)
    app = FastAPI()
    app.include_router(compat.router)
    remote = TestClient(app, base_url="http://127.0.0.1:8765",
                        client=("203.0.113.9", 50000),
                        raise_server_exceptions=False)
    assert remote.get("/status").status_code == 403


def test_unknown_route_envelope(env):
    enable(env)
    resp = env["client"].get("/api/v1/browser/list")
    assert resp.status_code == 200
    body = resp.json()
    assert body["code"] == -1 and "unknown route" in body["msg"]
    resp = env["client"].post("/api/v1/user/frobnicate", json={})
    assert resp.json()["code"] == -1


# ---------------------------------------------------------------------------
# Groups / users mapping
# ---------------------------------------------------------------------------

def test_group_create_list_idempotent(env):
    enable(env)
    c = env["client"]
    r = c.post("/api/v1/group/create", json={"group_name": "Shops"})
    assert r.json() == {"code": 0, "msg": "success",
                        "data": {"id": "Shops", "group_id": "Shops",
                                 "group_name": "Shops"}}
    assert c.post("/api/v1/group/create",
                  json={"group_name": "Shops"}).json()["code"] == 0
    assert c.post("/api/v1/group/create",
                  json={"group_name": "0"}).json()["code"] == -1
    groups = c.get("/api/v1/group/list").json()["data"]["list"]
    assert {"group_id": "0", "group_name": "Ungrouped"} in groups
    assert {"group_id": "Shops", "group_name": "Shops"} in groups
    # Wrong method is an envelope error, not a 405.
    assert c.get("/api/v1/group/create").json()["code"] == -1


def test_user_create_honours_and_reports_ignored(env):
    enable(env)
    c = env["client"]
    r = c.post("/api/v1/user/create", json={
        "name": "shop-1", "group_id": "Shops", "domain_name": "amazon.de",
        "username": "u@example.com", "password": "hunter2",
        "user_proxy_config": {"proxy_type": "socks5",
                              "proxy_host": "1.2.3.4", "proxy_port": 1080,
                              "proxy_user": "pu", "proxy_password": "proxypass123"},
        "fingerprint_config": {"screen_resolution": "1920_1080",
                               "canvas": "1", "webgl": "2"},
    }).json()
    assert r["code"] == 0
    assert r["data"]["id"] == "shop-1"
    assert r["data"]["engine"] == "patchright"  # CDP-contract default
    assert "password" in r["data"]["ignored_fields"]
    assert "fingerprint_config.canvas" in r["data"]["ignored_fields"]
    assert "fingerprint_config.screen_resolution" not in \
        r["data"]["ignored_fields"]
    assert "hunter2" not in str(r) and "proxypass123" not in str(r)
    persona = env["manager"].get("shop-1")
    assert persona["group_name"] == "Shops"
    assert persona["platform_acct"] == "amazon.de"
    assert persona["screen"] == {"width": 1920, "height": 1080}
    assert persona["proxy"]["host"] == "1.2.3.4"
    assert persona["proxy"]["password"] == "proxypass123"  # stored, never returned
    # Duplicate name -> code -1.
    assert c.post("/api/v1/user/create",
                  json={"name": "shop-1"}).json()["code"] == -1
    # Blank name -> generated id.
    r2 = c.post("/api/v1/user/create", json={}).json()
    assert r2["code"] == 0 and r2["data"]["id"].startswith("adspower-")


def test_user_list_mapping_and_filters(env):
    enable(env)
    make_profile(env, "alpha")
    make_profile(env, "beta", engine="camoufox")
    env["manager"].create_group("G1")
    env["manager"].assign_group("beta", "G1")
    c = env["client"]
    rows = c.get("/api/v1/user/list").json()["data"]["list"]
    by_name = {r["name"]: r for r in rows}
    assert by_name["alpha"]["user_id"] == "alpha"
    assert by_name["alpha"]["group_id"] == "0"  # ungrouped
    assert by_name["beta"]["group_id"] == "G1"
    assert by_name["alpha"]["serial_number"].isdigit()
    assert by_name["alpha"]["created_time"] > 0
    assert by_name["alpha"]["last_open_time"] == 0
    only = c.get("/api/v1/user/list",
                 params={"group_id": "G1"}).json()["data"]["list"]
    assert [r["name"] for r in only] == ["beta"]
    serial = by_name["alpha"]["serial_number"]
    one = c.get("/api/v1/user/list",
                params={"user_id": serial}).json()["data"]["list"]
    assert [r["name"] for r in one] == ["alpha"]


def test_user_update_rename_proxy_and_no_proxy(env):
    enable(env)
    make_profile(env, "alpha")
    c = env["client"]
    r = c.post("/api/v1/user/update", json={
        "user_id": "alpha", "name": "alpha-2",
        "user_proxy_config": {"proxy_type": "http",
                              "proxy_host": "5.6.7.8", "proxy_port": 8080},
        "fakey": "JBSWY3DPEHPK3PXP",
    }).json()
    assert r["code"] == 0 and r["data"]["user_id"] == "alpha-2"
    assert "fakey" in r["data"]["ignored_fields"]
    persona = env["manager"].get("alpha-2")
    assert persona["proxy"]["host"] == "5.6.7.8"
    with pytest.raises(KeyError):
        env["manager"].get("alpha")
    r = c.post("/api/v1/user/update", json={
        "user_id": "alpha-2",
        "user_proxy_config": {"proxy_soft": "no_proxy"}}).json()
    assert r["code"] == 0
    assert env["manager"].get("alpha-2").get("proxy") is None


def test_user_delete_soft_and_locked(env):
    enable(env)
    make_profile(env, "alpha")
    make_profile(env, "beta")
    env["dash"]["beta"] = "running"  # dashboard-owned; stop hook clears
    c = env["client"]
    r = c.post("/api/v1/user/delete",
               json={"user_ids": ["alpha", "beta", "ghost"]}).json()
    assert r["code"] == 0
    assert sorted(r["data"]["deleted"]) == ["alpha", "beta"]
    assert r["data"]["not_found"] == ["ghost"]
    assert env["manager"].list() == []
    # Soft delete: recoverable from trash, data retained.
    assert {p["name"] for p in env["manager"].list_trash()} == \
        {"alpha", "beta"}


# ---------------------------------------------------------------------------
# Browser start / active / stop / cookies (mocked launcher)
# ---------------------------------------------------------------------------

def test_start_patchright_returns_real_ws(env, monkeypatch):
    enable(env)
    make_profile(env, "alpha", engine="patchright")
    monkeypatch.setattr(
        compat, "_probe_ws",
        lambda port: "ws://127.0.0.1:%d/devtools/browser/abc" % port)
    c = env["client"]
    r = c.get("/api/v1/browser/start", params={"user_id": "alpha"}).json()
    assert r["code"] == 0
    assert r["data"]["ws"]["puppeteer"].startswith("ws://127.0.0.1:")
    assert r["data"]["debug_port"].isdigit()
    assert r["data"]["webdriver"] == ""
    # The transient debug port reached the launcher persona copy only.
    assert env["launched"][0].persona["adspower_debug_port"] == \
        int(r["data"]["debug_port"])
    assert "adspower_debug_port" not in env["manager"].get("alpha")
    # Second start returns the same session (no relaunch).
    r2 = c.get("/api/v1/browser/start", params={"user_id": "alpha"}).json()
    assert r2["code"] == 0 and len(env["launched"]) == 1
    active = c.get("/api/v1/browser/active",
                   params={"user_id": "alpha"}).json()
    assert active["data"]["status"] == "Active"
    assert active["data"]["ws"]["puppeteer"] == r["data"]["ws"]["puppeteer"]
    # Cookies from the running browser.
    cookies = c.get("/api/v1/browser/cookies",
                    params={"user_id": "alpha"}).json()
    assert cookies["code"] == 0 and cookies["data"]["count"] == 1
    assert cookies["data"]["list"][0]["name"] == "sid"
    # Stop, then active/stop idempotence.
    assert c.get("/api/v1/browser/stop",
                 params={"user_id": "alpha"}).json()["code"] == 0
    assert env["launched"][0].closed
    active = c.get("/api/v1/browser/active",
                   params={"user_id": "alpha"}).json()
    assert active["data"]["status"] == "Inactive"
    stop2 = c.get("/api/v1/browser/stop",
                  params={"user_id": "alpha"}).json()
    assert stop2["code"] == 0 and stop2["data"]["already_inactive"]


def test_start_camoufox_honest_no_ws(env):
    enable(env)
    make_profile(env, "fox", engine="camoufox")
    c = env["client"]
    r = c.get("/api/v1/browser/start", params={"user_id": "fox"}).json()
    # Browser IS started (drive-backed) but no ws is fabricated.
    assert r["code"] == -1
    assert "Camoufox" in r["msg"]
    assert r["data"]["status"] == "Active"
    assert r["data"]["ws"] == {} and r["data"]["debug_port"] == ""
    assert len(env["launched"]) == 1
    active = c.get("/api/v1/browser/active",
                   params={"user_id": "fox"}).json()
    assert active["code"] == 0
    assert active["data"]["status"] == "Active"
    assert active["data"]["ws"] == {}
    assert c.get("/api/v1/browser/stop",
                 params={"user_id": "fox"}).json()["code"] == 0


def test_start_dashboard_running_refused_honestly(env):
    enable(env)
    make_profile(env, "alpha")
    env["dash"]["alpha"] = "running"
    r = env["client"].get("/api/v1/browser/start",
                          params={"user_id": "alpha"}).json()
    assert r["code"] == -1 and "dashboard" in r["msg"]
    assert r["data"]["ws"] == {}
    assert env["launched"] == []
    # Cookies likewise cannot be read from a dashboard-owned browser.
    r = env["client"].get("/api/v1/browser/cookies",
                          params={"user_id": "alpha"}).json()
    assert r["code"] == -1


def test_start_unknown_user_and_launch_args_filter(env, monkeypatch):
    enable(env)
    make_profile(env, "alpha")
    monkeypatch.setattr(compat, "_probe_ws",
                        lambda port: "ws://127.0.0.1:%d/x" % port)
    c = env["client"]
    assert c.get("/api/v1/browser/start",
                 params={"user_id": "ghost"}).json()["code"] == -1
    r = c.get("/api/v1/browser/start", params={
        "user_id": "alpha",
        "launch_args": '["https://example.com/", "--evil-flag"]'}).json()
    assert r["code"] == 0
    assert "warning" in r["data"] and "--evil-flag" in r["data"]["warning"]
    assert env["launched"][0].page.url == "https://example.com/"


# ---------------------------------------------------------------------------
# Delete-cache / new-identity
# ---------------------------------------------------------------------------

def test_delete_cache_only_cache_dirs(env):
    enable(env)
    make_profile(env, "alpha")
    pdir = env["tmp"] / "profiles" / "alpha"
    (pdir / "Cache").mkdir(parents=True)
    (pdir / "Cache" / "blob").write_bytes(b"x" * 100)
    (pdir / "cookies.sqlite").write_bytes(b"keepme")
    r = env["client"].post(
        "/api/v2/browser-profile/delete-cache",
        json={"profile_id": ["alpha", "ghost"], "type": ["cache"]}).json()
    assert r["code"] == 0
    assert r["data"]["cleared"] == ["alpha"]
    assert r["data"]["not_found"] == ["ghost"]
    assert not (pdir / "Cache").exists()
    assert (pdir / "cookies.sqlite").read_bytes() == b"keepme"


def test_new_identity_wipes_data_keeps_profile(env):
    enable(env)
    persona = make_profile(env, "alpha", engine="patchright")
    env["manager"].create_group("G1")
    env["manager"].assign_group("alpha", "G1")
    with env["manager"]._connect() as conn:
        conn.execute("UPDATE profiles SET cookie_json = ? WHERE name = ?",
                     ('[{"name":"sid"}]', "alpha"))
    pdir = env["tmp"] / "profiles" / "alpha"
    (pdir / "extensions" / "ext1").mkdir(parents=True)
    (pdir / "extensions" / "ext1" / "manifest.json").write_text("{}")
    (pdir / "cookies.sqlite").write_bytes(b"identity")
    old_seed = persona.get("canvas_seed")
    r = env["client"].post("/api/v2/browser-profile/new-identity",
                           json={"profile_id": "alpha"}).json()
    assert r["code"] == 0 and r["data"]["wiped"] is True
    assert r["data"]["reopened"] is False  # was not open
    assert not (pdir / "cookies.sqlite").exists()
    # Extensions survive; wiped data is in the trash folder.
    assert (pdir / "extensions" / "ext1" / "manifest.json").exists()
    assert "trash_path" not in r["data"]
    assert os.path.isdir(os.path.join(env["tmp"], "adspower-new-identity-trash", r["data"]["trash_name"]))
    after = env["manager"].get("alpha")
    assert after["group_name"] == "G1"
    assert after.get("cookie_json") is None
    assert after.get("canvas_seed") != old_seed


def test_status_envelope(env):
    enable(env)
    make_profile(env, "alpha")
    for path in ("/status", "/api/v1/status"):
        r = env["client"].get(path).json()
        assert r["code"] == 0 and r["data"]["profiles"] == 1
