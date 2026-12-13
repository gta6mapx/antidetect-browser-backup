#!/usr/bin/env python3
"""Phase 4 flat-persona fixes (audit §C items 4, 5, 8, 9; roadmap item 6).

Personas are FLAT dicts: fingerprint fields and the proxy dict live at
the top level; ``group_name``/``platform_acct``/``remark``/
``startup_urls``/``cookie_json`` are DB columns. Four features read a
nested ``fingerprint.*`` shape that doesn't exist and were broken:

- extension upload used ``shutil`` without importing it (every upload
  500'd) — exercised here end to end through the real HTTP endpoint;
- copy-from-profile cloned nothing and 500'd (after creation) when the
  source had a remark;
- profile import read the proxy from ``fingerprint.proxy`` and passed
  a name string where ``create()`` expects a dict — imported profiles
  silently lost their proxy and their fingerprint fields;
- the proxy delete / bulk-delete "in use" guard checked
  ``fingerprint.proxy.name`` and never fired.

These tests ROUND-TRIP through the real GUI app (TestClient, temp
ANTIDETECT_HOME): export -> import preserves proxy + fingerprint
fields, copy produces a faithful clone, the delete guard fires for an
in-use proxy and allows an unused one, and a real .zip extension
upload lands in the profile's extension store.

Runnable with pytest: ``.venv/bin/python -m pytest tests/test_flat_persona_fixes.py``
"""

import io
import json
import os
import sys
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import pytest

PROXY = {"name": "px-de", "type": "socks5", "host": "203.0.113.20",
         "port": 1081, "username": "proxyuser", "password": "px-secret"}


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)  # rebind module-level managers to the temp home
    app = srv.create_app()
    # Pre-create the session signing secret in THIS thread: the app's
    # first-use creation races with itself under concurrent requests
    # (a verify can read the key file mid-write and compute a wrong
    # HMAC -> spurious 401). Pre-existing session.py behaviour, noted
    # in the Phase 4 report; warming it here keeps these tests
    # deterministic without touching that module.
    from src.security.session import get_or_create_secret
    get_or_create_secret()
    srv._user_store.create_user("phase4", "phase4-pw", role="admin")
    from fastapi.testclient import TestClient
    tc = TestClient(app, raise_server_exceptions=False)
    resp = tc.post("/api/login",
                   json={"username": "phase4", "password": "phase4-pw"})
    assert resp.status_code == 200, resp.text
    return srv, tc


def _seed_source(srv):
    """A fully-populated source profile: named proxy, fingerprint
    fields, engine, client_tag, and every column-backed key."""
    srv._proxy_manager.add("px-de", PROXY["host"], PROXY["port"],
                           username=PROXY["username"],
                           password=PROXY["password"], ptype="socks5")
    proxy = srv._proxy_manager.get("px-de")
    srv._profile_manager.create_group("grp-1")
    persona = srv._profile_manager.create(
        "src-p", os="linux", proxy=proxy, client_tag="client-a",
        engine="patchright",
        user_agent="Mozilla/5.0 (X11; Linux x86_64) Phase4Test/1.0",
        canvas_seed="cafef00ddeadbeef",
        hardware_concurrency=13,
        screen={"width": 2222, "height": 1333},
    )
    srv._profile_manager.assign_group("src-p", "grp-1")
    with srv._profile_manager._connect() as conn:
        conn.execute(
            "UPDATE profiles SET platform_acct = ?, remark = ?,"
            " startup_urls = ?, cookie_json = ? WHERE name = ?",
            ("acct@example.com", "source remark",
             json.dumps(["https://example.com/start"]),
             '[{"name": "sess", "value": "cookie-value"}]', "src-p"))
    return srv._profile_manager.get("src-p")


# ---------------------------------------------------------------------------
# Export -> import round trip
# ---------------------------------------------------------------------------

def test_export_import_round_trip_preserves_proxy_and_fingerprint(client):
    srv, tc = client
    src = _seed_source(srv)

    resp = tc.post("/api/profiles/export", json={"names": ["src-p"]})
    assert resp.status_code == 200, resp.text
    exported = resp.json()["profiles"]
    assert len(exported) == 1
    item = exported[0]
    # Phase 3 shaping: the password is absent from the export by design.
    assert "password" not in json.dumps(item)
    assert item["proxy"]["host"] == PROXY["host"]
    assert item["proxy"]["name"] == "px-de"

    # Import into the same app under a new name (same-name imports skip).
    item["name"] = "imported-p"
    resp = tc.post("/api/profiles/import", json={"profiles": [item]})
    assert resp.status_code == 201, resp.text
    assert [c["name"] for c in resp.json()["created"]] == ["imported-p"]

    got = srv._profile_manager.get("imported-p")
    proxy = got["proxy"]
    assert proxy["name"] == "px-de"
    assert proxy["host"] == PROXY["host"]
    assert proxy["port"] == PROXY["port"]
    assert proxy["type"] == "socks5"
    assert proxy["username"] == PROXY["username"]
    # The named proxy already existed locally, so the stored definition
    # (password included) is what the imported profile references.
    assert proxy["password"] == PROXY["password"]
    # Fingerprint fields survived the round trip.
    assert got["user_agent"] == src["user_agent"]
    # canvas_seed is NOT importable (identity override): the import
    # is a fresh identity, never a clone of the source canvas.
    assert got["canvas_seed"] and got["canvas_seed"] != src["canvas_seed"]
    assert got["hardware_concurrency"] == 13
    assert got["screen"] == {"width": 2222, "height": 1333}
    assert got["os"] == "linux"
    assert got["engine"] == "patchright"
    assert got["client_tag"] == "client-a"
    # Column-backed keys restored; cookie_json excluded by default
    # export (C5 — not a plaintext credential bundle).
    assert got["platform_acct"] == "acct@example.com"
    assert got["remark"] == "source remark"
    assert got["startup_urls"] == ["https://example.com/start"]
    assert got["group_name"] == "grp-1"
    assert not got["cookie_json"]


def test_import_registers_unknown_named_proxy_without_password(client):
    srv, tc = client
    # An export produced elsewhere (fresh proxy store here): the proxy
    # is registered by name, password absent by design.
    item = {
        "name": "fresh-p", "os": "windows", "engine": "camoufox",
        "user_agent": "Mozilla/5.0 Phase4Import/2.0",
        "proxy": {"name": "px-new", "type": "http",
                  "host": "198.51.100.7", "port": 8080,
                  "username": "u1"},
    }
    resp = tc.post("/api/profiles/import", json={"profiles": [item]})
    assert resp.status_code == 201, resp.text
    assert [c["name"] for c in resp.json()["created"]] == ["fresh-p"]
    stored = srv._proxy_manager.get("px-new")
    assert stored["host"] == "198.51.100.7"
    assert stored["port"] == 8080
    assert stored["username"] == "u1"
    assert stored["password"] is None
    got = srv._profile_manager.get("fresh-p")
    assert got["proxy"]["name"] == "px-new"
    assert got["proxy"]["host"] == "198.51.100.7"
    assert got["user_agent"] == "Mozilla/5.0 Phase4Import/2.0"


# ---------------------------------------------------------------------------
# Copy-from-profile
# ---------------------------------------------------------------------------

def test_copy_fresh_identity_no_session(client):
    # Phase 4 / C7: copy = clone. Fresh fingerprint identity, no
    # session/account state, proxy only on explicit opt-in.
    srv, tc = client
    src = _seed_source(srv)
    resp = tc.post("/api/profiles",
                   json={"name": "copy-p", "copy_from": "src-p"})
    assert resp.status_code == 201, resp.text
    assert resp.json()["clone"]["session_copied"] is False
    got = srv._profile_manager.get("copy-p")
    assert got["canvas_seed"] != src["canvas_seed"]
    assert got["user_agent"] != src["user_agent"]
    assert got["os"] == "linux"
    assert got["engine"] == "patchright"
    assert got["client_tag"] == "client-a"
    assert got["group_name"] == "grp-1"
    assert not got.get("proxy")  # not shared by default
    assert not got.get("platform_acct")
    assert not got.get("remark")
    assert not got.get("startup_urls")
    assert not got["cookie_json"]
    # Explicit opt-in shares the source proxy.
    resp = tc.post("/api/profiles", json={
        "name": "copy-px", "copy_from": "src-p", "copy_proxy": True})
    assert resp.status_code == 201, resp.text
    assert srv._profile_manager.get("copy-px")["proxy"]["name"] == "px-de"


def test_copy_with_remark_source_does_not_500_or_duplicate(client):
    srv, tc = client
    _seed_source(srv)  # source carries a remark (the old 500 trigger)
    resp = tc.post("/api/profiles",
                   json={"name": "copy-2", "copy_from": "src-p"})
    assert resp.status_code == 201, resp.text
    names = [p["name"] for p in srv._profile_manager.list()]
    assert names.count("copy-2") == 1


# ---------------------------------------------------------------------------
# Proxy delete guard
# ---------------------------------------------------------------------------

def test_proxy_delete_guard_blocks_in_use_and_allows_unused(client):
    srv, tc = client
    _seed_source(srv)
    srv._proxy_manager.add("px-free", "192.0.2.9", 3128)

    resp = tc.delete("/api/proxies/px-de")
    assert resp.status_code == 409, resp.text
    assert "src-p" in resp.json()["error"]
    # Still there after the blocked delete.
    assert srv._proxy_manager.get("px-de")["host"] == PROXY["host"]

    resp = tc.delete("/api/proxies/px-free")
    assert resp.status_code == 200, resp.text
    with pytest.raises(KeyError):
        srv._proxy_manager.get("px-free")


def test_proxy_bulk_delete_skips_in_use(client):
    srv, tc = client
    _seed_source(srv)
    srv._proxy_manager.add("px-free", "192.0.2.9", 3128)
    resp = tc.post("/api/proxies/bulk-delete",
                   json={"names": ["px-de", "px-free"]})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["deleted"] == ["px-free"]
    assert len(body["skipped"]) == 1
    assert body["skipped"][0]["name"] == "px-de"
    assert "src-p" in body["skipped"][0]["reason"]


# ---------------------------------------------------------------------------
# Extension upload (end to end through the HTTP endpoint)
# ---------------------------------------------------------------------------

def _zip_bytes():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("manifest.json",
                    json.dumps({"manifest_version": 3, "name": "t",
                                "version": "1.0"}))
    return buf.getvalue()


def test_extension_upload_zip_end_to_end(client, tmp_path):
    srv, tc = client
    srv._profile_manager.create("ext-p", os="windows")
    resp = tc.post(
        "/api/profiles/ext-p/extensions",
        files={"file": ("my-ext.zip", _zip_bytes(), "application/zip")})
    assert resp.status_code == 200, resp.text
    item = resp.json()
    assert item["name"] == "t"  # manifest name wins (C12)
    assert item["filename"] == "t.zip"
    assert item["enabled"] is True

    # It landed where the feature intends: the profile's extensions
    # dir + manifest (see src/extensions/manager.py).
    from src.extensions.manager import list_extensions
    assert [e["name"] for e in list_extensions("ext-p")] == ["t"]
    ext_file = os.path.join(str(tmp_path), "profiles", "ext-p",
                            "extensions", "t.zip")
    assert os.path.isfile(ext_file)
    with open(ext_file, "rb") as fh:
        assert fh.read() == _zip_bytes()

    resp = tc.get("/api/profiles/ext-p/extensions")
    assert resp.status_code == 200
    assert resp.json()["extensions"][0]["name"] == "t"


def test_extension_upload_rejects_bad_type_and_unknown_profile(client):
    srv, tc = client
    srv._profile_manager.create("ext-p2", os="windows")
    resp = tc.post(
        "/api/profiles/ext-p2/extensions",
        files={"file": ("notes.txt", b"hello", "text/plain")})
    assert resp.status_code == 400, resp.text
    resp = tc.post(
        "/api/profiles/nope/extensions",
        files={"file": ("x.zip", _zip_bytes(), "application/zip")})
    assert resp.status_code == 404, resp.text
