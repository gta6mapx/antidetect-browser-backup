#!/usr/bin/env python3
"""Master-scan lane1 (39) + lane7 (8) regressions. Canary only."""
import json
import logging
import os
import sqlite3
import sys
import threading

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import src._vendor  # noqa: F401
import pytest

CANARY = "CANARY-L17-9c1e"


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


# ---- agent guard canonicalization (lane1 + lane7 F1) ----
@pytest.mark.parametrize("host", [
    "%31%32%37.0.0.1", "127%2e0%2e0%2e1", "%6cocalhost",
    "127。0。0。1", "127．0．0．1", "127｡0｡0｡1",
    "%31%36%39.254.169.254", "100.64.0.1", "100.100.100.200",
    "fec0::1", "metadata.google.internal.",
])
def test_private_host_spellings(host):
    from src.agent_guard import is_private_host
    assert is_private_host(host) is True


def test_private_host_public_ok():
    from src.agent_guard import check_url, is_private_host
    assert is_private_host("example.com") is False
    assert check_url("https://example.com/") == "https://example.com/"
    with pytest.raises(Exception):
        check_url("http://%31%32%37.0.0.1:8765/")


# ---- session / users ----
def test_non_ascii_cookie_401_not_500(gui):
    _srv, _cf, anon = gui
    r = anon.get("/api/me", headers={"Cookie": "ad_session=caf\xe9.sig".encode("latin-1")})
    assert r.status_code == 401
    r = anon.get("/login")
    assert r.headers.get("cache-control") == "no-store"


def test_csrf_null_origin_refused(gui):
    _srv, cf, _anon = gui
    adm = cf("adm")
    r = adm.post("/api/groups", json={"name": "g-null"},
                 headers={"Origin": "null"})
    assert r.status_code == 403


def test_member_cannot_purge_trashed(gui):
    srv, cf, _anon = gui
    srv._profile_manager.create("ptrash")
    srv._profile_manager.delete("ptrash")  # soft -> trash
    mem = cf("mem")
    # Lane C contract: DELETE /api/profiles/{name} is trash-only
    # and idempotent — a retry on an already-trashed profile
    # returns already_trashed and NEVER purges, for any role.
    r = mem.delete("/api/profiles/ptrash")
    assert r.status_code == 200 and r.json()["already_trashed"]
    assert srv._profile_manager.get("ptrash")["deleted_at"] is not None
    # Permanent purge is only DELETE /api/trash/{name}: member
    # refused, admin allowed.
    assert mem.delete("/api/trash/ptrash").status_code == 403
    assert srv._profile_manager.get("ptrash")["deleted_at"] is not None
    assert cf("adm").delete("/api/trash/ptrash").status_code == 200


def test_same_password_change_rejected(gui):
    _srv, cf, _anon = gui
    adm = cf("adm")
    r = adm.post("/api/me/password", json={
        "current_password": "adm-pw1234",
        "new_password": "adm-pw1234"})
    assert r.status_code == 400


def test_username_validation(gui):
    _srv, cf, _anon = gui
    adm = cf("adm")
    for bad in ("a/b", "x" * 65, "a b", ""):
        r = adm.post("/api/users", json={
            "username": bad, "password": "password123",
            "role": "member"})
        assert r.status_code in (400, 422), bad


def test_concurrent_case_variant_users(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.security.users import UserStore
    store = UserStore(str(tmp_path / "users.db"))
    results = []

    def make(name):
        try:
            store.create_user(name, "password123", "admin")
            results.append("ok")
        except Exception:
            results.append("err")
    threads = [threading.Thread(target=make, args=(n,))
               for n in ("Admin", "admin", "ADMIN", "aDmIn") * 4]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("ok") == 1
    assert store.count() == 1
    # WAL perms owner-only when present
    for suffix in ("", "-wal", "-shm"):
        path = str(tmp_path / "users.db") + suffix
        if os.path.exists(path):
            assert os.stat(path).st_mode & 0o077 == 0


def test_login_throttle_per_username(gui):
    _srv, _cf, anon = gui
    for _ in range(5):
        anon.post("/api/login", json={
            "username": "mem", "password": "wrong-password"})
    r = anon.post("/api/login", json={
        "username": "mem", "password": "mem-pw1234"},
        headers={"X-Forwarded-For": "203.0.113.9"})
    assert r.status_code == 429


def test_secure_cookie_not_from_xfp(gui):
    _srv, _cf, anon = gui
    r = anon.post("/api/login", json={
        "username": "adm", "password": "adm-pw1234"},
        headers={"X-Forwarded-Proto": "https"})
    assert r.status_code == 200
    assert "secure" not in r.headers.get("set-cookie", "").lower()


def test_revoked_denylist_malformed_entry(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import src.security.session as sess
    token = sess.create_session_token("adm")
    sess.revoke_token(token)
    assert sess.verify_session_token(token) is None
    path = sess._revoked_path()
    data = json.load(open(path))
    data["bogus"] = "notanint"
    json.dump(data, open(path, "w"))
    sess._revoked_nonces.clear()
    sess._revoked_loaded_for = None
    assert sess.verify_session_token(token) is None


def test_weak_session_secret_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    (tmp_path / ".session.key").write_bytes(b"x")
    import src.security.session as sess
    with pytest.raises(RuntimeError):
        sess.get_or_create_secret()


# ---- roles / probes / bools ----
def test_viewer_health_denied_prefs_allowed(gui):
    srv, cf, _anon = gui
    srv._profile_manager.create("hp1")
    view = cf("view")
    assert view.get("/api/profiles/hp1/health").status_code == 403
    assert view.get("/api/preferences").status_code == 200
    mem = cf("mem")
    assert mem.get("/openapi.json").status_code == 403


def test_member_private_probes(gui):
    srv, cf, _anon = gui
    mem = cf("mem")
    assert mem.post("/api/proxies", json={
        "name": "priv1", "host": "127.0.0.1", "port": 8765,
        "type": "http"}).status_code == 201
    assert mem.post("/api/proxies/priv1/test").status_code == 403
    r = mem.post("/api/scraper/bulk-check", json={
        "proxies": ["[::1]:8765", "127.0.0.1:8765"]})
    assert r.status_code == 200
    assert r.json()["dropped_private"] == 2
    assert r.json()["total"] == 0
    r = mem.post("/api/proxy-tools/check", json={
        "proxies": [{"host": "127.0.0.1", "port": 8765,
                     "type": "http"}]})
    assert "127.0.0.1" not in r.text or "done" in r.text


def test_string_false_bools_refused(gui):
    _srv, cf, _anon = gui
    adm = cf("adm")
    assert adm.post("/api/adspower-compat",
                    json={"enabled": "false"}).status_code == 422
    assert adm.post("/api/backups/scheduler",
                    json={"enabled": "false"}).status_code == 422
    assert adm.post("/api/profiles/export",
                    json={"include_cookies": "false"}
                    ).status_code == 422


def test_bulk_delete_proxies_string_refused(gui):
    _srv, cf, _anon = gui
    adm = cf("adm")
    for n in "abc":
        adm.post("/api/proxies", json={
            "name": n, "host": "8.8.8.8", "port": 8080,
            "type": "http"})
    r = adm.post("/api/proxies/bulk-delete", json={"names": "abc"})
    assert r.status_code == 400
    names = [p["name"] for p in
             adm.get("/api/proxies").json()["proxies"]]
    assert set(names) >= {"a", "b", "c"}


def test_geoip_private_400(gui):
    _srv, cf, _anon = gui
    adm = cf("adm")
    assert adm.get("/api/geoip/127.0.0.1").status_code == 400
    assert adm.get("/api/geoip/localhost").status_code == 400


def test_failed_create_no_orphan_proxy(gui):
    _srv, cf, _anon = gui
    adm = cf("adm")
    r = adm.post("/api/profiles", json={
        "name": "badgrp", "group_name": "no-such-group",
        "custom_proxy": {"type": "http", "host": "8.8.8.8",
                         "port": 8080, "password": CANARY,
                         "save_name": "sideeffect1"}})
    assert r.status_code == 400
    names = [p["name"] for p in
             adm.get("/api/proxies").json()["proxies"]]
    assert "sideeffect1" not in names


def test_failed_rename_no_partial_edit(gui):
    srv, cf, _anon = gui
    srv._profile_manager.create("su1")
    srv._profile_manager.create("p1")
    adm = cf("adm")
    r = adm.put("/api/profiles/su1", json={
        "remark": "PARTIAL-MARK", "name": "p1"})
    assert r.status_code in (400, 409)
    assert srv._profile_manager.get("su1").get("remark") != \
        "PARTIAL-MARK"


def test_member_startup_urls_guarded(gui):
    _srv, cf, _anon = gui
    mem = cf("mem")
    r = mem.post("/api/profiles", json={
        "name": "su2",
        "startup_urls": ["file:///etc/passwd"]})
    assert r.status_code == 400
    r = mem.post("/api/profiles", json={
        "name": "su3",
        "startup_urls": ["http://127.0.0.1:8765/api/me"]})
    assert r.status_code == 400


def test_prefs_blank_key_keeps_and_agent_keys(gui):
    srv, cf, _anon = gui
    adm, mem = cf("adm"), cf("mem")
    adm.post("/api/preferences", json={"preferences": {
        "adspower_api_key": CANARY}})
    import sqlite3 as _sq
    stored = _sq.connect(
        srv._profile_manager.db_path).execute(
        "SELECT value FROM settings WHERE key='adspower_api_key'"
        ).fetchone()[0]
    assert stored and CANARY not in stored
    adm.post("/api/preferences", json={"preferences": {
        "adspower_api_key": ""}})
    assert _sq.connect(srv._profile_manager.db_path).execute(
        "SELECT value FROM settings WHERE key='adspower_api_key'"
        ).fetchone()[0] == stored
    r = mem.post("/api/preferences", json={"preferences": {
        "agent_allow_private": "1"}})
    assert r.status_code == 403
    r = adm.post("/api/preferences", json={"preferences": {
        "agent_upload_dirs": "/tmp/uploads",
        "agent_allow_private": "1"}})
    assert r.status_code == 200
    prefs = adm.get("/api/preferences").json()["preferences"]
    assert prefs["agent_upload_dirs"] == "/tmp/uploads"
    assert "adspower_api_key" not in prefs
    mprefs = mem.get("/api/preferences").json()["preferences"]
    assert "agent_upload_dirs" not in mprefs


def test_totp_ghost_and_zero(gui):
    srv, cf, _anon = gui
    adm = cf("adm")
    assert adm.get("/api/profiles/ghost99/totp").status_code == 404
    assert adm.delete(
        "/api/profiles/ghost99/totp").status_code == 404
    srv._profile_manager.create("tp1")
    r = adm.put("/api/profiles/tp1/totp", json={
        "secret": "JBSWY3DPEHPK3PXP", "digits": 0, "period": 0})
    assert r.status_code == 400
    srv._profile_manager.delete("tp1")
    assert adm.post(
        "/api/profiles/tp1/totp/code").status_code == 409


# ---- webhooks / keys / sanitize ----
def test_webhook_metadata_spellings(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.api.webhooks import WebhookStore
    store = WebhookStore(str(tmp_path / "api.db"))
    for url in ("http://2852039166/latest/meta-data/",
                "http://[::ffff:169.254.169.254]/",
                "http://metadata.google.internal./",
                "http://%31%36%39.254.169.254/",
                "http://user:%s@127.0.0.1:9999/hook" % CANARY):
        with pytest.raises(ValueError):
            store.register(url)
    rec = store.register("http://127.0.0.1:9999/hook?token=" + CANARY)
    assert CANARY not in json.dumps(store.list())
    assert rec["id"]


def test_api_key_type_confusion(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.api.keys import ApiKeyStore
    store = ApiKeyStore(str(tmp_path / "api.db"))
    with pytest.raises(ValueError):
        store.issue("k1", expires_days="30")
    with pytest.raises(ValueError):
        store.issue("k1", expires_days=True)
    _raw, rec = store.issue("k1")
    assert store.revoke(True) is False
    assert store.get(rec["id"]) is not None


def test_sanitize_view_secret_shaped():
    from src.api.v1 import _sanitize_view
    out = _sanitize_view({"nested": {
        "change_ip_url": CANARY, "Password": CANARY,
        "proxy_password": CANARY, "totp_secret": CANARY,
        "name": "ok"}})
    assert CANARY not in json.dumps(out)
    assert out["nested"]["name"] == "ok"


def test_compat_forwarding_headers():
    from src.api.adspower_compat import _FORWARDING_HEADERS
    for h in ("via", "true-client-ip", "x-forwarded-server",
              "x-original-forwarded-for"):
        assert h in _FORWARDING_HEADERS


def test_openapi_includes_migrate():
    spec = json.load(open(os.path.join(
        os.path.dirname(__file__), "..", "agent", "openapi.json")))
    assert "/api/v1/migrate/adspower/profiles" in spec["paths"]
    assert "/api/v1/migrate/adspower/full-session" in spec["paths"]


# ---- logging / paths / binary ----
def test_log_redaction_traceback_and_prose():
    from src.app_logging import _RedactFormatter, redact
    assert CANARY not in redact("password is " + CANARY)
    assert CANARY not in redact("passwd " + CANARY)
    fmt = _RedactFormatter("%(message)s")
    try:
        raise RuntimeError("password=" + CANARY)
    except RuntimeError:
        import sys as _sys
        rec = logging.LogRecord(
            "x", logging.ERROR, __file__, 1, "boom", (),
            _sys.exc_info())
    assert CANARY not in fmt.format(rec)


def test_setup_logging_retry(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import src.app_logging as al
    al._CONFIGURED_FOR = None
    (tmp_path / "logs").write_text("blocked")
    assert al.setup_logging() is None
    (tmp_path / "logs").unlink()
    path = al.setup_logging()
    assert path and os.path.exists(path)


def test_paths_blank_env_and_no_flip(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("ANTIDETECT_HOME", " ")
    from src import paths
    assert paths.data_dir() == str(tmp_path / ".antidetect")
    monkeypatch.delenv("ANTIDETECT_HOME")
    (tmp_path / ".antidetect").mkdir()
    (tmp_path / ".antidetect" / "profiles.db").write_text("x")
    (tmp_path / ".antidetect-browser").mkdir()
    assert paths.data_dir() == str(tmp_path / ".antidetect")


def test_binary_legacy_and_malformed(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.security import binary_integrity as bi
    exe = tmp_path / "browser"
    exe.write_bytes(b"exe")
    (tmp_path / "evil.dll").write_bytes(b"dll")
    manifest = str(tmp_path / "manifest.json")
    entry = bi.record_binary("camoufox", str(exe), manifest)
    data = json.load(open(manifest))
    del data["camoufox"]["siblings"]
    json.dump(data, open(manifest, "w"))
    verdict = bi.verify_binary("camoufox", str(exe), manifest)
    assert verdict["status"] == "recorded"
    assert verdict.get("warning")
    data = json.load(open(manifest))
    data["camoufox"] = "junk"
    json.dump(data, open(manifest, "w"))
    verdict = bi.verify_binary("camoufox", str(exe), manifest)
    assert verdict["ok"] is False
    assert verdict["status"] == "verify_error"
    assert entry["sha256"]


def test_crypto_replace_corrupt_with_ciphertext(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from cryptography.fernet import Fernet
    from src.security import crypto
    token = crypto.encrypt_value(CANARY)
    conn = sqlite3.connect(str(tmp_path / "profiles.db"))
    conn.execute("CREATE TABLE t (v TEXT)")
    conn.execute("INSERT INTO t VALUES (?)", (token,))
    conn.commit()
    conn.close()
    (tmp_path / ".master.key").write_bytes(b"corrupt")
    with pytest.raises(RuntimeError):
        crypto.replace_master_key(Fernet.generate_key())
