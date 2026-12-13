#!/usr/bin/env python3
"""Deep10 lane F6 (data/migrate/cookies) regression tests."""
import json
import os
import sqlite3
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import src._vendor  # noqa: F401
import pytest


@pytest.fixture()
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    return tmp_path


def _pm(home):
    from src.profiles.manager import ProfileManager
    return ProfileManager(db_path=str(home / "profiles.db"))


# C1 legacy backup/restore/health
def test_legacy_backup_restore_health(home):
    from src import paths
    from src.sessions.backup import (backup_profile, restore_profile,
                                     session_health)
    d = paths.profile_dir("Alpha")
    os.makedirs(os.path.join(d, "Default", "empty_sub"))
    with open(os.path.join(d, "Default", "Cookies"), "w") as fh:
        fh.write("x")
    assert session_health("Alpha")["ok"] is True
    assert session_health("Missing")["ok"] is False
    zip_path = backup_profile("Alpha")
    out = restore_profile("LegacyNew", zip_path)
    assert os.path.isfile(os.path.join(out, "Default", "Cookies"))
    assert os.path.isdir(os.path.join(out, "Default", "empty_sub"))
    with pytest.raises(FileExistsError):
        restore_profile("LegacyNew", zip_path)


# H1 unreadable secrets survive unrelated update; flags not persisted
def test_unreadable_secrets_not_wiped(home):
    pm = _pm(home)
    pm.create("alpha", engine="patchright",
              proxy={"host": "h", "port": 8080, "type": "http",
                     "password": "pw-canary"},
              cookie_json='[{"name":"s","value":"v"}]')
    # Corrupt ciphertext (simulates rotated/lost key): structurally
    # valid Fernet token under a different key.
    from cryptography.fernet import Fernet
    foreign = "enc:" + Fernet(Fernet.generate_key()).encrypt(
        b"secret").decode()
    with sqlite3.connect(pm.db_path) as conn:
        blob = json.loads(conn.execute(
            "SELECT fingerprint_json FROM profiles WHERE name='alpha'"
        ).fetchone()[0])
        blob["proxy"]["password"] = foreign
        conn.execute(
            "UPDATE profiles SET fingerprint_json=?, cookie_json=? "
            "WHERE name='alpha'", (json.dumps(blob), foreign))
    got = pm.get("alpha")
    assert got["cookie_json"] is None and got["cookie_json_unreadable"]
    assert got["proxy_secret_unreadable"]
    pm.update("alpha", remark="unrelated edit")
    with sqlite3.connect(pm.db_path) as conn:
        row = conn.execute(
            "SELECT fingerprint_json, cookie_json FROM profiles "
            "WHERE name='alpha'").fetchone()
    assert row[1] == foreign  # ciphertext preserved
    assert json.loads(row[0])["proxy"]["password"] == foreign
    assert "unreadable" not in row[0]  # stale flags not persisted
    assert pm.get("alpha")["remark"] == "unrelated edit"


def test_corrupt_blob_isolated_and_update_refuses(home):
    pm = _pm(home)
    pm.create("good")
    pm.create("bad")
    with sqlite3.connect(pm.db_path) as conn:
        conn.execute("UPDATE profiles SET fingerprint_json='not json' "
                     "WHERE name='bad'")
    names = [p["name"] for p in pm.list()]
    assert names == ["bad", "good"]
    assert pm.get("bad")["fingerprint_unreadable"]
    with pytest.raises(ValueError):
        pm.update("bad", remark="x")


# H2+H3+M10+M11 backup cookie_json, empty dirs, retention, due
def test_backup_carries_pending_cookie_json(home):
    from src import paths
    from src.sessions.profile_backup import (backup_due, create_backup,
                                             restore_backup)
    pm = _pm(home)
    payload = json.dumps({"cookies": [
        {"name": "s", "value": "v", "domain": ".example.com",
         "path": "/", "expires": -1, "httpOnly": True,
         "secure": True, "sameSite": "Lax"}], "origins": []})
    pm.create("never", engine="patchright", cookie_json=payload)
    d = paths.profile_dir("never")
    os.makedirs(os.path.join(d, "Default", "empty_sub"))
    with open(os.path.join(d, "fingerprint.json"), "w") as fh:
        fh.write("{}")
    info = create_backup("never", pm)
    assert info["contains_pending_cookies"] is True
    assert info["contains_session"] is True
    out = restore_backup(info["path"], pm, new_name="never2")
    assert pm.get("never2")["cookie_json"] == payload
    assert os.path.isdir(os.path.join(
        paths.profile_dir("never2"), "Default", "empty_sub"))
    # manual backup does not suppress routine due
    assert backup_due("never") is True
    # restore over existing refuses and does not delete its dir
    marker = os.path.join(paths.profile_dir("never2"), "marker")
    open(marker, "w").write("keep")
    with pytest.raises(Exception):
        restore_backup(info["path"], pm, new_name="never2")
    assert os.path.isfile(marker)


def test_retention_keeps_manual(home):
    from src.sessions.profile_backup import apply_retention, list_backups
    pm = _pm(home)
    pm.create("m")
    from src.sessions.profile_backup import create_backup
    for i in range(9):
        create_backup("m", pm, kind="manual",
                      now=1700000000 + i * 100)
    assert len(list_backups("m")) == 9  # manual never auto-pruned
    apply_retention("m")
    assert len(list_backups("m")) == 9


# H4 import over trash refuses everywhere owned
def test_import_over_trash_refuses(home):
    from src.migrate.importers import import_adspower
    from src.migrate.session_import import (apply_session_package,
                                            import_session_package)
    from src.proxy.manager import ProxyManager
    pm = _pm(home)
    pxm = ProxyManager(db_path=str(home / "proxies.db"))
    pm.create("victim", remark="keep me")
    pm.delete("victim")
    res = import_adspower([{"name": "victim", "remark": "new"}],
                          profile_manager=pm, proxy_manager=pxm)
    assert res["created"] == 0 and res["skipped"] == ["victim"]
    assert pm.list_trash()[0]["remark"] == "keep me"
    pkg = {"version": 2, "source": "test",
           "profile": {"name": "victim", "os": "windows"},
           "tabs": [], "storage_state": {"cookies": [], "origins": []}}
    with pytest.raises(ValueError, match="in trash"):
        import_session_package(pkg, profile_manager=pm)
    with pytest.raises(ValueError, match="in trash"):
        apply_session_package(pkg, profile_manager=pm)
    assert pm.list_trash()[0]["remark"] == "keep me"
    # bulk_create also skips trash instead of purging
    out = pm.bulk_create([{"name": "victim"}])
    assert out["created"] == 0 and out["skipped"] == ["victim"]


# H6 pending cookie_json kept when nothing lands; cleared when verified
class _Ctx:
    def __init__(self):
        self.jar = []

    def cookies(self):
        return list(self.jar)

    def add_cookies(self, entries):
        for e in entries:
            self.jar.append({"name": e["name"], "value": e["value"],
                             "domain": e.get("domain", "example.com"),
                             "path": e.get("path", "/")})


def test_pending_cookie_json_kept_when_expired(home):
    from src.cookies.manager import apply_pending_cookie_json
    pm = _pm(home)
    expired = json.dumps([{"name": "s", "value": "v",
                           "domain": "example.com", "path": "/",
                           "expires": 1000, "httpOnly": False,
                           "secure": False, "sameSite": "Lax"}])
    pm.create("alpha", engine="patchright", cookie_json=expired)
    counts = apply_pending_cookie_json(
        pm.get("alpha"), _Ctx(), "patchright", profile_manager=pm)
    assert counts["cookies_applied"] == 0
    assert counts["pending_cookie_json_kept"] is True
    assert pm.get("alpha")["cookie_json"] == expired


def test_pending_cookie_json_cleared_when_verified(home):
    from src.cookies.manager import apply_pending_cookie_json
    pm = _pm(home)
    live = json.dumps([{"name": "s", "value": "v",
                        "domain": "example.com", "path": "/",
                        "expires": -1, "httpOnly": False,
                        "secure": False, "sameSite": "Lax"}])
    pm.create("alpha", engine="patchright", cookie_json=live)
    counts = apply_pending_cookie_json(
        pm.get("alpha"), _Ctx(), "patchright", profile_manager=pm)
    assert counts["cookies_verified"] == 1
    assert counts["pending_cookie_json_kept"] is False
    assert pm.get("alpha")["cookie_json"] is None


# M4/L1 cookie normalize + merge fidelity
def test_cookie_normalize_and_merge():
    from src.cookies import manager as ck
    c = ck.normalize({"name": "a", "value": None, "domain": "x.com",
                      "httpOnly": "false", "secure": "true",
                      "sameSite": "unspecified"})
    assert c["value"] == "" and c["httpOnly"] is False
    assert c["secure"] is True and c["sameSite"] is None
    url_form = ck.parse_storage_state(json.dumps({"cookies": [
        {"name": "u", "value": "v", "url": "https://x.com/",
         "expires": "2030-01-01T00:00:00Z"}], "origins": []}))
    assert url_form["cookies"][0]["expires"] > 0
    with pytest.raises(ValueError):
        ck.dumps([], fmt="bogus")
    current = {"cookies": [{"name": "keep", "value": "1",
                            "domain": "x.com", "path": "/",
                            "expires": -1, "partitionKey": "pk",
                            "hostOnly": True, "storeId": "0"}],
               "origins": []}
    state, made = ck._merge_state(current, [], [], "patchright")
    kept = state["cookies"][0]
    assert kept["partitionKey"] == "pk" and kept["hostOnly"] is True
    assert kept["storeId"] == "0" and kept["expires"] == -1
    assert made == 0


# M1 competitor double collision
def test_competitor_double_collision_no_unregistered_proxy(home):
    from src.migrate.competitor import apply_plan
    from src.proxy.bulk_tools import identity_hash
    from src.proxy.manager import ProxyManager
    pm = _pm(home)
    pxm = ProxyManager(db_path=str(home / "proxies.db"))
    candidate = {"host": "1.2.3.4", "port": 8080, "type": "http",
                 "username": None, "password": None,
                 "name": "import-row1"}
    pxm.add("import-row1", "9.9.9.9", 9999)
    pxm.add("import-row1-%s" % identity_hash(candidate)[:8],
            "8.8.8.8", 8888)
    data = "name,proxy_host,proxy_port\nrow1,1.2.3.4,8080\n"
    out = apply_plan(data, profile_manager=pm, proxy_manager=pxm)
    assert out["created"] == [] and out["errors"]
    with pytest.raises(KeyError):
        pm.get("row1")


# M2/M3 txt + json import honesty
def test_adspower_txt_carries_fingerprint_and_reports_loss():
    from src.migrate.adspower_txt import parse_adspower_txt
    text = json.dumps([{
        "name": "t1", "cookie": "not-json-garbage",
        "fingerprint_config": {"ua": "Mozilla/5.0 Chrome/120.0",
                               "timezone": "Europe/Berlin",
                               "language": ["de-DE"],
                               "screen_resolution": "1600x900",
                               "canvas": "x"},
        "tags": ["a"], "platform_account": "acct",
        "fakey": "JBSWY3DPEHPK3PXP"}])
    entry = parse_adspower_txt(text)[0]
    assert entry["fingerprint"]["timezone"] == "Europe/Berlin"
    assert entry["fingerprint"]["locale"] == "de-DE"
    assert entry["tags"] == ["a"] and entry["platform_acct"] == "acct"
    assert any("canvas" in i for i in entry["issues"])
    assert any("no cookies" in i for i in entry["issues"])


def test_importers_report_dropped_and_coherence(home):
    from src.migrate.importers import profile_from_export
    from src.proxy.manager import ProxyManager
    pm = _pm(home)
    pxm = ProxyManager(db_path=str(home / "proxies.db"))
    persona, issues = profile_from_export(
        {"name": "ff", "fingerprint_config": {
            "ua": "Mozilla/5.0 Firefox/128.0", "canvas": "1",
            "webrtc": "2"}},
        profile_manager=pm, proxy_manager=pxm)
    assert persona["engine"] == "camoufox"
    assert any("canvas" in i and "webrtc" in i for i in issues)
    assert any("identity regenerated" in i for i in issues)


# M6 crypto
def test_crypto_enc_ambiguity_and_missing_key(home):
    from src.security.crypto import decrypt_value, encrypt_value
    stored = encrypt_value("enc:not-a-real-token")
    assert decrypt_value(stored) == "enc:not-a-real-token"
    assert encrypt_value(stored) == stored  # idempotent for real token


def test_crypto_missing_key_refuses_regeneration(home):
    from src.security import crypto
    pm = _pm(home)
    pm.create("alpha", cookie_json='[{"name":"s","value":"v"}]')
    key = home / ".master.key"
    assert key.exists()
    key.unlink()
    with pytest.raises(RuntimeError, match="orphan"):
        crypto.encrypt_value("x")


def test_rotate_key_generic_and_replace_guard(home):
    from cryptography.fernet import Fernet
    from src.security import crypto
    pm = _pm(home)
    pm.create("alpha", cookie_json='[{"name":"s","value":"v"}]')
    old = crypto.get_or_create_key()
    new = Fernet.generate_key()
    with pytest.raises(RuntimeError, match="rotate_key"):
        crypto.replace_master_key(new)
    assert crypto.rotate_key(old, new) >= 1
    crypto.replace_master_key(new)
    assert pm.get("alpha")["cookie_json"]


# L2/L3/L4/L5 clone, totp trash, diagnostic, lock perms
def test_clone_overrides_and_ua(home):
    from src.profiles.clone import clone_profile
    pm = _pm(home)
    pm.create("src1", engine="patchright")
    with pytest.raises(ValueError, match="extra_overrides"):
        clone_profile(pm, "src1", "c1",
                      extra_overrides={"proxy": {"host": "h"}})
    persona, _notes = clone_profile(
        pm, "src1", "c2",
        extra_overrides={"user_agent": "CustomUA/1.0"})
    assert persona["user_agent"] == "CustomUA/1.0"


def test_totp_trashed_and_diagnostic_and_lock_perms(home):
    from src.profiles.diagnostic import storage_diagnostic
    from src.profiles.locks import acquire_profile_lock, lock_path
    from src.security.totp import TotpStore
    pm = _pm(home)
    pm.create("a b")
    store = TotpStore(db_path=pm.db_path)
    store.set_secret("a b", "JBSWY3DPEHPK3PXP")
    pm.delete("a b")
    with pytest.raises(ValueError, match="trash"):
        store.code_for("a b")
    os.makedirs(home / "profiles" / "a_b")
    diag = storage_diagnostic(["a b"], base_dir=str(home / "profiles"))
    assert diag["missing_dirs"] == ["a b"]
    assert [o["name"] for o in diag["orphan_dirs"]] == ["a_b"]
    lock = acquire_profile_lock("a b", owner="test")
    try:
        assert oct(os.stat(lock_path("a b")).st_mode & 0o777) == "0o600"
    finally:
        lock.release()


# M5/L9 session package
def test_session_package_hardening(home):
    from src.migrate.session_package import (default_package_path,
                                             validate_package)
    assert default_package_path("a/b") != default_package_path("a_b")
    base = {"version": 2, "source": "t",
            "profile": {"name": "x", "proxy": {
                "host": "h", "port": "8080.0", "type": "http",
                "evil": "drop-me"}},
            "tabs": [],
            "storage_state": {"cookies": [], "origins": [
                {"origin": "file:///etc", "localStorage": []}]}}
    with pytest.raises(ValueError):
        validate_package(base)
    base["storage_state"]["origins"] = []
    base["version"] = True
    with pytest.raises(ValueError):
        validate_package(base)
    base["version"] = 2
    clean = validate_package(base)
    assert clean["profile"]["proxy"] == {
        "host": "h", "port": 8080, "type": "http",
        "username": None, "password": None}
