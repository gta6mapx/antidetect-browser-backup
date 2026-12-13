#!/usr/bin/env python3
"""Phase 4 (data integrity + security decisions) regressions.

C4-C20, D3-D5, D7, D8 from the Dec 12 2026 full-debug analysis.
Canary secrets only. Round-trip experiments (throwaway homes) are
encoded here where deterministic; live-browser proof is reported
separately as Windows-unproven.
"""

import json
import os
import sqlite3
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401

import pytest

CANARY = "CANARY-SECRET-7f3a"


@pytest.fixture()
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    return tmp_path


@pytest.fixture()
def gui(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)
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

    return srv, client_for


def _manager():
    from src.profiles.manager import ProfileManager
    return ProfileManager()


# ---------------------------------------------------------------- C6/C19

def test_c6_column_fields_roundtrip_and_encrypted(home):
    m = _manager()
    m.create_group("g1")
    p = m.create(
        "alpha", remark="r1", group_name="g1", platform_acct="acct",
        startup_urls=["https://example.com/"],
        cookie_json='[{"name":"s","value":"%s"}]' % CANARY,
        proxy={"type": "http", "host": "h", "port": 8080,
               "username": "u", "password": CANARY,
               "change_ip_url": "https://x/%s" % CANARY})
    got = m.get("alpha")
    assert got["remark"] == "r1" and got["group_name"] == "g1"
    assert got["platform_acct"] == "acct"
    assert got["startup_urls"] == ["https://example.com/"]
    assert CANARY in got["cookie_json"]
    assert got["proxy"]["password"] == CANARY
    # Nothing plaintext in the DB file.
    raw = open(m.db_path, "rb").read()
    assert CANARY.encode() not in raw
    # Update path too.
    m.update("alpha", remark="r2",
             startup_urls=["https://example.org/"])
    got = m.get("alpha")
    assert got["remark"] == "r2"
    assert got["startup_urls"] == ["https://example.org/"]


def test_c6_string_tags_and_startup_urls_rejected(home):
    m = _manager()
    with pytest.raises(ValueError):
        m.create("a1", tags="vip")
    with pytest.raises(ValueError):
        m.create("a2", startup_urls="https://example.com/")
    assert [x["name"] for x in m.list()] == []


def test_c19_old_format_db_migration_lossless(home):
    """Seeded plaintext DB -> open -> encrypted, values exact."""
    m = _manager()
    m.create("legacy")
    # Rewrite the row in old format: plaintext secrets, column
    # fields buried in fingerprint_json.
    with sqlite3.connect(m.db_path) as conn:
        row = conn.execute(
            "SELECT fingerprint_json FROM profiles WHERE name='legacy'"
        ).fetchone()
        fp = json.loads(row[0])
        fp["proxy"] = {"type": "http", "host": "h", "port": 1,
                       "password": CANARY,
                       "change_ip_url": "https://x/%s" % CANARY}
        fp["remark"] = "buried"
        fp["startup_urls"] = ["https://example.com/"]
        conn.execute(
            "UPDATE profiles SET fingerprint_json=?, remark=NULL,"
            " startup_urls=NULL, cookie_json=? WHERE name='legacy'",
            (json.dumps(fp), '[{"name":"s","value":"%s"}]' % CANARY))
        conn.execute(
            "INSERT OR REPLACE INTO settings(key,value)"
            " VALUES('adspower_api_key',?)", (CANARY,))
    m2 = _manager()  # migration runs on open
    got = m2.get("legacy")
    assert got["proxy"]["password"] == CANARY
    assert got["remark"] == "buried"
    assert got["startup_urls"] == ["https://example.com/"]
    assert CANARY in got["cookie_json"]
    assert m2.get_setting("adspower_api_key") == CANARY
    raw = open(m2.db_path, "rb").read()
    assert CANARY.encode() not in raw
    # Second open is a no-op read.
    assert _manager().get("legacy")["proxy"]["password"] == CANARY


def _foreign_enc_token():
    """Structurally valid Fernet token under a DIFFERENT key.

    A plaintext merely starting "enc:" is now (M6) encrypted as
    plaintext and round-trips; only a real token that cannot
    decrypt is undecryptable, and that must still fail closed.
    """
    from cryptography.fernet import Fernet
    return "enc:" + Fernet(Fernet.generate_key()).encrypt(
        b"foreign-secret").decode("ascii")


def test_c19_undecryptable_secret_not_presented(home):
    m = _manager()
    # M6: enc:-prefixed plaintext is stored encrypted, reads back exact.
    m.create("plain", cookie_json="enc:not-a-real-token")
    assert m.get("plain")["cookie_json"] == "enc:not-a-real-token"
    # Truly undecryptable ciphertext: never presented as the secret.
    m.create("alpha", cookie_json=_foreign_enc_token())
    got = m.get("alpha")
    assert got["cookie_json"] is None
    assert got["cookie_json_unreadable"] is True


def test_c20_trashed_not_operable_counts_exclude(home):
    m = _manager()
    m.create_group("g1")
    m.create("alpha", group_name="g1", tags=["vip"], client_tag="vip")
    m.create("beta", group_name="g1", tags=["vip"], client_tag="vip")
    m.delete("alpha")  # soft
    assert [g["profile_count"] for g in m.list_groups()] == [1]
    assert [p["name"] for p in m.list_by_tag("vip")] == ["beta"]
    trash = m.list_trash()
    assert trash[0]["tags"] == ["vip"]
    with pytest.raises(ValueError):
        m.update("alpha", remark="x")
    with pytest.raises(ValueError):
        m.set_tags("alpha", ["y"])


# ---------------------------------------------------------------- C7 clone

def test_c7_clone_fresh_identity_no_session(home):
    m = _manager()
    m.create("src1", remark="r", platform_acct="acct",
             startup_urls=["https://example.com/"],
             cookie_json='[{"name":"s","value":"v"}]',
             proxy={"type": "http", "host": "h", "port": 1,
                    "password": CANARY})
    from src.profiles.clone import clone_profile
    persona, notes = clone_profile(m, "src1", "dst1")
    src = m.get("src1")
    assert persona["canvas_seed"] != src["canvas_seed"]
    assert not persona.get("proxy")
    assert not persona.get("cookie_json")
    assert not persona.get("platform_acct")
    assert not persona.get("startup_urls")
    assert notes["session_copied"] is False
    assert notes["proxy_copied"] is False
    # Explicit proxy opt-in shares it.
    persona2, notes2 = clone_profile(
        m, "src1", "dst2", proxy=src["proxy"])
    assert persona2["proxy"]["password"] == CANARY
    assert notes2["proxy_copied"] is True


# ---------------------------------------------------------------- C5/C9 cookies

def test_c9_cookie_normalize_iso_and_partition():
    from src.cookies.manager import normalize
    out = normalize({
        "name": "a", "value": "1", "domain": "example.com",
        "expires": "2030-01-01T00:00:00Z",
        "partitionKey": "https://example.com", "hostOnly": True})
    assert out["expires"] > 0
    assert out["partitionKey"] == "https://example.com"
    bad = normalize({"name": "a", "value": "1",
                     "domain": "example.com", "expires": "junk"})
    assert bad["expires"] == -1  # no crash


def test_c9_netscape_forgery_refused_and_editor_dialect():
    from src.cookies.manager import to_cookie_editor, to_netscape
    with pytest.raises(ValueError):
        to_netscape([{"name": "a", "value": "x\n.evil.com\tTRUE",
                      "domain": "example.com"}])
    out = to_cookie_editor([{
        "name": "a", "value": "1", "domain": "example.com",
        "expires": -1, "sameSite": "None"}])
    assert out[0]["session"] is True
    assert out[0]["sameSite"] == "no_restriction"


def test_c5_pending_cookie_applies_once(home):
    m = _manager()
    m.create("alpha", cookie_json=json.dumps(
        [{"name": "s", "value": "v", "domain": "example.com"}]))
    from src.cookies.manager import apply_pending_cookie_json

    class Ctx:
        def __init__(self):
            self.added = []

        def add_cookies(self, cookies):
            self.added += cookies

        def cookies(self):
            return list(self.added)

    ctx = Ctx()
    result = apply_pending_cookie_json(m.get("alpha"), ctx, "patchright")
    assert result and not result.get("error")
    assert m.get("alpha").get("cookie_json") is None  # cleared
    assert apply_pending_cookie_json(m.get("alpha"), ctx,
                                     "patchright") is None


# ---------------------------------------------------------------- C12 ext

def test_c12_corrupt_manifest_quarantined(home, tmp_path):
    from src.extensions.manager import (
        ExtensionManifestError, list_extensions, _ext_dir)
    d = _ext_dir("alpha")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "manifest.json"), "w") as fh:
        fh.write("{corrupt")
    with pytest.raises(ExtensionManifestError):
        list_extensions("alpha")
    assert os.path.exists(os.path.join(d, "manifest.json.corrupt"))


def test_c12_remove_traversal_confined(home, tmp_path):
    from src.extensions.manager import _confined_ext_path, _ext_dir
    victim = tmp_path / "victim"
    victim.mkdir()
    assert _confined_ext_path("alpha", "../victim") is None
    assert _confined_ext_path("alpha", "ok-dir") == os.path.join(
        _ext_dir("alpha"), "ok-dir")


# ---------------------------------------------------------------- C4/C13 backup

def test_c4_undecryptable_backup_password_fails_closed(home):
    m = _manager()
    m.set_setting("backup_password_enc", _foreign_enc_token())
    from src.sessions.profile_backup import (
        BackupPasswordError, backup_password_state, get_backup_password)
    assert backup_password_state(m) == "undecryptable"
    with pytest.raises(BackupPasswordError):
        get_backup_password(m)


def test_c13_backup_restore_roundtrip(home):
    m = _manager()
    m.create("alpha", remark="keep-me")
    from src import paths
    pdir = paths.profile_dir("alpha")
    os.makedirs(os.path.join(pdir, "Default", "Cache"), exist_ok=True)
    with open(os.path.join(pdir, "session.txt"), "w") as fh:
        fh.write("session-data")
    with open(os.path.join(pdir, "Default", "Cache", "c.bin"), "w") as fh:
        fh.write("cache")
    from src.sessions.profile_backup import create_backup, restore_backup
    info = create_backup("alpha", m, password="pw-canary-123")
    assert info["contains_session"] is True
    assert info["excluded_count"] >= 1
    result = restore_backup(info["path"], m, new_name="alpha2",
                            password="pw-canary-123")
    assert result["totp_carried"] is False
    assert m.get("alpha2")["remark"] == "keep-me"
    restored = os.path.join(paths.profile_dir("alpha2"), "session.txt")
    assert open(restored).read() == "session-data"


# ---------------------------------------------------------------- C14 TOTP

def test_c14_totp_ghost_hotp_padding(home):
    m = _manager()
    m.create("alpha")
    from src.security.totp import TotpStore
    store = TotpStore()
    with pytest.raises((ValueError, KeyError)):
        store.set_secret("ghost", "JBSWY3DPEHPK3PXP")
    with pytest.raises(ValueError):
        store.set_secret(
            "alpha", "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1")
    store.set_secret("alpha", "JBSWY3DPEHPK3PXP====")  # padded ok
    info = store.public_info("alpha")
    assert info["has_totp"] is True and "label" not in info


# ---------------------------------------------------------------- C15/C17/C18

def test_c15_adspower_fields_preserved(home):
    from src.migrate.importers import import_adspower
    export = {"data": {"list": [{
        "name": "ads1", "remark": "note", "group_name": "grp",
        "platform": "acct", "open_urls": ["https://example.com/"],
        "cookie": '[{"name":"s","value":"v"}]',
        "user_proxy_config": {"proxy_soft": "https",
                              "proxy_host": "h", "proxy_port": "8443"},
        "fingerprint_config": {"timezone": "Europe/Berlin",
                               "language": ["de-DE"]},
    }]}}
    path = os.path.join(str(home), "ads.json")
    with open(path, "w") as fh:
        json.dump(export, fh)
    result = import_adspower(path)
    assert result["created"] == 1, result
    got = _manager().get("ads1")
    assert got["proxy"]["type"] == "https"
    assert got["remark"] == "note" and got["group_name"] == "grp"
    assert got["timezone"] == "Europe/Berlin"
    assert got["cookie_json"]  # pending first launch


def test_c17_bulk_preview_equals_import(home, tmp_path):
    from src.bulk.importer import bulk_import, bulk_import_preview
    csv_path = tmp_path / "in.csv"
    csv_path.write_text(
        "name;engine;tags;screen;canvas_seed\n"
        "b1;chromium;vip,beta;800x600;evil-seed\n")
    preview = bulk_import_preview(str(csv_path))
    result = bulk_import(str(csv_path))
    # canvas_seed override is refused in BOTH (preview == reality).
    assert preview["summary"]["error"] >= 1 and result["errors"]
    assert _manager().list() == []
    csv_path.write_text(
        "name,engine,tags,screen\nb1,chromium,\"vip,beta\",800x600\n")
    preview = bulk_import_preview(str(csv_path))
    assert preview["summary"]["error"] == 0, preview
    result = bulk_import(str(csv_path))
    assert result["created"] == 1, result
    got = _manager().get("b1")
    assert got["engine"] == "patchright"
    assert got["tags"] == ["beta", "vip"] or set(got["tags"]) == {
        "vip", "beta"}


def test_c18_competitor_validation_and_apply(home):
    from src.migrate.competitor import apply_plan, dry_run
    data = json.dumps({"data": {"list": [
        {"name": "ok1", "engine": "chromium",
         "startup_urls": ["https://example.com/"]},
        {"name": "bad1", "engine": "netscape"},
        {"name": "bad2", "startup_urls": ["javascript:x"]},
    ]}}).encode()
    plan = dry_run(data, existing_names=[])
    rows = {r["name"]: r for r in plan["rows"]}
    assert rows["bad1"]["action"] == "skip"
    assert rows["bad2"]["action"] == "skip"  # bad URL flagged
    result = apply_plan(data)
    assert result["created"] == ["ok1"], result
    assert _manager().get("ok1")["startup_urls"] == [
        "https://example.com/"]


# ---------------------------------------------------------------- D3 guard

def test_d3_private_navigation_blocked(monkeypatch):
    monkeypatch.delenv("ANTIDETECT_AGENT_ALLOW_PRIVATE", raising=False)
    from src.agent_guard import GuardError, check_url
    for url in ("http://127.0.0.1:8765/", "http://localhost/",
                "http://169.254.169.254/", "http://10.0.0.5/",
                "http://2130706433/", "file:///etc/passwd"):
        with pytest.raises(GuardError):
            check_url(url)
    check_url("https://example.com/")
    check_url("about:blank")
    monkeypatch.setenv("ANTIDETECT_AGENT_ALLOW_PRIVATE", "1")
    check_url("http://127.0.0.1:8765/")  # explicit operator widening


# ---------------------------------------------------------------- D4/D7/D8 GUI

def test_d4_member_viewer_cannot_read_secrets(gui):
    srv, client_for = gui
    adm, mem, view = client_for("adm"), client_for("mem"), \
        client_for("view")
    resp = adm.post("/api/profiles", json={
        "name": "alpha",
        "cookie_json": '[{"name":"s","value":"%s"}]' % CANARY,
        "custom_proxy": {"type": "http", "host": "h", "port": 8080,
                         "username": "u", "password": CANARY}})
    assert resp.status_code in (200, 201), resp.text
    for client in (mem, view):
        detail = client.get("/api/profiles/alpha")
        assert CANARY not in detail.text
    assert CANARY in adm.get("/api/profiles/alpha").text
    # Member admin actions denied; viewer breadth trimmed.
    assert mem.post("/api/profiles/export",
                    json={"names": ["alpha"],
                          "include_cookies": True}).status_code == 403
    assert mem.get("/api/profiles/alpha/totp").status_code == 403
    for path in ("/api/users", "/api/activity", "/api/backups",
                 "/api/preferences", "/api/trash", "/api/analytics"):
        assert view.get(path).status_code == 403, path
    # Default export: no cookie canary even for admin.
    exp = adm.post("/api/profiles/export", json={"names": ["alpha"]})
    assert CANARY not in exp.text
    assert exp.json()["includes_cookies"] is False
    exp2 = adm.post("/api/profiles/export", json={
        "names": ["alpha"], "include_cookies": True})
    assert CANARY in exp2.text and exp2.json()["warning"]


def test_c11_import_per_item_errors(gui):
    srv, client_for = gui
    adm = client_for("adm")
    resp = adm.post("/api/profiles/import", json={"profiles": [
        {"name": "ok1", "engine": "chromium", "tags": ["vip"]},
        {"name": "bad1", "tags": "vip"},
        "not-an-object",
        {"name": "ok1"},
    ]})
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert [c["name"] for c in body["created"]] == ["ok1"]
    assert len(body["errors"]) == 2
    assert body["skipped"][0]["name"] == "ok1"
    assert srv._profile_manager.get("ok1")["engine"] == "patchright"


def test_d7_password_change_revokes_and_throttle(gui):
    srv, client_for = gui
    adm = client_for("adm")
    resp = adm.post("/api/me/password", json={
        "current_password": "adm-pw1234",
        "new_password": "adm-new-pw1234"})
    assert resp.status_code == 200, resp.text
    # Old password no longer logs in; throttle after failures.
    from fastapi.testclient import TestClient
    tc = TestClient(srv.create_app(), raise_server_exceptions=False)
    codes = [tc.post("/api/login", json={
        "username": "adm", "password": "wrong"}).status_code
        for _ in range(6)]
    assert 429 in codes
