#!/usr/bin/env python3
"""Master-scan lane6 (profiles/data/cookies/backup/migrate/TOTP).

Regression tests for L6-01..L6-24. Throwaway ANTIDETECT_HOME per
test (conftest); fake contexts use the documented engine semantics
(set_storage_state replaces whole state; Firefox reports only
origins loaded this launch). No real credentials anywhere.
"""
import csv
import json
import os
import sqlite3
import time
import zipfile

import pytest


@pytest.fixture()
def pm():
    from src.profiles.manager import ProfileManager
    return ProfileManager()


@pytest.fixture()
def managers(pm):
    from src.proxy.manager import ProxyManager
    return pm, ProxyManager()


# ------------------------------------------------------------- L6-01/04/05/23/24

def test_l601_trash_and_recreate_refuse_while_locked(pm):
    from src import paths
    from src.profiles.locks import acquire_profile_lock
    from src.security.totp import TotpStore
    pm.create("victim")
    TotpStore(db_path=pm.db_path).set_secret(
        "victim", "JBSWY3DPEHPK3PXP")
    live = os.path.join(paths.profile_dir("victim"), "live.txt")
    os.makedirs(os.path.dirname(live), exist_ok=True)
    open(live, "w").write("session")
    lock = acquire_profile_lock("victim", owner="gui")
    try:
        with pytest.raises(ValueError, match="in use"):
            pm.delete("victim")  # soft delete refused while running
        assert pm.get("victim")["deleted_at"] is None
    finally:
        lock.release()
    assert pm.delete("victim") is True  # trash now allowed
    # Lane A contract: a plain create over the trashed name
    # refuses with the trash message (never purges).
    with pytest.raises(ValueError, match="in trash"):
        pm.create("victim")
    assert open(live).read() == "session"
    # A lock taken on the trashed name still blocks the
    # explicit recreate-purge.
    lock = acquire_profile_lock("victim", owner="gui")
    try:
        with pytest.raises(ValueError, match="in use"):
            pm.create("victim", _purge_trashed=True)
        assert open(live).read() == "session"
        assert TotpStore(db_path=pm.db_path).has_totp("victim")
        assert pm.get("victim")["deleted_at"] is not None
    finally:
        lock.release()


def test_l604_rename_preserves_unreadable_fingerprint_blob(pm):
    pm.create("corrupt1")
    with sqlite3.connect(pm.db_path) as conn:
        conn.execute(
            "UPDATE profiles SET fingerprint_json = '{broken' "
            "WHERE name = 'corrupt1'")
    pm.rename("corrupt1", "corrupt2")
    with sqlite3.connect(pm.db_path) as conn:
        blob = conn.execute(
            "SELECT fingerprint_json FROM profiles "
            "WHERE name = 'corrupt2'").fetchone()[0]
    assert blob == "{broken"  # raw bytes untouched, PK moved
    assert pm.get("corrupt2")["name"] == "corrupt2"


def test_l605_clone_over_trashed_name_refuses(pm):
    from src.profiles.clone import clone_profile
    pm.create("srcp")
    pm.create("trashedclone")
    pm.delete("trashedclone")
    with pytest.raises(ValueError, match="in trash"):
        clone_profile(pm, "srcp", "trashedclone")
    assert pm.get("trashedclone")["deleted_at"] is not None


def test_l623_purge_trash_negative_refused(pm):
    pm.create("gone")
    pm.delete("gone")
    with pytest.raises(ValueError):
        pm.purge_trash(-1)
    assert pm.get("gone")["deleted_at"] is not None


def test_l624_group_casefold_and_clone_dropped_fields(pm):
    from src.profiles.clone import clone_profile
    pm.create_group("grp")
    with pytest.raises(ValueError, match="already exists"):
        pm.create_group("Grp")
    pm.create("clonesrc")
    with pytest.raises(ValueError, match="extra_overrides"):
        clone_profile(pm, "clonesrc", "clonedst",
                      extra_overrides={"remark": "hello"})
    with pytest.raises(KeyError):
        pm.get("clonedst")


# ------------------------------------------------------------- cookies L6-02/03/14/15/16

class FakePage:
    def __init__(self, ctx):
        self.ctx = ctx

    def goto(self, url, **kw):
        self.ctx.visited.append(url)
        origin = url.rstrip("/")
        if origin in self.ctx.fail_origins:
            raise RuntimeError("unreachable")
        # Materialising loads the origin's on-disk storage.
        if origin in self.ctx.disk_origins:
            self.ctx.current["origins"] = [
                o for o in self.ctx.current["origins"]
                if o["origin"] != origin]
            self.ctx.current["origins"].append(
                self.ctx.disk_origins[origin])

    def evaluate(self, script, items):
        self.ctx.replayed.extend(items)

    def close(self):
        pass


class FakeContext:
    """Documented semantics: storage_state reports only loaded
    origins; set_storage_state replaces the whole state."""

    def __init__(self, disk_origins=None, fail_origins=()):
        self.current = {"cookies": [], "origins": []}
        self.disk_origins = disk_origins or {}
        self.fail_origins = set(fail_origins)
        self.visited = []
        self.replayed = []
        self.applied_state = None
        self.jar = []

    def route(self, pattern, handler):
        pass

    def unroute(self, pattern, handler):
        pass

    def new_page(self):
        return FakePage(self)

    def storage_state(self, indexed_db=None):
        return json.loads(json.dumps(self.current))

    def set_storage_state(self, state):
        self.applied_state = state
        self.current = json.loads(json.dumps(state))
        self.jar = list(state["cookies"])

    def add_cookies(self, cookies):
        self.jar.extend(cookies)

    def cookies(self):
        return list(self.jar)


def _origin(host, key="keepme"):
    return {"origin": "https://%s" % host,
            "localStorage": [{"name": key, "value": "v"}]}


def test_l602_additive_origin_import_materialises_disk_origins(pm):
    from src import paths
    from src.cookies import manager as ck
    pm.create("cfprof", engine="camoufox")
    storage = os.path.join(paths.profile_dir("cfprof"),
                           "storage", "default",
                           "https+++a.com")
    os.makedirs(storage, exist_ok=True)
    ctx = FakeContext(disk_origins={"https://a.com": _origin("a.com")})
    counts = ck.apply_storage_state(
        ctx, [], [_origin("b.com", "new")], engine_name="camoufox",
        clear=False, profile_name="cfprof")
    origins = {o["origin"] for o in ctx.applied_state["origins"]}
    assert origins == {"https://a.com", "https://b.com"}
    assert counts["origins_applied"] == 1


def test_l602_unmaterialisable_origin_falls_back_without_wipe(pm):
    from src import paths
    from src.cookies import manager as ck
    pm.create("cfprof2", engine="camoufox")
    storage = os.path.join(paths.profile_dir("cfprof2"),
                           "storage", "default", "https+++a.com")
    os.makedirs(storage, exist_ok=True)
    ctx = FakeContext(
        disk_origins={"https://a.com": _origin("a.com")},
        fail_origins={"https://a.com"})
    counts = ck.apply_storage_state(
        ctx, [], [_origin("b.com", "new")], engine_name="camoufox",
        clear=False, profile_name="cfprof2")
    assert ctx.applied_state is None  # replacing path never taken
    assert counts["origins_merge_note"]
    assert ctx.replayed == [{"name": "new", "value": "v"}]


def test_l603_pending_cookie_json_kept_after_partial_landing(pm):
    from src.cookies.manager import apply_pending_cookie_json
    now = int(time.time())
    payload = json.dumps({"cookies": [
        {"name": "good", "value": "1", "domain": "x.com",
         "path": "/", "expires": now + 3600},
        {"name": "old", "value": "2", "domain": "x.com",
         "path": "/", "expires": now - 3600},
        {"name": "rejected", "value": "3", "domain": "x.com",
         "path": "/", "expires": now + 3600},
    ], "origins": []})
    pm.create("pend", cookie_json=payload)

    class Jar(FakeContext):
        def add_cookies(self, cookies):
            # Engine rejects one cookie silently.
            self.jar = [c for c in cookies
                        if c.get("name") == "good"]
            for c in self.jar:
                c.setdefault("domain", "x.com")
                c.setdefault("path", "/")

    counts = apply_pending_cookie_json(
        pm.get("pend"), Jar(), "patchright", profile_manager=pm)
    assert counts["cookies_applied"] == 2
    assert counts["cookies_verified"] == 1
    assert counts["cookies_dropped_expired"] == 1
    assert counts["pending_cookie_json_kept"] is True
    assert pm.get("pend")["cookie_json"] == payload


def test_l614_partitioned_cookies_survive_merge_and_dedupe():
    from src.cookies import manager as ck
    base = {"name": "n", "value": "1", "domain": "x.com",
            "path": "/", "expires": 1893456000}
    c1 = dict(base, partitionKey={"topLevelSite": "https://a.com"})
    c2 = dict(base, value="2",
              partitionKey={"topLevelSite": "https://b.com"})
    state, _made = ck._merge_state(
        {"cookies": [], "origins": []}, [c1, c2], [], "patchright")
    assert len(state["cookies"]) == 2
    ctx = FakeContext()
    counts = ck.apply_storage_state(ctx, [c1, c2], [],
                                    engine_name="patchright")
    assert counts["cookies_expected"] == 2


def test_l615_netscape_flag_and_empty_value_round_trip():
    from src.cookies import manager as ck
    text = (".example.com\tFALSE\t/\tTRUE\t1893456000\thostonly\tv1\n"
            "sub.example.com\tTRUE\t/\tFALSE\t1893456000\tdomain\tv2\n"
            "example.com\tFALSE\t/\tFALSE\t1893456000\tempty\t\n")
    cookies = ck.parse_netscape(text)
    by_name = {c["name"]: c for c in cookies}
    assert by_name["hostonly"]["hostOnly"] is True
    assert by_name["hostonly"]["domain"] == "example.com"
    assert by_name["domain"]["hostOnly"] is False
    assert by_name["domain"]["domain"] == ".sub.example.com"
    assert by_name["empty"]["value"] == ""
    out = ck.to_netscape(cookies)
    again = {c["name"]: c for c in ck.parse_netscape(out)}
    assert again["hostonly"]["hostOnly"] is True
    assert again["domain"]["hostOnly"] is False
    assert again["empty"]["value"] == ""


def test_l616_garbage_cookie_files_are_errors(tmp_path):
    from src.cookies import manager as ck
    for garbage in ("not a cookie file at all", "42",
                    '{"cookies": {"a": 1}}', '{"hello": "world"}'):
        state = ck.parse_storage_state(garbage)
        assert state["cookies"] == [] and state["parse_error"]
        assert state["invalid"] >= 1
    # Valid empty stays a clean empty.
    for empty in ("", "[]", '{"cookies": [], "origins": []}',
                  "# Netscape HTTP Cookie File\n"):
        state = ck.parse_storage_state(empty)
        assert state["parse_error"] is None and state["invalid"] == 0
    path = tmp_path / "garbage.txt"
    path.write_text("total garbage here")
    result = ck.import_cookies("any", str(path))
    assert result["imported"] == 0 and "error" in result


# ------------------------------------------------------------- backup L6-06/07/08/23

def test_l606_backup_lists_unreadable_fingerprint_and_restore_warns(pm):
    from src import paths
    from src.sessions.profile_backup import create_backup, restore_backup
    pm.create("brokenfp")
    os.makedirs(paths.profile_dir("brokenfp"), exist_ok=True)
    open(os.path.join(paths.profile_dir("brokenfp"), "s.txt"),
         "w").write("session")
    with sqlite3.connect(pm.db_path) as conn:
        conn.execute(
            "UPDATE profiles SET fingerprint_json = '{broken' "
            "WHERE name = 'brokenfp'")
    info = create_backup("brokenfp", pm)
    assert "fingerprint_unreadable" in info["secrets_stripped"]
    assert info["fingerprint_unreadable"] is True
    result = restore_backup(info["path"], pm)
    assert result["fingerprint_unreadable"] is True
    assert result["identity_warning"]


def test_l607_legacy_backup_failure_leaves_no_partial_zip(pm, monkeypatch):
    from src import paths
    from src.sessions import backup as legacy
    pm.create("leg")
    d = paths.profile_dir("leg")
    os.makedirs(d, exist_ok=True)
    for name in ("1.txt", "2.txt", "3.txt"):
        open(os.path.join(d, name), "w").write(name)
    real_write = zipfile.ZipFile.write
    calls = {"n": 0}

    def flaky(self, filename, arcname=None, *a, **kw):
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("disk full (simulated)")
        return real_write(self, filename, arcname, *a, **kw)

    monkeypatch.setattr(zipfile.ZipFile, "write", flaky)
    with pytest.raises(OSError):
        legacy.backup_profile("leg")
    assert legacy.list_backups("leg") == []


def test_l608_legacy_restore_rollback_empty_target(pm):
    from src import paths
    from src.sessions import backup as legacy
    pm.create("rest")
    target = paths.profile_dir("rest")
    os.makedirs(target, exist_ok=True)
    root = os.path.join(paths.backups_dir(create=True), "rest")
    os.makedirs(root, exist_ok=True)
    bad = os.path.join(root, "bad.zip")
    with zipfile.ZipFile(bad, "w") as zf:
        zf.writestr("a.txt", "a")
        zf.writestr("../escape.txt", "x")
    with pytest.raises(ValueError):
        legacy.restore_profile("rest", bad)
    assert os.listdir(target) == []  # partial extraction rolled back
    good = os.path.join(root, "good.zip")
    with zipfile.ZipFile(good, "w") as zf:
        zf.writestr("a.txt", "a")
    legacy.restore_profile("rest", good)  # retry works
    assert open(os.path.join(target, "a.txt")).read() == "a"


def test_l623_fresh_name_truncates_long_base(pm):
    from src.sessions.profile_backup import _fresh_name
    base = "a" * 100
    name = _fresh_name(pm, base)
    assert len(name) <= 100 and name.endswith("-restored")


# ------------------------------------------------------------- crypto/TOTP L6-09/10/21

def test_l609_rotation_covers_without_rowid_tables(pm):
    from cryptography.fernet import Fernet
    from src import paths
    from src.security import crypto
    old = crypto.get_or_create_key()
    token = crypto.encrypt_value("throwaway-secret")
    with sqlite3.connect(paths.profiles_db()) as conn:
        conn.execute(
            "CREATE TABLE wr_store (k TEXT PRIMARY KEY, v TEXT) "
            "WITHOUT ROWID")
        conn.execute("INSERT INTO wr_store VALUES ('a', ?)", (token,))
        conn.commit()
    new = Fernet.generate_key()
    assert crypto.rotate_key(old, new) >= 1
    crypto.replace_master_key(new)
    with sqlite3.connect(paths.profiles_db()) as conn:
        stored = conn.execute(
            "SELECT v FROM wr_store WHERE k = 'a'").fetchone()[0]
    assert crypto.decrypt_value(stored) == "throwaway-secret"


def test_l610_empty_master_key_regenerates_without_ciphertext():
    from src import paths
    from src.security import crypto
    os.makedirs(paths.data_dir(), exist_ok=True)
    open(paths.master_key_path(), "wb").close()  # crash-truncated
    token = crypto.encrypt_str("hello")
    assert crypto.decrypt_str(token) == "hello"


def test_l610_corrupt_master_key_with_ciphertext_refuses(pm):
    from src import paths
    from src.security import crypto
    crypto.get_or_create_key()
    pm.create("encprof", cookie_json='{"cookies": []}')
    open(paths.master_key_path(), "wb").write(b"garbage")
    with pytest.raises(RuntimeError, match="restore .master.key"):
        crypto.encrypt_str("hello")


def test_l621_totp_ghost_profile_and_foreign_dir_chmod(pm, tmp_path):
    from src.security.totp import TotpStore
    pm.create("totpprof")
    store = TotpStore(db_path=pm.db_path)
    store.set_secret("totpprof", "JBSWY3DPEHPK3PXP")
    assert store.code_for("totpprof")["code"]
    with sqlite3.connect(pm.db_path) as conn:
        conn.execute("DELETE FROM profiles WHERE name = 'totpprof'")
        conn.commit()
    with pytest.raises(KeyError):
        store.code_for("totpprof")
    shared = tmp_path / "shared"
    shared.mkdir()
    os.chmod(shared, 0o755)
    TotpStore(db_path=str(shared / "x.db"))
    assert oct(os.stat(shared).st_mode)[-3:] == "755"


# ------------------------------------------------------------- bulk L6-11/17/19/20

def test_l611_preview_mirrors_trash_and_case_variants(managers, tmp_path):
    from src.bulk.importer import bulk_import, bulk_import_preview
    pm, xm = managers
    pm.create("Taken")
    pm.create("gone")
    pm.delete("gone")
    path = tmp_path / "in.csv"
    path.write_text("name\ntaken\ngone\nfresh\n")
    preview = bulk_import_preview(str(path), profile_manager=pm,
                                  proxy_manager=xm)
    actions = {r["name"]: r["action"] for r in preview["rows"]}
    assert actions == {"taken": "error", "gone": "skip_duplicate",
                       "fresh": "create"}
    out = bulk_import(str(path), profile_manager=pm, proxy_manager=xm)
    assert out["created"] == 1 and out["skipped"] == ["gone"]
    assert len(out["errors"]) == 1


def test_l617_bulk_groups_only_for_created_rows(managers, tmp_path):
    from src.bulk.importer import bulk_import
    pm, xm = managers
    pm.create("dup")
    path = tmp_path / "in.csv"
    path.write_text(
        "name,group_name\ndup,orphangroup\nfresh1,realgroup\n")
    out = bulk_import(str(path), profile_manager=pm, proxy_manager=xm)
    assert out["created"] == 1
    groups = {g["name"] for g in pm.list_groups()}
    assert "orphangroup" not in groups and "realgroup" in groups
    assert pm.get("fresh1")["group_name"] == "realgroup"


def test_l619_template_non_string_values_allowlist_checked(
        managers, tmp_path):
    from src.bulk.importer import bulk_import, save_template
    pm, xm = managers
    save_template("bad", {"canvas_seed": 12345678,
                          "geolocation": {"latitude": 1},
                          "fonts": ["Arial"]})
    path = tmp_path / "in.csv"
    path.write_text("name\ntemplated\n")
    out = bulk_import(str(path), template="bad",
                      profile_manager=pm, proxy_manager=xm)
    assert out["created"] == 0 and out["errors"]
    with pytest.raises(KeyError):
        pm.get("templated")


def test_l620_bulk_export_round_trip_preserves_fields(managers, tmp_path):
    from src.bulk.importer import bulk_export, bulk_import
    from src.profiles.manager import ProfileManager
    pm, xm = managers
    pm.create("rt", tags=["a;b"], startup_urls=["https://x.com/?a=1;b=2"],
              user_agent="CustomUA/9.0 (Windows NT 10.0)")
    path = tmp_path / "out.csv"
    result = bulk_export(str(path), profile_manager=pm, proxy_manager=xm)
    assert result == 1
    assert "canvas_seed" in result.report[
        "non_exported_identity_fields"]["rt"]
    pm2 = ProfileManager(db_path=str(tmp_path / "other.db"))
    out = bulk_import(str(path), profile_manager=pm2, proxy_manager=xm)
    assert out["created"] == 1, out
    persona = pm2.get("rt")
    assert persona["tags"] == ["a;b"]
    assert persona["startup_urls"] == ["https://x.com/?a=1;b=2"]
    assert "CustomUA/9.0" in (persona.get("user_agent") or "")


# ------------------------------------------------------------- migrate L6-12/13/17/18/22

def test_l612_failed_apply_keeps_startup_urls(pm, monkeypatch):
    from src.migrate import session_import
    from src.migrate.session_package import build_package
    pm.create("existing", engine="patchright",
              startup_urls=["https://keep.example/"])
    pkg = build_package(
        source="test", profile={"name": "existing"},
        tabs=[{"url": "https://new.example/", "title": ""}],
        storage_state={"cookies": [], "origins": []})

    class Boom:
        def launch_profile(self, persona, headless=True):
            raise RuntimeError("launch failed (simulated)")

    monkeypatch.setattr(session_import, "get_engine",
                        lambda name: Boom())
    with pytest.raises(RuntimeError):
        session_import.apply_session_package(
            pkg, profile_manager=pm, profile_name="existing")
    assert pm.get("existing")["startup_urls"] == [
        "https://keep.example/"]


def test_l613_full_session_never_stops_unknown_endpoint(
        managers, monkeypatch):
    from src.migrate import full_session
    pm, xm = managers

    class FakeAds:
        def __init__(self):
            self.stopped = []
            self.active_calls = 0

        def list_profiles(self, page=1, page_size=100):
            return [{"user_id": "1", "name": "adsprof"}]

        def active_profile(self, pid):
            self.active_calls += 1
            if self.active_calls == 1:
                return {"status": "inactive"}
            return {"status": "active"}  # no debug_port: unknown

        def start_profile(self, pid):
            return {"debug_port": "9222"}

        def cdp_endpoint(self, data):
            return "http://127.0.0.1:%s" % data["debug_port"]

        def stop_profile(self, pid):
            self.stopped.append(pid)

    ads = FakeAds()
    monkeypatch.setattr(
        full_session, "extract_session",
        lambda endpoint, **kw: {"tabs": []})
    monkeypatch.setattr(
        full_session, "apply_session_package",
        lambda pkg, **kw: {"tabs": 0, "cookies_applied": 0,
                           "origins_applied": 0, "notes": []})
    out = full_session.run_full_session_import(
        "1", profile_manager=pm, proxy_manager=xm, client=ads)
    assert out["profile"] == "adsprof"
    assert ads.stopped == []  # unknown endpoint: user's instance safe


def test_l617_competitor_orphans_rolled_back(managers):
    from src.migrate.competitor import apply_plan
    pm, xm = managers
    long_tag = "x" * 65
    data = ("name,group,tags,proxy_host,proxy_port\n"
            "comp1,orphangroup,%s,10.0.0.1,8080\n" % long_tag)
    out = apply_plan(data, profile_manager=pm, proxy_manager=xm)
    assert out["created"] == []
    assert "orphangroup" not in {g["name"] for g in pm.list_groups()}
    with pytest.raises(KeyError):
        xm.get("import-comp1")


def test_l618_proxy_url_string_and_dict_screen_import(managers):
    from src.migrate.importers import profile_from_export
    pm, xm = managers
    persona, issues = profile_from_export({
        "name": "urlproxy",
        "proxy": "socks5://10.0.0.9:1080",
        "screen": {"width": 1366, "height": 768},
    }, profile_manager=pm, proxy_manager=xm)
    assert persona["proxy"]["host"] == "10.0.0.9"
    assert persona["proxy"]["type"] == "socks5"
    assert persona["screen"] == {"width": 1366, "height": 768}
    # Unrecognised proxy shape is reported, never silent-direct.
    _persona2, issues2 = profile_from_export({
        "name": "weirdproxy", "proxy": {"endpoint": "nowhere"},
    }, profile_manager=pm, proxy_manager=xm)
    assert any("unrecognised shape" in i for i in issues2)


def test_l622_adspower_txt_spaced_and_duplicate_keys():
    from src.migrate.adspower_txt import parse_adspower_txt
    text = ("name: first\n"
            "name: second\n"
            "Profile Name: spaced\n"
            "tabs: https://example.com/\n")
    entries = parse_adspower_txt(text)
    assert entries[0]["name"] == "first"  # first value kept
    assert any("duplicate key" in i for i in entries[0]["issues"])
    text2 = "Profile Name: spacedonly\ntabs: https://example.com/\n"
    entries2 = parse_adspower_txt(text2)
    assert entries2[0]["name"] == "spacedonly"
