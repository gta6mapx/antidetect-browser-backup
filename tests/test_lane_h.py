"""Lane H: bulk proxy tools, scheduled backups, TOTP, competitor dry-run."""
import io
import json
import os
import time
import zipfile

import pytest


@pytest.fixture()
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    monkeypatch.setenv("ANTIDETECT_BACKUP_SCHEDULER", "0")
    return tmp_path


@pytest.fixture()
def managers(home):
    from src.profiles.manager import ProfileManager
    from src.proxy.manager import ProxyManager
    return ProfileManager(), ProxyManager()


def _proxy(host, port=8080, **kw):
    return {"host": host, "port": port, "type": "http", **kw}


def _tools(managers, checker=None, running=()):
    from src.proxy.bulk_tools import BulkProxyTools
    pm, xm = managers
    return BulkProxyTools(xm, pm, running_fn=lambda n: n in running,
                          checker=checker,
                          direct_ip_fn=lambda: "203.0.113.9")


# ---------------------------------------------------------------- bulk
def test_preview_apply_order_and_spare_prune(managers):
    pm, _xm = managers
    pm.create("p1")
    pm.create("p2")
    tools = _tools(managers)
    tools.add_spares([_proxy("10.0.0.1", username="spare-user",
                      password="spare-pw"),
                      _proxy("10.0.0.2")])
    preview = tools.preview("assign_pool", ["p1", "p2"])
    assert preview["summary"] == {"assign": 2, "skip": 0, "total": 2}
    assert "spare-pw" not in json.dumps(preview)  # no secret in preview
    events = []
    out = tools.apply(preview["preview_id"], progress=events.append)
    assert out["applied"] == 2 and len(events) == 2
    hosts = {pm.get(n)["proxy"]["host"] for n in ("p1", "p2")}
    assert hosts == {"10.0.0.1", "10.0.0.2"}  # no IP sharing
    assert tools.list_spares() == []  # taken spares auto-pruned


def test_order_mode_refuses_ip_sharing(managers):
    pm, _xm = managers
    for name in ("p1", "p2", "p3"):
        pm.create(name)
    tools = _tools(managers)
    with pytest.raises(ValueError, match="refuses IP sharing"):
        tools.preview("assign_pool", ["p1", "p2", "p3"],
                      proxies=[_proxy("10.0.0.1")])
    # Random mode explicitly allows sharing.
    preview = tools.preview("assign_pool", ["p1", "p2", "p3"],
                            proxies=[_proxy("10.0.0.1")],
                            assignment="random", seed=7)
    assert preview["summary"]["assign"] == 3


def test_dead_proxy_never_handed_out(managers):
    pm, _xm = managers
    pm.create("p1")
    dead = _proxy("10.0.0.9")
    tools = _tools(managers, checker=lambda p: {
        "ok": False, "error": "timed out", "exit_ip": None,
        "latency_ms": None})
    verdict = tools.check_proxy(dead)
    assert verdict["verdict"] == "failed" and verdict["attempts"] == 3
    assert tools.verdict_for(dead)["verdict"] == "failed"  # persisted
    tools.add_spares([dead])
    assert tools.list_spares()[0]["verdict"] == "failed"
    with pytest.raises(ValueError, match="refuses IP sharing"):
        tools.preview("assign_pool", ["p1"])  # only spare is dead
    # Even if it dies AFTER preview, apply re-validation refuses it.
    fresh = _proxy("10.0.0.10")
    preview = tools.preview("assign_pool", ["p1"], proxies=[fresh])
    tools.check_proxy(fresh)
    out = tools.apply(preview["preview_id"])
    assert out["applied"] == 0
    assert "dead" in out["results"][0]["reason"]
    assert not (pm.get("p1").get("proxy") or {}).get("host")


def test_check_verdicts_bypass_unstable_auth(managers):
    calls = {"n": 0}

    def flaky(_p):
        calls["n"] += 1
        if calls["n"] == 1:
            return {"ok": True, "exit_ip": "198.51.100.4",
                    "latency_ms": 120}
        return {"ok": False, "error": "timed out"}

    tools = _tools(managers, checker=flaky)
    v = tools.check_proxy(_proxy("10.0.1.1"))
    assert (v["verdict"], v["successes"], v["latency_ms"]) == \
        ("unstable", 1, 120)

    bypass = _tools(managers, checker=lambda p: {
        "ok": True, "exit_ip": "203.0.113.9", "latency_ms": 5})
    v = bypass.check_proxy(_proxy("10.0.1.2"))
    assert (v["verdict"], v["reason"]) == ("failed", "proxy_bypassed")

    auth = _tools(managers, checker=lambda p: {
        "ok": False, "error": "407 Proxy Authentication Required"})
    v = auth.check_proxy(_proxy("10.0.1.3"))
    assert (v["verdict"], v["reason"]) == ("unavailable", "auth")


def test_replace_dead_and_apply_revalidation(managers):
    pm, xm = managers
    dead = xm.add("dead1", "10.0.2.1", 8080)
    good = xm.add("good1", "10.0.2.2", 8080)
    pm.create("p1", proxy=dead)
    pm.create("p2", proxy=good)
    tools = _tools(managers, checker=lambda p: {
        "ok": p["host"] != "10.0.2.1", "exit_ip": "198.51.100.7",
        "latency_ms": 50, "error": "unreachable"})
    tools.check_proxy(dead)
    tools.check_proxy(good)
    preview = tools.preview("replace_dead", ["p1", "p2"],
                            proxies=[_proxy("10.0.2.3")])
    rows = {r["profile"]: r for r in preview["rows"]}
    assert rows["p1"]["action"] == "assign"
    assert rows["p2"]["action"] == "skip"
    # Proxy changes between preview and apply -> row refused.
    pm.update("p1", proxy=good)
    out = tools.apply(preview["preview_id"])
    assert out["applied"] == 0
    assert out["results"][0]["reason"] == "proxy changed since preview"


def test_rotate_and_replace_map(managers):
    pm, xm = managers
    old = xm.add("old1", "10.0.3.1", 8080)
    pm.create("p1", proxy=old)
    tools = _tools(managers)
    preview = tools.preview("replace_map", ["p1"],
                            mapping={"old1": _proxy("10.0.3.2")})
    assert tools.apply(preview["preview_id"])["applied"] == 1
    assert pm.get("p1")["proxy"]["host"] == "10.0.3.2"
    preview = tools.preview("rotate", ["p1"],
                            proxies=[_proxy("10.0.3.2")])
    assert preview["rows"][0]["action"] == "skip"  # same proxy only


# -------------------------------------------------------------- backups
def _synthetic_profile(pm, name="synth"):
    from src import paths
    persona = pm.create(name, proxy={"name": "px1", "host": "10.0.4.1",
                                     "port": 8080, "type": "http",
                                     "username": "u",
                                     "password": "proxy-secret"})
    root = paths.profile_dir(name)
    os.makedirs(os.path.join(root, "cache2"), exist_ok=True)
    os.makedirs(os.path.join(root, "Default"), exist_ok=True)
    with open(os.path.join(root, "cookies.sqlite"), "wb") as fh:
        fh.write(b"session-bytes")
    with open(os.path.join(root, "cache2", "junk"), "wb") as fh:
        fh.write(b"cache")
    with open(os.path.join(root, "parent.lock"), "w") as fh:
        fh.write("lock")
    with open(os.path.join(root, "fingerprint.json"), "w") as fh:
        json.dump({"navigator": {"userAgent": "Firefox/150"}}, fh)
    return persona


def test_backup_restore_as_new_roundtrip(managers):
    from src import paths
    from src.sessions.profile_backup import (
        BackupError, create_backup, list_backups, restore_backup)
    pm, xm = managers
    _synthetic_profile(pm)
    info = create_backup("synth", pm)
    assert info["encrypted"] is False
    with zipfile.ZipFile(info["path"]) as zf:
        names = zf.namelist()
        manifest = json.loads(zf.read("manifest.json"))
    assert "data/cookies.sqlite" in names
    assert not any("cache2" in n or "parent.lock" in n for n in names)
    assert manifest["pin"]["navigator"]["userAgent"] == "Firefox/150"
    assert "proxy.password" in manifest["secrets_stripped"]
    assert "totp_secret" in manifest["secrets_stripped"]
    assert b"proxy-secret" not in open(info["path"], "rb").read()
    assert oct(os.stat(info["path"]).st_mode)[-3:] == "600"

    out = restore_backup(info["path"], pm, proxy_manager=xm)
    assert out["profile"] == "synth-restored"
    restored = pm.get("synth-restored")
    assert restored["canvas_seed"] == pm.get("synth")["canvas_seed"]
    assert restored["proxy"]["host"] == "10.0.4.1"
    assert not restored["proxy"].get("password")  # stripped in plain
    data = os.path.join(paths.profile_dir("synth-restored"),
                        "cookies.sqlite")
    assert open(data, "rb").read() == b"session-bytes"
    # Never overwrite: explicit existing name refuses, original intact.
    with pytest.raises(BackupError, match="never overwrites"):
        restore_backup(info["path"], pm, proxy_manager=xm,
                       new_name="synth")
    assert len(list_backups("synth")) == 1


def test_backup_running_guard_retention_due(managers):
    from src.sessions.profile_backup import (
        BackupError, apply_retention, backup_due, create_backup,
        list_backups, run_due_backups)
    pm, _xm = managers
    _synthetic_profile(pm)
    with pytest.raises(BackupError, match="running"):
        create_backup("synth", pm, running_fn=lambda n: True)
    assert backup_due("synth") is True
    now = time.time()
    for i in range(9):
        create_backup("synth", pm, kind="routine", now=now - 90000 + i)
    for i in range(3):
        create_backup("synth", pm, kind="checkpoint",
                      now=now - 80000 + i)
    kinds = [b["kind"] for b in list_backups("synth")]
    assert kinds.count("routine") == 7  # retention applied on create
    assert kinds.count("checkpoint") == 2
    # Newest ROUTINE is >24h old: due, even though a checkpoint is
    # fresher (a checkpoint must not suppress the routine backup).
    assert backup_due("synth", now=now) is True
    out = run_due_backups(pm, now=now)
    assert out["created"] == 1
    assert backup_due("synth", now=now) is False
    out = run_due_backups(pm, now=now + 90000)
    assert out["created"] == 1
    apply_retention("synth")


def test_encrypted_backup_roundtrip_and_password_setting(managers):
    from src.sessions.profile_backup import (
        BackupError, create_backup, get_backup_password, restore_backup,
        set_backup_password)
    pm, xm = managers
    _synthetic_profile(pm)
    set_backup_password(pm, "correct horse")
    stored = pm.get_setting("backup_password_enc")
    assert stored.startswith("enc:") and "correct" not in stored
    password = get_backup_password(pm)
    info = create_backup("synth", pm, password=password)
    assert info["filename"].endswith(".zip.enc")
    assert b"session-bytes" not in open(info["path"], "rb").read()
    with pytest.raises(BackupError):
        restore_backup(info["path"], pm, proxy_manager=xm,
                       password="wrong")
    out = restore_backup(info["path"], pm, proxy_manager=xm,
                         password=password)
    # Encrypted archive carries the proxy password faithfully, and it
    # lands encrypted in the proxy store.
    assert pm.get(out["profile"])["proxy"]["password"] == "proxy-secret"


def _craft_archive(home, members, manifest=None):
    from src import paths
    root = os.path.join(paths.backups_dir(create=True), "crafted")
    os.makedirs(root, exist_ok=True)
    path = os.path.join(root, "20260101T000000Z-manual.zip")
    manifest = manifest or {
        "format": "antidetect-profile-backup", "version": 1,
        "profile_name": "crafted", "kind": "manual",
        "persona": {"name": "crafted", "os": "windows"}, "pin": None}
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("manifest.json", json.dumps(manifest))
        for name, data in members:
            zf.writestr(name, data)
    return path


@pytest.mark.parametrize("member", [
    "data/../evil.txt", "data/CON.txt", "data/file.txt:ads",
    "data/trailing. /x.txt", "/abs.txt", "data\\win.txt",
    "data/com1", "other/x.txt",
])
def test_archive_guard_rejects_bad_members(managers, member):
    from src.sessions.profile_backup import BackupError, restore_backup
    pm, _xm = managers
    path = _craft_archive(None, [(member, b"x")])
    with pytest.raises(BackupError):
        restore_backup(path, pm)
    with pytest.raises(KeyError):
        pm.get("crafted-restored")


def test_archive_guard_duplicate_and_symlink(managers):
    from src.sessions.profile_backup import BackupError, restore_backup
    pm, _xm = managers
    path = _craft_archive(None, [("data/a.txt", b"1"),
                                 ("data/a.txt", b"2")])
    with pytest.raises(BackupError, match="duplicate"):
        restore_backup(path, pm)
    # Symlink member
    from src import paths
    root = os.path.join(paths.backups_dir(create=True), "crafted")
    path = os.path.join(root, "20260102T000000Z-manual.zip")
    manifest = {"format": "antidetect-profile-backup", "version": 1,
                "profile_name": "crafted",
                "persona": {"name": "crafted", "os": "windows"}}
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("manifest.json", json.dumps(manifest))
        info = zipfile.ZipInfo("data/link")
        info.external_attr = 0o120777 << 16
        zf.writestr(info, "/etc/passwd")
    with pytest.raises(BackupError, match="symlink"):
        restore_backup(path, pm)


def test_encrypted_container_tamper_and_truncation():
    from src.sessions.profile_backup import (
        BackupError, decrypt_bytes, encrypt_bytes)
    blob = encrypt_bytes(b"x" * 100, "pw123456")
    assert decrypt_bytes(blob, "pw123456") == b"x" * 100
    with pytest.raises(BackupError):
        decrypt_bytes(blob, "nope")
    with pytest.raises(BackupError):
        decrypt_bytes(blob[:-10], "pw123456")
    tampered = bytearray(blob)
    tampered[-1] ^= 1
    with pytest.raises(BackupError):
        decrypt_bytes(bytes(tampered), "pw123456")


# ----------------------------------------------------------------- totp
def test_totp_known_vectors():
    from src.security.totp import hotp, totp_code
    # RFC 4226 Appendix D: secret "12345678901234567890" base32.
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert [hotp(secret, c) for c in range(4)] == [
        "755224", "287082", "359152", "969429"]
    # RFC 6238 Appendix B (SHA1, 8 digits): T=59 -> 94287082.
    assert totp_code(secret, at=59, digits=8) == "94287082"
    assert totp_code(secret, at=1111111109, digits=8) == "07081804"


def test_totp_store_encrypted_and_code(managers):
    from src.security.totp import TotpStore
    pm, _xm = managers
    pm.create("p1")
    store = TotpStore(db_path=pm.db_path)
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    out = store.set_secret("p1", "otpauth://totp/Issuer:acct?secret="
                           + secret + "&issuer=Issuer")
    assert out["has_totp"] and secret not in json.dumps(out)
    raw = open(pm.db_path, "rb").read()
    assert secret.encode() not in raw  # Fernet-encrypted at rest
    code = store.code_for("p1", at=59)
    assert code["code"] == "287082"  # counter 1, 6 digits
    assert store.has_totp("p1") and store.names_with_totp() == {"p1"}
    assert store.delete_secret("p1") is True
    with pytest.raises(KeyError):
        store.code_for("p1")


# ----------------------------------------------------------- competitor
def test_competitor_dry_run_mapping():
    from src.migrate.competitor import dry_run
    csv_text = (
        "Profile Name,OS,Group,Proxy Host,Proxy Port,Proxy User,"
        "Proxy Password,Login,Password,Cookies,Weird Column\n"
        "acc1,windows,fb,10.0.5.1,8080,u1,pp1,login1,pw1,cookiedata,x\n"
        ",linux,,10.0.5.2,notaport,,,,,,\n"
        "acc1,macos,,,,,,,,,\n")
    plan = dry_run(csv_text, filename="export.csv",
                   existing_names=[])
    assert plan["mapping"]["Profile Name"] == "name"
    assert plan["ignored_columns"] == ["Weird Column"]
    # Account Login/Password are dropped; Proxy Password maps to
    # proxy_pass (presence only in the plan, value never in blob).
    assert set(plan["dropped_columns"]) == {"Login", "Password"}
    assert plan["mapping"]["Proxy Password"] == "proxy_pass"
    blob = json.dumps(plan)
    assert "login1" not in blob and "pw1" not in blob
    assert "pp1" not in blob and "cookiedata" not in blob
    assert plan["summary"]["create"] == 1
    assert plan["rows"][0]["proxy"]["has_password"] is True
    assert plan["rows"][0]["has_cookies"] is True
    assert plan["rows"][1]["action"] == "skip"
    assert plan["rows"][2]["action"] == "skip"  # duplicate in file


# ------------------------------------------------------------------ gui
def test_gui_routes_registered(home):
    from src.gui.server import create_app
    routes = {r.path for r in create_app().routes}
    for path in ("/api/proxy-tools/preview", "/api/proxy-tools/apply",
                 "/api/proxy-tools/check", "/api/proxy-tools/spares",
                 "/api/backups", "/api/backups/run-due",
                 "/api/backups/restore", "/api/backups/password",
                 "/api/profiles/{name}/backup",
                 "/api/profiles/{name}/totp",
                 "/api/profiles/{name}/totp/code",
                 "/api/migrate/competitor/dry-run"):
        assert path in routes, path
    html = open(os.path.join(os.path.dirname(__file__), "..", "src",
                             "gui", "static", "index.html")).read()
    assert 'id="nav-proxy-tools"' in html
    assert 'id="nav-backups"' in html
