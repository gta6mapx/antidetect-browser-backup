#!/usr/bin/env python3
"""Improvement-plan lane D tests (#5 #6 #8 #10 #15 #17 #18 #19 #22
#26 #27 #28 #29 + AdsPower .txt pane UI).

Runnable: ``.venv/bin/python -m pytest tests/test_improve_d.py``
"""

import io
import json
import os
import struct
import subprocess
import sys
import threading
import time
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401

import pytest

REPO = os.path.join(os.path.dirname(__file__), "..")


@pytest.fixture()
def gui(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)
    from src import api as api_pkg
    from src.api import v1 as v1mod
    v1mod._stores.clear()
    api_pkg._bearer_store = None
    app = srv.create_app()
    routes = {}
    for r in app.routes:
        for m in (getattr(r, "methods", set()) or set()):
            routes[(getattr(r, "path", ""), m)] = r.endpoint
    return srv, routes


def _wait_for(predicate, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


class FakeLaunched:
    def __init__(self):
        self.closed = False
        self._relay = None

    def close(self):
        self.closed = True


class FakeEngine:
    name = "camoufox"

    def __init__(self, fail=False):
        self.fail = fail
        self.launch_calls = 0

    def binary_present(self):
        return True

    def ensure_binary(self):
        return True

    def launch_profile(self, persona, headless=False):
        self.launch_calls += 1
        if self.fail:
            raise RuntimeError("boom launch")
        return FakeLaunched()


# ---------------------------------------------------------------------------
# #5 analytics reads the _running registry + drive overlay
# ---------------------------------------------------------------------------

def test_analytics_running_and_launch_error_from_registry(gui):
    srv, routes = gui
    srv._profile_manager.create("run-p")
    srv._profile_manager.create("err-p")
    srv._profile_manager.create("drive-p")
    with srv._running_lock:
        srv._running["run-p"] = {"status": "running", "error": None}
        srv._running["err-p"] = {"status": "stopped",
                                 "error": "proxy refused"}
    # Drive overlay: a drive-held profile counts as running.
    from src.api import v1 as v1mod
    registry = v1mod.get_drive_registry()
    # Realistic session shape: names() prunes started-but-dead threads.
    registry._sessions["drive-p"] = type("S", (), {
        "active": True, "_started": True,
        "_thread": type("T", (), {"is_alive": lambda self: True})()})()
    try:
        data = routes[("/api/analytics/overview", "GET")]()
    finally:
        registry._sessions.clear()
        with srv._running_lock:
            srv._running.clear()
    assert data["profiles"]["total"] == 3
    assert data["profiles"]["running"] == 2
    assert data["profiles"]["stopped"] == 1
    launch_errors = [i for i in data["issues"]
                     if i["type"] == "launch_error"]
    assert launch_errors and launch_errors[0]["profile"] == "err-p"
    assert "proxy refused" in launch_errors[0]["detail"]


# ---------------------------------------------------------------------------
# #19 atomic session secret
# ---------------------------------------------------------------------------

def test_session_secret_atomic_concurrent_first_write(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.security.session as session
    importlib.reload(session)
    results = []
    threads = [threading.Thread(
        target=lambda: results.append(session.get_or_create_secret()))
        for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(set(results)) == 1
    assert len(results[0]) == 32
    # No temp litter, mode 0600, tokens verify.
    assert [f for f in os.listdir(tmp_path)
            if f.startswith(".session-")] == []
    token = session.create_session_token("alice")
    assert session.verify_session_token(token)["u"] == "alice"


# ---------------------------------------------------------------------------
# #6/#29 relay observability, verdict, credential validation, UDP
# ---------------------------------------------------------------------------

def test_relay_credential_validation():
    from src.proxy.relay import validate_proxy_credentials
    base = {"type": "socks5", "host": "h", "port": 1080}
    validate_proxy_credentials({**base, "username": "u", "password": "p:x#y"})
    for bad in ({"username": "u:ser", "password": "p"},
                {"username": "#file", "password": "p"},
                {"username": "u", "password": "p\nq"},
                {"username": " u", "password": "p"},
                {"username": "u", "password": "x" * 256}):
        with pytest.raises(ValueError) as exc:
            validate_proxy_credentials({**base, **bad})
        # Error never echoes the credential value.
        assert bad["password"] not in str(exc.value) or \
            bad["password"] == "p"


def test_proxy_manager_rejects_mangled_credentials(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.proxy.manager import ProxyManager
    pm = ProxyManager(db_path=str(tmp_path / "proxies.db"))
    with pytest.raises(ValueError):
        pm.add("bad", "203.0.113.1", 1080, username="u:ser",
               password="pw", ptype="socks5")
    pm.add("good", "203.0.113.1", 1080, username="user",
           password="pw", ptype="socks5")
    with pytest.raises(ValueError):
        pm.update("good", username="#/etc/passwd")


def test_relay_status_verdicts_and_hooks():
    from src.proxy.relay import LocalProxyRelay, relay_verdict
    relay = LocalProxyRelay({"type": "socks5", "host": "203.0.113.9",
                             "port": 1080, "username": "user",
                             "password": "secret-pw"})
    relay.port = 43210  # pretend started for status shaping
    import threading as _threading
    relay._thread = _threading.current_thread()  # is_alive() needs it
    st = relay.status()
    assert st["verdict"] == "no traffic yet"
    assert "secret-pw" not in json.dumps(st)
    assert "user" not in json.dumps(st)
    # modstat: a successful connection + bytes.
    m = relay._modstat(None, "127.0.0.1", "example.com")
    m(0)(100)
    m(2)(250)
    m(4)(1)
    st = relay.status()
    assert st["verdict"] == "proxy OK"
    assert st["connections_ok"] == 1
    assert st["bytes_up"] == 100 and st["bytes_down"] == 250
    assert st["hosts"][0]["host"] == "example.com"
    # verbose error after success -> site failing.
    relay._verbose("Connection timeout 203.0.113.9:1080")
    st = relay.status()
    assert st["verdict"] == "site failing"
    assert st["last_error_kind"] == "timeout"
    # alived offline -> proxy dead.
    relay._verbose("socks5 203.0.113.9:1080 -> OFFLINE")
    assert relay.status()["verdict"] == "proxy dead"
    relay._verbose("socks5 203.0.113.9:1080 -> ONLINE")
    assert relay.status()["upstream_alive"] is True
    assert relay_verdict({"running": False}) == "relay stopped"
    relay.port = None


def test_relay_live_tcp_and_udp_same_port():
    from src.proxy.relay import LocalProxyRelay
    # Upstream is a dead loopback port: relay must still start, bind
    # UDP on the TCP port, and classify the failure.
    relay = LocalProxyRelay({"type": "socks5", "host": "127.0.0.1",
                             "port": 9, "username": "user",
                             "password": "pw"}, alived_interval=1)
    try:
        local = relay.start()
        assert local["host"] == "127.0.0.1" and local["port"] > 0
        st = relay.status()
        assert st["running"] is True
        assert st["udp_port"] == st["port"]
        # SOCKS5 CONNECT through the relay to a target: upstream dead.
        import socket
        with socket.create_connection(("127.0.0.1", st["port"]),
                                      timeout=5) as sock:
            sock.sendall(b"\x05\x01\x00")
            assert sock.recv(2) == b"\x05\x00"
            host = b"example.com"
            sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host)])
                         + host + struct.pack(">H", 80))
            sock.settimeout(5)
            try:
                sock.recv(64)
            except OSError:
                pass
        assert _wait_for(
            lambda: relay.status()["connections_failed"] >= 1)
        assert relay.status()["verdict"] in ("proxy dead",)
    finally:
        relay.stop()
    assert relay.status()["verdict"] == "relay stopped"


# ---------------------------------------------------------------------------
# #15 launch outcomes feed sticky health
# ---------------------------------------------------------------------------

def test_launch_outcome_does_not_feed_sticky_pool(gui, monkeypatch):
    """Phase 3 / B5: launch success/failure is NOT proxy health
    evidence (dead proxy launches fine; binary failure benches a
    healthy proxy). Health comes from probes/relay traffic only."""
    srv, routes = gui
    srv._proxy_manager.add("px1", "203.0.113.5", 1080, ptype="http")
    persona = srv._profile_manager.create(
        "sticky-p", proxy=srv._proxy_manager.get("px1"))
    engine = FakeEngine()
    monkeypatch.setattr(srv, "_engine_for", lambda p: engine)
    routes[("/api/profiles/{name}/launch", "POST")](
        srv._v1_request(), "sticky-p")
    assert _wait_for(lambda: srv._v1_status("sticky-p") == "running")
    health = srv._proxy_manager.sticky_pool.health("px1")
    assert health["successes"] == 0
    assert health["failures"] == 0
    routes[("/api/profiles/{name}/stop", "POST")](
        srv._v1_request(), "sticky-p")
    # Failure path.
    srv._profile_manager.create(
        "sticky-f", proxy=srv._proxy_manager.get("px1"))
    monkeypatch.setattr(srv, "_engine_for",
                        lambda p: FakeEngine(fail=True))
    routes[("/api/profiles/{name}/launch", "POST")](
        srv._v1_request(), "sticky-f")
    assert _wait_for(lambda: srv._v1_status("sticky-f") == "stopped")
    assert srv._proxy_manager.sticky_pool.health("px1")["failures"] == 0
    assert persona["proxy"]["name"] == "px1"


# ---------------------------------------------------------------------------
# #8 extensions actually load (extract, manifest, engine tag, helpers)
# ---------------------------------------------------------------------------

def _make_zip(path, files):
    with zipfile.ZipFile(path, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return path


def test_extension_extract_manifest_engine_and_helpers(tmp_path,
                                                       monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.extensions.manager import (
        add_extension, camoufox_addons, enabled_extension_paths,
        list_extensions, patchright_load_extension_arg)
    chrome_zip = _make_zip(str(tmp_path / "ext.zip"), {
        "manifest.json": json.dumps(
            {"name": "Chrome Ext", "version": "1.2",
             "manifest_version": 3}),
        "background.js": "// hi",
    })
    item = add_extension("prof", chrome_zip)
    assert item["engine"] == "both"  # C12 family tagging
    assert item["version"] == "1.2"
    dirs = enabled_extension_paths("prof")
    assert len(dirs) == 1 and os.path.isdir(dirs[0])
    assert os.path.isfile(os.path.join(dirs[0], "manifest.json"))
    assert patchright_load_extension_arg("prof") == \
        "--load-extension=" + dirs[0]
    assert len(camoufox_addons("prof")) == 1  # both-family

    ff_xpi = _make_zip(str(tmp_path / "ext.xpi"), {
        "manifest.json": json.dumps(
            {"name": "FF Ext", "version": "2.0", "manifest_version": 2,
             "browser_specific_settings": {"gecko": {"id": "x@y"}}}),
    })
    item = add_extension("prof", ff_xpi)
    assert item["engine"] == "both"  # gecko = dual-target (C12)
    assert len(camoufox_addons("prof")) == 2
    assert len(list_extensions("prof")) == 2


def test_extension_zip_slip_and_crx_and_legacy(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.extensions import manager as ext_mgr
    evil = _make_zip(str(tmp_path / "evil.zip"), {
        "manifest.json": "{}",
        "../escape.txt": "pwned",
    })
    with pytest.raises(ValueError):
        ext_mgr.add_extension("prof", evil)
    assert not os.path.exists(tmp_path / "escape.txt")
    assert not os.path.exists(
        tmp_path / "profiles" / "prof" / "escape.txt")

    # CRX v3: header + embedded zip.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("manifest.json", json.dumps(
            {"name": "Crx Ext", "version": "3", "manifest_version": 3}))
    crx = tmp_path / "ext.crx"
    crx.write_bytes(b"Cr24" + struct.pack("<II", 3, 0) + buf.getvalue())
    item = ext_mgr.add_extension("prof", str(crx))
    assert item["engine"] == "both"
    assert ext_mgr.enabled_extension_paths("prof")

    # Legacy stored-file entry migrates on resolve.
    legacy_zip = _make_zip(str(tmp_path / "legacy.zip"), {
        "manifest.json": json.dumps(
            {"name": "Legacy", "version": "1", "manifest_version": 2}),
    })
    ext_dir = ext_mgr._ext_dir("legacy-prof")
    import shutil
    shutil.copy2(legacy_zip, os.path.join(ext_dir, "Legacy.zip"))
    ext_mgr._save_manifest("legacy-prof", [
        {"name": "Legacy", "filename": "Legacy.zip", "enabled": True}])
    dirs = ext_mgr.enabled_extension_paths("legacy-prof")
    assert len(dirs) == 1
    assert os.path.isfile(os.path.join(dirs[0], "manifest.json"))
    assert ext_mgr.list_extensions("legacy-prof")[0]["dir"]


# ---------------------------------------------------------------------------
# #10 per-profile on-disk lock
# ---------------------------------------------------------------------------

def test_profile_lock_conflict_stale_and_sweep(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.profiles.locks import (
        ProfileLockedError, acquire_profile_lock, read_lock,
        sweep_orphan_locks)
    lock = acquire_profile_lock("p1", owner="gui", engine="camoufox")
    info = read_lock("p1")
    assert info["owner"] == "gui" and info["pid"] == os.getpid()
    with pytest.raises(ProfileLockedError):
        acquire_profile_lock("p1", owner="drive")
    # Sweep never reaps a live (own-process) lock.
    assert sweep_orphan_locks() == []
    lock.release()
    lock.release()  # idempotent
    assert read_lock("p1") is None

    # Stale lock from a dead pid is taken over / swept.
    dead = subprocess.Popen([sys.executable, "-c", "pass"])
    dead.wait()
    stale = acquire_profile_lock("p2", owner="gui", pid=dead.pid)
    # Our handle's token does not match a successor's after takeover:
    taken = acquire_profile_lock("p2", owner="drive")
    stale.release()  # must not delete the successor's lock
    assert read_lock("p2")["owner"] == "drive"
    taken.release()
    acquire_profile_lock("p3", owner="gui", pid=dead.pid)
    assert sweep_orphan_locks() == ["p3"]


def test_launch_refused_when_lock_held_elsewhere(gui, monkeypatch):
    srv, routes = gui
    srv._profile_manager.create("locked-p")
    from src.profiles.locks import acquire_profile_lock
    held = acquire_profile_lock("locked-p", owner="cookies")
    monkeypatch.setattr(srv, "_engine_for", lambda p: FakeEngine())
    from fastapi import HTTPException
    try:
        with pytest.raises(HTTPException) as exc:
            routes[("/api/profiles/{name}/launch", "POST")](
                srv._v1_request(), "locked-p")
        assert exc.value.status_code == 409
    finally:
        held.release()


# ---------------------------------------------------------------------------
# #17 multi-tags, bulk verbs, CSV dry-run
# ---------------------------------------------------------------------------

def test_multi_tags_and_bulk_verbs(gui, monkeypatch):
    srv, routes = gui
    for name in ("b1", "b2", "b3"):
        srv._profile_manager.create(name, client_tag="client-a")
    out = routes[("/api/profiles/{name}/tags", "PUT")](
        "b1", {"tags": ["warm", "gmail", "warm"]})
    assert out["tags"] == ["gmail", "warm"]
    routes[("/api/profiles/{name}/tags/add", "POST")](
        "b2", {"tags": ["warm"]})
    assert routes[("/api/tags", "GET")]()["tags"] == [
        {"tag": "gmail", "profile_count": 1},
        {"tag": "warm", "profile_count": 2}]
    listing = routes[("/api/profiles", "GET")](multi_tag="warm")
    assert {p["name"] for p in listing["profiles"]} == {"b1", "b2"}
    assert listing["multi_tag_counts"]["warm"] == 2
    # client_tag dimension untouched.
    assert srv._profile_manager.get("b1")["client_tag"] == "client-a"

    # Bulk edit per-item results (one ghost name fails, others ok).
    out = routes[("/api/profiles/bulk-edit", "POST")](
        srv._v1_request(),
        {"names": ["b1", "b2", "ghost"],
         "fields": {"tags": ["edited"], "client_tag": "client-b"}})
    assert out["ok"] == 2 and out["failed"] == 1
    assert srv._profile_manager.get("b1")["tags"] == ["edited"]

    # Bulk launch/stop/delete with a fake engine.
    monkeypatch.setattr(srv, "_engine_for", lambda p: FakeEngine())
    # Lane C: bulk-launch endpoint requires a confirm token.
    _tok = routes[("/api/profiles/bulk-launch-confirm", "POST")](
        srv._v1_request(),
        {"names": ["b1", "b2", "ghost"]})["confirm_token"]
    out = routes[("/api/profiles/bulk-launch", "POST")](
        srv._v1_request(),
        {"names": ["b1", "b2", "ghost"], "confirm_token": _tok})
    assert out["ok"] == 2 and out["failed"] == 1
    assert _wait_for(lambda: srv._v1_status("b1") == "running")
    out = routes[("/api/profiles/bulk-stop", "POST")](
        srv._v1_request(), {"names": ["b1", "b2"]})
    assert out["ok"] == 2
    assert _wait_for(
        lambda: srv._running["b1"].get("owner_done") is not None
        and srv._running["b1"]["owner_done"].is_set())
    out = routes[("/api/profiles/bulk-delete", "POST")](
        srv._v1_request(), {"names": ["b3", "ghost"]})
    assert out["ok"] == 1 and out["failed"] == 1


def test_csv_dry_run_preview_creates_nothing(gui, tmp_path):
    srv, routes = gui
    srv._profile_manager.create("exists")
    csv_path = tmp_path / "import.csv"
    csv_path.write_text(
        "name,os,client_tag\n"
        "new-one,windows,tag1\n"
        "exists,windows,tag1\n"
        "new-one,macos,tag2\n"
        ",windows,tag1\n"
        "bad-os,plan9,tag1\n", encoding="utf-8")
    from src.bulk.importer import bulk_import, bulk_import_preview
    preview = bulk_import_preview(
        str(csv_path), profile_manager=srv._profile_manager,
        proxy_manager=srv._proxy_manager)
    assert preview["dry_run"] is True
    assert preview["summary"] == {"create": 1, "skip_duplicate": 2,
                                  "error": 2, "total": 5}
    actions = [r["action"] for r in preview["rows"]]
    assert actions == ["create", "skip_duplicate", "skip_duplicate",
                       "error", "error"]
    # Nothing was created.
    assert [p["name"] for p in srv._profile_manager.list()] == ["exists"]
    # dry_run flag on bulk_import routes to the preview too.
    assert bulk_import(str(csv_path), dry_run=True,
                       db_path=srv._profile_manager.db_path
                       )["dry_run"] is True


# ---------------------------------------------------------------------------
# #22 binary hash verification
# ---------------------------------------------------------------------------

def test_binary_integrity_record_verify_mismatch(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.security.binary_integrity import record_binary, verify_binary
    exe = tmp_path / "browser-bin"
    exe.write_bytes(b"fake-browser-v1")
    entry = record_binary("camoufox", str(exe))
    assert entry["sha256"]
    assert verify_binary("camoufox", str(exe))["status"] == "verified"
    # Same bytes, new mtime: re-hash passes and refreshes stat.
    os.utime(exe, (time.time() + 10, time.time() + 10))
    out = verify_binary("camoufox", str(exe))
    assert out["ok"] and out["status"] == "verified"
    # Tampered bytes: loud mismatch.
    exe.write_bytes(b"fake-browser-EVIL")
    out = verify_binary("camoufox", str(exe))
    assert out["ok"] is False and out["status"] == "mismatch"
    assert "re-download" in out["remedy"]
    # First sight records (trust-on-first-use).
    exe2 = tmp_path / "chrome-bin"
    exe2.write_bytes(b"chrome")
    assert verify_binary("patchright", str(exe2))["status"] == "recorded"
    assert verify_binary("patchright", str(tmp_path / "nope")
                         )["status"] == "missing"


# ---------------------------------------------------------------------------
# #26 PID capture + graduated termination; #28 throttle + uniqueness
# ---------------------------------------------------------------------------

def test_graduated_termination_kills_wedged_browser():
    # Lane F: termination goes through the ancestry-verified,
    # birth-identity-pinned owned tree; raw PIDs are never signalled.
    from src.gui.server import _terminate_pids
    from src.profiles.lifecycle import OwnedProcessTree
    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        assert _terminate_pids([proc.pid], grace_s=1) == []
        assert proc.poll() is None  # raw pid was NOT signalled
        tree = OwnedProcessTree(proc.pid)
        assert not tree.uncertain
        signalled = tree.finish(grace_s=0.2)
        assert proc.pid in signalled
        proc.wait(timeout=10)
        assert proc.returncode is not None
        assert tree.is_dead()
    finally:
        if proc.poll() is None:
            proc.kill()


def test_launch_throttle_and_uniqueness_wiring(gui):
    srv, _routes = gui
    cancel = threading.Event()
    assert srv._acquire_launch_slot(cancel) is True
    status = srv.launch_throttle_status()
    assert status["starting"] >= 1 and status["max_concurrent"] >= 1
    srv._release_launch_slot()
    # Uniqueness: generated seed collision is re-minted; report works.
    first = srv._profile_manager.create("u1")
    second = srv._profile_manager.create("u2")
    assert first["canvas_seed"] != second["canvas_seed"]
    report = srv._profile_manager.uniqueness_report("u1")
    assert isinstance(report, list)
    # RotationPool is gone (#28 dead surface).
    assert not os.path.exists(
        os.path.join(REPO, "src", "proxy", "rotator.py"))


# ---------------------------------------------------------------------------
# #27 allowlist serializer
# ---------------------------------------------------------------------------

def test_allowlist_serializer_drops_unknown_fields(gui):
    srv, _routes = gui
    persona = srv._profile_manager.create(
        "allow-p", proxy={"type": "socks5", "host": "203.0.113.1",
                          "port": 1080, "username": "u",
                          "password": "pw-secret"})
    persona["future_secret_field"] = "should-not-leak"
    persona["cookie_json"] = "cookie-secret"
    persona["screen"] = {"width": 1920, "height": 1080,
                         "evil": "nested-leak"}
    view = srv._public_profile_view(persona)
    text = json.dumps(view)
    assert "should-not-leak" not in text
    assert "cookie-secret" not in text
    assert "nested-leak" not in text
    assert "pw-secret" not in text
    assert view["proxy"]["host"] == "203.0.113.1"
    assert view["screen"] == {"width": 1920, "height": 1080}
    assert view["user_agent"] == persona["user_agent"]


# ---------------------------------------------------------------------------
# #18 update integrity files + .bat CRLF; #3 txt pane UI
# ---------------------------------------------------------------------------

def test_requirements_and_bat_files():
    req_in = open(os.path.join(REPO, "requirements.in")).read()
    req = open(os.path.join(REPO, "requirements.txt")).read()
    req_dev = open(os.path.join(REPO, "requirements-dev.txt")).read()
    assert "pytest" not in req
    assert "pytest==" in req_dev
    assert "psutil" in req_in
    pinned = [ln for ln in req.splitlines()
              if ln and not ln.startswith("#")]
    assert sum("==" in ln for ln in pinned) >= 25
    for name in os.listdir(os.path.join(REPO, "pc")):
        if name.endswith(".bat"):
            data = open(os.path.join(REPO, "pc", name), "rb").read()
            assert b"\r\n" in data, name
            assert data.replace(b"\r\n", b"").find(b"\n") == -1, name
    update = open(os.path.join(REPO, "pc", "update.bat"),
                  encoding="ascii").read()
    assert ".prev-sha.txt" in update
    rollback = open(os.path.join(REPO, "pc", "rollback.bat"),
                    encoding="ascii").read()
    assert ".prev-sha.txt" in rollback
    assert "git reset --hard" in rollback


def test_adspower_txt_pane_ui_contract():
    html = open(os.path.join(
        REPO, "src", "gui", "static", "index.html")).read()
    js = open(os.path.join(REPO, "src", "gui", "static", "app.js")).read()
    assert 'id="migrate-pane-txt"' in html
    assert 'id="migrate-txt-file"' in html
    assert "/api/migrate/adspower/txt-session" in js
    assert "migrateTxtSession" in js
    # Counts-only result rendering (whitelisted keys).
    assert '"cookies", "origins", "tabs"' in js
