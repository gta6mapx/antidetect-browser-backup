#!/usr/bin/env python3
"""Phase 1 fix-plan regressions (Dec 12 2026 full-debug analysis).

A1 stealth clobber, B1 relay supervisor rebind, D1 drive allowlist,
D2/C3 preferences, D6 handoff scope, E1 serializer/group filter,
E2 create contract, C2 profile-name validation, C1 purge-on-delete.
Real-browser identity proof lives in the Phase 1 experiment (tab1 ==
tab2 == persona); here the relay test is a real-socket test and the
rest exercise the real GUI app / manager in a temp ANTIDETECT_HOME.
"""

import os
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401

import pytest


# ---------------------------------------------------------------------------
# GUI app fixture (admin + member + viewer)
# ---------------------------------------------------------------------------

@pytest.fixture()
def gui(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)
    app = srv.create_app()
    from src.security.session import get_or_create_secret
    get_or_create_secret()
    for name, role in (("adm", "admin"), ("mem", "member"),
                       ("view", "viewer")):
        srv._user_store.create_user(name, name + "-pw", role=role)
    from fastapi.testclient import TestClient

    def client_for(name):
        tc = TestClient(app, raise_server_exceptions=False)
        resp = tc.post("/api/login",
                       json={"username": name, "password": name + "-pw"})
        assert resp.status_code == 200, resp.text
        return tc

    return srv, client_for, tmp_path


# ---------------------------------------------------------------------------
# A1: no stealth layer over the identity injection
# ---------------------------------------------------------------------------

def test_a1_no_playwright_stealth_in_engine_or_requirements():
    root = os.path.join(os.path.dirname(__file__), "..")
    engine = open(os.path.join(
        root, "src/engines/patchright_engine.py")).read()
    assert "stealth_sync" not in engine
    assert "from playwright_stealth" not in engine
    for req in ("requirements.txt", "requirements.in"):
        assert "playwright-stealth" not in open(
            os.path.join(root, req)).read()


# ---------------------------------------------------------------------------
# B1: relay supervisor same-port rebind (real sockets)
# ---------------------------------------------------------------------------

def _recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("eof")
        buf += chunk
    return buf


def _pipe(a, b):
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        try:
            b.shutdown(socket.SHUT_WR)
        except OSError:
            pass


@pytest.fixture()
def auth_upstream_and_echo():
    """Fake auth'd SOCKS5 upstream + echo target (real TCP)."""
    echo = socket.socket()
    echo.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    echo.bind(("127.0.0.1", 0))
    echo.listen(5)
    echo_port = echo.getsockname()[1]

    def echo_loop():
        while True:
            try:
                conn, _ = echo.accept()
            except OSError:
                return
            threading.Thread(target=_pipe, args=(conn, conn),
                             daemon=True).start()

    threading.Thread(target=echo_loop, daemon=True).start()

    upstream = socket.socket()
    upstream.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    upstream.bind(("127.0.0.1", 0))
    upstream.listen(5)
    upstream_port = upstream.getsockname()[1]

    def handle(conn):
        try:
            _, nmethods = _recv_exact(conn, 2)
            methods = _recv_exact(conn, nmethods)
            if 0x02 not in methods:
                conn.sendall(b"\x05\xff")
                return
            conn.sendall(b"\x05\x02")
            _recv_exact(conn, 1)
            ulen = _recv_exact(conn, 1)[0]
            _recv_exact(conn, ulen)
            plen = _recv_exact(conn, 1)[0]
            _recv_exact(conn, plen)
            conn.sendall(b"\x01\x00")
            _, _, _, atyp = _recv_exact(conn, 4)
            if atyp == 0x01:
                host = socket.inet_ntoa(_recv_exact(conn, 4))
            else:
                ln = _recv_exact(conn, 1)[0]
                host = _recv_exact(conn, ln).decode()
            port = struct.unpack(">H", _recv_exact(conn, 2))[0]
            target = socket.create_connection((host, port), timeout=10)
            conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            threading.Thread(target=_pipe, args=(conn, target),
                             daemon=True).start()
            _pipe(target, conn)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def upstream_loop():
        while True:
            try:
                conn, _ = upstream.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(conn,),
                             daemon=True).start()

    threading.Thread(target=upstream_loop, daemon=True).start()
    yield upstream_port, echo_port
    upstream.close()
    echo.close()


def _echo_via_relay(relay_port, echo_port, payload=b"ping-phase1"):
    """SOCKS5 (no auth) to the relay, through auth upstream, to echo."""
    with socket.create_connection(("127.0.0.1", relay_port),
                                  timeout=10) as sock:
        sock.sendall(b"\x05\x01\x00")
        assert _recv_exact(sock, 2) == b"\x05\x00"
        sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1")
                     + struct.pack(">H", echo_port))
        reply = _recv_exact(sock, 10)
        assert reply[1] == 0x00, reply
        sock.sendall(payload)
        assert _recv_exact(sock, len(payload)) == payload


def _kill_relay_loop(relay):
    loop = relay._loop
    loop.call_soon_threadsafe(loop.stop)


def _wait_forwarding(relay, echo_port, timeout=15):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            _echo_via_relay(relay.port, echo_port)
            return True
        except Exception as exc:  # restart gap: refused/reset
            last = exc
            time.sleep(0.2)
    raise AssertionError("relay never forwarded again: %r" % (last,))


@pytest.fixture()
def _allow_loopback_target(monkeypatch):
    # Lane5 target guard blocks private targets by design; the
    # echo fixture is loopback, so exempt exactly 127.0.0.1 here.
    import src.proxy.dns_doh as doh
    real = doh.is_blocked_target
    monkeypatch.setattr(
        doh, "is_blocked_target",
        lambda host: False if str(host) == "127.0.0.1"
        else real(host))


def test_b1_supervisor_rebinds_same_port_after_loop_death(
        auth_upstream_and_echo, _allow_loopback_target):
    from src.proxy.relay import LocalProxyRelay, RelayDeathWatchdog
    upstream_port, echo_port = auth_upstream_and_echo
    relay = LocalProxyRelay(
        {"type": "socks5", "host": "127.0.0.1", "port": upstream_port,
         "username": "u1", "password": "p1"}, alived_interval=0)
    relay.start()
    try:
        port = relay.port
        _echo_via_relay(port, echo_port)
        _kill_relay_loop(relay)
        # Supervisor rebuilds on the SAME port; browsing continues.
        _wait_forwarding(relay, echo_port)
        assert relay.port == port
        assert relay.is_alive() is True
        assert relay.declared_dead is False
        assert RelayDeathWatchdog(now=0.0).poll(relay, now=100.0) == "ok"
    finally:
        relay.stop()


def test_b1_attempts_reset_after_healthy_serve(
        auth_upstream_and_echo, _allow_loopback_target):
    from src.proxy.relay import LocalProxyRelay
    upstream_port, echo_port = auth_upstream_and_echo
    relay = LocalProxyRelay(
        {"type": "socks5", "host": "127.0.0.1", "port": upstream_port,
         "username": "u1", "password": "p1"}, alived_interval=0)
    relay._RESTART_RESET_UPTIME_S = 0.0  # every serve counts healthy
    relay.start()
    try:
        # Five deaths spread over the profile's life: with the old
        # never-reset budget the relay declared death at the 4th.
        for _ in range(5):
            _echo_via_relay(relay.port, echo_port)
            _kill_relay_loop(relay)
            _wait_forwarding(relay, echo_port)
        assert relay.declared_dead is False
        assert relay.is_alive() is True
    finally:
        relay.stop()


def test_b1_rapid_deaths_declare_dead_and_watchdog_confirms(
        auth_upstream_and_echo, _allow_loopback_target):
    from src.proxy.relay import LocalProxyRelay, RelayDeathWatchdog
    upstream_port, echo_port = auth_upstream_and_echo
    relay = LocalProxyRelay(
        {"type": "socks5", "host": "127.0.0.1", "port": upstream_port,
         "username": "u1", "password": "p1"}, alived_interval=0)
    relay.start()
    try:
        deadline = time.time() + 30
        while not relay.declared_dead and time.time() < deadline:
            _wait_forwarding(relay, echo_port)
            _kill_relay_loop(relay)
            time.sleep(0.3)
        assert relay.declared_dead is True
        assert relay.is_alive() is False
        # Watchdog closes only after the confirmation window.
        wd = RelayDeathWatchdog(now=0.0)
        assert wd.poll(relay, now=20.0) == "suspect"
        assert wd.poll(relay, now=22.0) == "suspect"
        assert wd.poll(relay, now=24.0) == "dead"
    finally:
        relay.stop()


# ---------------------------------------------------------------------------
# D1/D6: drive allowlist + handoff scope
# ---------------------------------------------------------------------------

class _FakePage:
    url = "about:blank"

    def title(self):
        return "Fake"

    def inner_text(self, selector):
        return "hello"


class _FakeContext:
    def cookies(self, urls=None):
        return [{"name": "sess", "value": "canary-http-only",
                 "httpOnly": True}]


class _FakeLaunched:
    def __init__(self):
        self.page = _FakePage()
        self.browser = _FakeContext()

    def close(self):
        pass


def test_d1_drive_caller_cannot_read_cookies_facade_can():
    from src.drive import DriveSession
    session = DriveSession(
        {"name": "p1", "os": "windows", "engine": "camoufox"},
        lambda persona: _FakeLaunched()).start()
    try:
        refused = session.execute({"action": "cookies"})
        assert refused["ok"] is False
        assert "canary-http-only" not in str(refused)
        # close via cmd is also not an agent action (zombie session).
        assert session.execute({"action": "close"})["ok"] is False
        assert session.active is True
        # The facade caller (loopback + opt-in gate upstream) can.
        allowed = session.execute({"action": "cookies"},
                                  caller="facade")
        assert allowed["ok"] is True and allowed["count"] == 1
        # Normal agent actions still work.
        assert session.execute({"action": "content"})["ok"] is True
    finally:
        session.close()


def test_d1_v1_drive_cmd_allowlist_and_d6_human_scope(gui):
    srv, client_for, _tmp = gui
    srv._profile_manager.create("drv-p", os="windows")
    from src.api import keys as api_keys
    from src.api.v1 import DriveCommandBody, v1_drive_cmd
    from fastapi import HTTPException
    # cookies/close/unknown refused before any session lookup.
    for action in ("cookies", "close", "definitely_not_an_action"):
        with pytest.raises(HTTPException) as exc:
            v1_drive_cmd("drv-p", DriveCommandBody(action=action),
                         api_key={"scopes": [api_keys.SCOPE_DRIVE]})
        assert exc.value.status_code == 403
    # D6: human-status tool/route scope is drive, not read.
    from src.api.v1 import MCP_TOOL_TABLE as _TOOL_TABLE
    tool = [t for t in _TOOL_TABLE if t["name"] == "drive_human_status"]
    assert tool and tool[0]["scope"] == "profiles:drive"


# ---------------------------------------------------------------------------
# D2/C3: preferences allowlist
# ---------------------------------------------------------------------------

def test_d2_preferences_allowlist_and_admin_only_adspower(gui):
    srv, client_for, _tmp = gui
    admin, member, viewer = (client_for("adm"), client_for("mem"),
                             client_for("view"))
    # Admin saves the AdsPower key (write-only, stored encrypted).
    resp = admin.post("/api/preferences", json={"preferences": {
        "adspower_api_key": "canary-ads-key",
        "default_engine": "patchright"}})
    assert resp.status_code == 200, resp.text
    # At rest encrypted (raw column); get_setting decrypts (D5).
    with srv._profile_manager._connect() as conn:
        stored = conn.execute(
            "SELECT value FROM settings WHERE key='adspower_api_key'"
        ).fetchone()[0]
    assert stored.startswith("enc:") and "canary-ads-key" not in stored
    # Viewer GET: allowlisted defaults only, never the key
    # (lane1/7 decision supersedes D8 deny-outright).
    vresp = viewer.get("/api/preferences")
    assert vresp.status_code == 200
    assert "adspower_api_key" not in vresp.text
    assert "canary-ads-key" not in vresp.text
    for tc in (member, admin):
        prefs = tc.get("/api/preferences").json()["preferences"]
        assert prefs.get("default_engine") == "patchright"
        assert "adspower_api_key" not in prefs
        assert "canary-ads-key" not in str(prefs)
    # Member cannot set the key, repoint the base URL, or enable the
    # unauthenticated facade through preferences.
    for payload in ({"adspower_api_key": "x"},
                    {"adspower_base_url": "http://127.0.0.1:9999"},
                    {"adspower_compat_enabled": "1"},
                    {"geo_refuse_launch": "1"},
                    {"backups_enabled": "0"},
                    {"anything_else": "1"}):
        resp = member.post("/api/preferences",
                           json={"preferences": payload})
        assert resp.status_code == 403, (payload, resp.text)
    # Even admin cannot toggle the facade via preferences (dedicated
    # admin endpoint only), and the base URL must be loopback.
    resp = admin.post("/api/preferences", json={"preferences": {
        "adspower_compat_enabled": "1"}})
    assert resp.status_code == 403
    resp = admin.post("/api/preferences", json={"preferences": {
        "adspower_base_url": "https://evil.example.com"}})
    assert resp.status_code == 400
    resp = admin.post("/api/preferences", json={"preferences": {
        "adspower_base_url": "http://127.0.0.1:50325"}})
    assert resp.status_code == 200, resp.text
    # Facade stayed off throughout.
    assert srv._profile_manager.get_setting(
        "adspower_compat_enabled") in (None, "0", "")
    # Member can still save ordinary UI defaults.
    resp = member.post("/api/preferences", json={"preferences": {
        "default_os": "macos"}})
    assert resp.status_code == 200, resp.text
    # The stored key still resolves for the migration client.
    from src.migrate.full_session import _resolve_config
    _base, key = _resolve_config(srv._profile_manager, None, None)
    assert key == "canary-ads-key"


# ---------------------------------------------------------------------------
# E1/E2: serializer, group filter, create contract
# ---------------------------------------------------------------------------

def test_e1_group_remark_serializer_and_ungrouped_filter(gui):
    srv, client_for, _tmp = gui
    admin = client_for("adm")
    srv._profile_manager.create_group("g1")
    srv._profile_manager.create("grouped-p", os="windows")
    srv._profile_manager.assign_group("grouped-p", "g1")
    srv._profile_manager.create("plain-p", os="windows")
    with srv._profile_manager._connect() as conn:
        conn.execute("UPDATE profiles SET remark = ? WHERE name = ?",
                     ("hello remark", "grouped-p"))
    rows = {p["name"]: p for p in
            admin.get("/api/profiles").json()["profiles"]}
    assert rows["grouped-p"]["group_name"] == "g1"
    assert rows["grouped-p"]["remark"] == "hello remark"
    assert rows["plain-p"]["group_name"] is None
    grouped = admin.get("/api/profiles?group=g1").json()
    assert [p["name"] for p in grouped["profiles"]] == ["grouped-p"]
    ungrouped = admin.get("/api/profiles?group=__ungrouped__").json()
    assert [p["name"] for p in ungrouped["profiles"]] == ["plain-p"]
    detail = admin.get("/api/profiles/grouped-p").json()["profile"]
    assert detail["group_name"] == "g1"
    assert detail["remark"] == "hello remark"


def test_e2_create_contract_applies_every_field(gui):
    srv, client_for, _tmp = gui
    admin = client_for("adm")
    srv._profile_manager.create_group("g1")
    resp = admin.post("/api/profiles", json={
        "name": "np-p", "os": "windows", "engine": "patchright",
        "user_agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/153.0.0.0",
        "group_name": "g1",
        "remark": "my remark",
        "startup_urls": ["https://example.com/a"],
        "cookie_json": "[]",
        "platform_acct": "facebook",
        "tags": ["t1", "t2"],
        "webrtc_mode": "proxy", "timezone_mode": "ip",
        "language_mode": "ip",
        "noise_canvas": True, "noise_webgl": False,
        "ext_mode": "team", "random_fingerprint": True,
        "custom_proxy": {"type": "socks5", "host": "192.0.2.5",
                         "port": 1080, "username": "u",
                         "password": "pw"},
    })
    assert resp.status_code == 201, resp.text
    got = srv._profile_manager.get("np-p")
    assert got["user_agent"].endswith("Chrome/153.0.0.0")
    assert got["group_name"] == "g1"
    # Remark is the remark column, NOT the sidebar client_tag.
    assert got["remark"] == "my remark"
    assert got["client_tag"] is None
    assert got["startup_urls"] == ["https://example.com/a"]
    assert got["platform_acct"] == "facebook"
    assert got["tags"] == ["t1", "t2"]
    assert got["webrtc_mode"] == "proxy"
    assert got["timezone_mode"] == "ip"
    assert got["language_mode"] == "ip"
    assert got["noise_canvas"] is True
    assert got["noise_webgl"] is False
    assert got["ext_mode"] == "team"
    assert got["random_fingerprint"] is True
    assert got["proxy"]["host"] == "192.0.2.5"
    # Unknown fields fail loudly instead of silently dropping.
    resp = admin.post("/api/profiles", json={
        "name": "np-q", "os": "windows", "bogus_field": 1})
    assert resp.status_code == 422, resp.text
    # Unknown group / half-filled custom proxy are loud 400s.
    resp = admin.post("/api/profiles", json={
        "name": "np-r", "os": "windows", "group_name": "nope"})
    assert resp.status_code == 400
    resp = admin.post("/api/profiles", json={
        "name": "np-s", "os": "windows",
        "custom_proxy": {"type": "socks5", "host": "", "port": 0}})
    assert resp.status_code == 400


# ---------------------------------------------------------------------------
# C2: profile-name validation everywhere
# ---------------------------------------------------------------------------

BAD_NAMES = ["../escape", "..\\escape", "a/b", "a\\b", "CON", "con.txt",
             "PRN", "AUX", "NUL", "COM1", "com9", "LPT1", "name.",
             "name ", " name", "na:me", "a*b", 'a"b', "a<b", "a|b",
             "", "   ", ".", "..", "x" * 101]


def test_c2_validate_profile_name():
    from src.paths import validate_profile_name
    for bad in BAD_NAMES:
        with pytest.raises(ValueError):
            validate_profile_name(bad)
    for good in ("gta6 germany", "alpha", "Alpha-1_2", "profile.1",
                 "COM10", "console", "auxiliary"):
        assert validate_profile_name(good) == good


def test_c2_manager_create_rejects_bad_and_case_variant(gui):
    srv, _client_for, _tmp = gui
    pm = srv._profile_manager
    for bad in ("../escape", "CON", "name.", "name ", "a/b"):
        with pytest.raises(ValueError):
            pm.create(bad, os="windows")
    pm.create("alpha", os="windows")
    with pytest.raises(ValueError, match="collides"):
        pm.create("Alpha", os="windows")
    # Case-variant against a TRASHED profile is also refused.
    pm.create("beta", os="windows")
    pm.delete("beta")  # soft
    with pytest.raises(ValueError, match="collides"):
        pm.create("BETA", os="windows")


def test_c2_restore_rejects_traversal_new_name(gui, tmp_path):
    srv, _client_for, home = gui
    from src.sessions.profile_backup import (
        BackupError, create_backup, restore_backup)
    pm = srv._profile_manager
    pm.create("src-p", os="windows")
    info = create_backup("src-p", pm)
    with pytest.raises(BackupError):
        restore_backup(info["path"], pm, new_name="../escape-restore")
    assert not os.path.exists(os.path.join(str(home), "escape-restore"))
    with pytest.raises(BackupError):
        restore_backup(info["path"], pm, new_name="CON")
    out = restore_backup(info["path"], pm, new_name="restored-p")
    assert out["profile"] == "restored-p"


# ---------------------------------------------------------------------------
# C1: purge-on-delete removes only the deleted profile's data
# ---------------------------------------------------------------------------

def _seed_profile_data(srv, home, name):
    from src.security.totp import TotpStore
    pm = srv._profile_manager
    pm.create(name, os="windows", tags=["t-" + name])
    pdir = os.path.join(str(home), "profiles", name)
    os.makedirs(os.path.join(pdir, "extensions", "ext1"), exist_ok=True)
    with open(os.path.join(pdir, "cookies.sqlite"), "w") as fh:
        fh.write("session-" + name)
    with open(os.path.join(pdir, "extensions", "ext1",
                           "manifest.json"), "w") as fh:
        fh.write("{}")
    TotpStore(db_path=pm.db_path).set_secret(
        name, "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
    return pdir


def test_c1_permanent_delete_purges_only_that_profile(gui):
    srv, _client_for, home = gui
    pm = srv._profile_manager
    alpha_dir = _seed_profile_data(srv, home, "alpha")
    beta_dir = _seed_profile_data(srv, home, "beta")
    assert pm.delete("alpha", permanent=True) is True
    assert not os.path.exists(alpha_dir)
    # Other profile untouched: dir, session file, extension, tags, TOTP.
    assert os.path.isfile(os.path.join(beta_dir, "cookies.sqlite"))
    assert os.path.isfile(os.path.join(
        beta_dir, "extensions", "ext1", "manifest.json"))
    assert pm.get_tags("beta") == ["t-beta"]
    from src.security.totp import TotpStore
    assert TotpStore(db_path=pm.db_path).has_totp("beta")
    assert not TotpStore(db_path=pm.db_path).has_totp("alpha")
    # Recreate same name: inherits nothing.
    pm.create("alpha", os="windows")
    assert pm.get_tags("alpha") == []
    assert not TotpStore(db_path=pm.db_path).has_totp("alpha")
    assert not os.path.exists(os.path.join(alpha_dir, "cookies.sqlite"))


def test_c1_trash_recreate_and_purge_trash_purge_data(gui):
    srv, _client_for, home = gui
    pm = srv._profile_manager
    from src.security.totp import TotpStore
    gamma_dir = _seed_profile_data(srv, home, "gamma")
    pm.delete("gamma")  # soft: data retained for restore
    assert os.path.isfile(os.path.join(gamma_dir, "cookies.sqlite"))
    # Lane A contract: a PLAIN recreate over trash REFUSES and
    # leaves the trashed data restorable (no silent purge).
    with pytest.raises(ValueError, match="in trash"):
        pm.create("gamma", os="windows")
    assert pm.get("gamma")["deleted_at"] is not None
    assert os.path.isfile(os.path.join(gamma_dir, "cookies.sqlite"))
    # Explicit purge opt-in recreates: old session/tags/TOTP
    # must not come back.
    pm.create("gamma", os="windows", _purge_trashed=True)
    assert pm.get_tags("gamma") == []
    assert not TotpStore(db_path=pm.db_path).has_totp("gamma")
    assert not os.path.exists(os.path.join(gamma_dir, "cookies.sqlite"))
    # purge_trash likewise.
    delta_dir = _seed_profile_data(srv, home, "delta")
    pm.delete("delta")
    with pm._connect() as conn:
        conn.execute("UPDATE profiles SET deleted_at = 0 "
                     "WHERE name = 'delta'")
    assert pm.purge_trash(older_than_days=30) == 1
    assert not os.path.exists(delta_dir)
    pm.create("delta", os="windows")
    assert pm.get_tags("delta") == []
    assert not TotpStore(db_path=pm.db_path).has_totp("delta")


def test_c1_orphan_dir_blocks_name_reuse(gui):
    srv, _client_for, home = gui
    pm = srv._profile_manager
    orphan = os.path.join(str(home), "profiles", "orphan-p")
    os.makedirs(orphan)
    with open(os.path.join(orphan, "cookies.sqlite"), "w") as fh:
        fh.write("legacy-session")
    with pytest.raises(ValueError, match="session folder"):
        pm.create("orphan-p", os="windows")
    # The orphan data itself is left alone (operator removes it).
    assert os.path.isfile(os.path.join(orphan, "cookies.sqlite"))
