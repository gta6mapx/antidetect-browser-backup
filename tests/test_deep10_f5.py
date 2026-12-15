"""Deep10 lane F5 (proxy/bulk) regression tests.

Covers audit findings H1-H7, M1-M14 and the grouped lows in
antidetect-audit/deep10-2026-12-13/lane5-proxy.md. Passwords below
are throwaway local fixtures; several tests assert they never echo.
"""
import csv
import json
import os
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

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


def _tools(managers, checker=None, running=()):
    from src.proxy.bulk_tools import BulkProxyTools
    pm, xm = managers
    return BulkProxyTools(xm, pm, running_fn=lambda n: n in running,
                          checker=checker,
                          direct_ip_fn=lambda: "203.0.113.9")


def _proxy(host, port=8080, **kw):
    return {"host": host, "port": port, "type": "http", **kw}


# ------------------------------------------------------------------ H1
def test_h1_bulk_check_never_echoes_credentials(managers):
    _pm, xm = managers
    out = xm.bulk_check_proxies(
        ["socks5://alice:throwaway-pw@127.0.0.1:1",
         "127.0.0.1:1:bob:throwaway-pw2"], timeout=2)
    blob = json.dumps(out)
    assert "throwaway-pw" not in blob and "auth" not in out[0]
    assert out[0]["has_auth"] is True and out[0]["host"] == "127.0.0.1"


# ------------------------------------------------------------------ H3
def test_h3_https_identity_is_not_http(managers):
    from src.proxy.bulk_tools import identity_hash, proxy_identity
    http = _proxy("10.0.0.1", type="http")
    https = _proxy("10.0.0.1", type="https")
    assert proxy_identity(http) != proxy_identity(https)
    assert identity_hash(http) != identity_hash(https)
    _pm, xm = managers
    xm.add("x", "10.0.0.1", 8080, ptype="http")
    stored = _tools(managers)._register_target(
        {"name": "x", "host": "10.0.0.1", "port": 8080,
         "type": "https"})
    assert stored["type"] == "https" and stored["name"] != "x"


# ------------------------------------------------------------------ H4
def test_h4_preview_equals_apply(managers):
    pm, xm = managers
    pm.create("p1")
    pm.create("p2")
    tools = _tools(managers)
    same = _proxy("10.1.0.1")
    # Duplicate candidate proxies: capacity counts the proxy once.
    with pytest.raises(ValueError, match="refuses IP sharing"):
        tools.preview("assign_pool", ["p1", "p2"],
                      proxies=[same, dict(same)])
    # Duplicate profile names collapse; summary counts distinct.
    preview = tools.preview("assign_pool", ["p1", "p1"],
                            proxies=[_proxy("10.1.0.2")])
    assert preview["summary"] == {"assign": 1, "skip": 0, "total": 1}
    assert tools.apply(preview["preview_id"])["applied"] == 1
    # replace_map: two profiles -> one target, per=1.
    old = xm.add("old", "10.1.0.3", 8080)
    pm.update("p1", proxy=old)
    pm.update("p2", proxy=old)
    preview = tools.preview(
        "replace_map", ["p1", "p2"],
        mapping={"old": _proxy("10.1.0.4")})
    rows = {r["profile"]: r for r in preview["rows"]}
    assert preview["summary"]["assign"] == 1
    assert rows["p2"]["reason"] == "duplicate_target"
    out = tools.apply(preview["preview_id"])
    assert out["applied"] == 1  # exactly what preview promised


# ------------------------------------------------------------------ H5
def test_h5_one_bad_row_neither_aborts_nor_orphans(managers, monkeypatch):
    pm, xm = managers
    pm.create("p1")
    pm.create("p2")
    tools = _tools(managers)
    preview = tools.preview(
        "assign_pool", ["p1", "p2"],
        proxies=[_proxy("10.2.0.1"), _proxy("10.2.0.2")])
    real_update = pm.update

    def flaky_update(name, **kw):
        if name == "p1":
            raise RuntimeError("boom")
        return real_update(name, **kw)

    monkeypatch.setattr(pm, "update", flaky_update)
    out = tools.apply(preview["preview_id"])
    assert out["applied"] == 1 and out["skipped"] == 1
    assert "apply failed" in out["results"][0]["reason"]
    assert pm.get("p2")["proxy"]["host"] == "10.2.0.2"
    # The target registered for the failed row was rolled back.
    hosts = {p["host"] for p in xm.list()}
    assert "10.2.0.1" not in hosts and "10.2.0.2" in hosts


def test_h5_preview_validates_targets(managers):
    pm, _xm = managers
    pm.create("p1")
    tools = _tools(managers)
    bad = {"host": "10.2.1.1", "port": 1080, "type": "socks5",
           "username": "u:ser", "password": "pw"}
    preview = tools.preview("replace_map", ["p1"],
                            mapping={"x": bad})
    # No mapping matches (p1 has no proxy) -> skip; use assign_pool:
    with pytest.raises(ValueError, match="refuses IP sharing"):
        tools.preview("assign_pool", ["p1"], proxies=[bad])


# ------------------------------------------------------------------ H6
def test_h6_deleted_proxy_does_not_launch_or_revive(managers):
    from src.proxy.sticky import resolve_launch_persona
    pm, xm = managers
    px = xm.add("gone", "10.3.0.1", 1080, ptype="socks5",
                username="u", password="pw")
    pool = xm.sticky_pool
    pool.pin("prof", "gone")
    pool.record_result("gone", False, http_status=407)
    assert pool.is_benched("gone")
    persona = {"name": "prof", "proxy": dict(px)}
    assert xm.delete("gone") is True
    assert pool.pinned_name("prof") is None  # pin died with proxy
    with pytest.raises(RuntimeError, match="not in the proxy store"):
        resolve_launch_persona(persona, proxy_manager=xm)
    # Re-add same name, different host: no inherited bench/health.
    xm.add("gone", "10.3.0.2", 1080, ptype="socks5",
           username="u", password="pw")
    assert not pool.is_benched("gone")
    assert pool.health("gone")["checked"] is False
    assert pool.pinned_name("prof") is None


def test_h6_deleted_pin_refuses_not_embedded(managers):
    from src.proxy.sticky import resolve_launch_persona
    _pm, xm = managers
    px = xm.add("pinpx", "10.3.1.1", 1080, ptype="socks5",
                username="u", password="pw")
    xm.sticky_pool.pin("prof", "pinpx")
    # Simulate a pin surviving a delete done behind the manager.
    with sqlite3.connect(xm._db_path) as conn:
        conn.execute("DELETE FROM proxies WHERE name='pinpx'")
        conn.commit()
    persona = {"name": "prof", "proxy": dict(px)}
    with pytest.raises(RuntimeError, match="deleted"):
        resolve_launch_persona(persona, proxy_manager=xm)


# ------------------------------------------------------------------ H7
def test_h7_enc_prefixed_password_roundtrips(managers):
    _pm, xm = managers
    xm.add("encpx", "10.4.0.1", 8080, username="u",
           password="enc:not-a-token")
    assert xm.get("encpx")["password"] == "enc:not-a-token"
    assert xm.list()[0]["password"] == "enc:not-a-token"
    xm.update("encpx", password="enc:also-plain")
    assert xm.get("encpx")["password"] == "enc:also-plain"
    tools = _tools(managers)
    tools.add_spares([_proxy("10.4.0.2", username="u",
                             password="enc:spare-plain")])
    assert tools._spare_proxies()[0]["password"] == "enc:spare-plain"


def test_h7_undecryptable_row_does_not_brick_store(managers):
    _pm, xm = managers
    xm.add("good", "10.4.1.1", 8080)
    xm.add("bad", "10.4.1.2", 8080, username="u", password="pw")
    with sqlite3.connect(xm._db_path) as conn:
        conn.execute("UPDATE proxies SET password='enc:garbage'"
                     " WHERE name='bad'")
        conn.commit()
    listed = {p["name"]: p for p in xm.list()}  # must not raise
    assert listed["good"]["host"] == "10.4.1.1"
    assert listed["bad"]["_password_unreadable"] is True
    assert xm.test_with_latency("bad")["ok"] is False


# ------------------------------------------------------------------ M1
def test_m1_username_only_auth_not_literal_none(managers, monkeypatch):
    _pm, xm = managers
    xm.add("uonly", "10.5.0.1", 8080, username="alice")
    seen = {}
    monkeypatch.setattr(
        xm, "check_endpoint",
        lambda *a, **kw: seen.update(kw) or
        {"ok": True, "latency_ms": 1, "exit_ip": "1.2.3.4",
         "error": None, "detected_type": None, "http_status": 200})
    xm.test_with_latency("uonly")
    assert seen["auth"] == "alice:"
    xm.sticky_pool.probe("uonly")
    assert seen["auth"] == "alice:"


# ------------------------------------------------------------------ M2
def test_m2_ban_bench_survives_plain_failure(managers):
    _pm, xm = managers
    xm.add("b", "10.6.0.1", 8080)
    pool = xm.sticky_pool
    # Lane5 MED-7: 407 (proxy-auth) is the ban code; 403 is target-side.
    pool.record_result("b", False, http_status=407)
    assert pool.is_benched("b")
    pool.record_result("b", False)  # plain failure, streak 2 < 3
    assert pool.is_benched("b")


# ------------------------------------------------------------------ M3/M4
def test_m3_replacement_never_shares_or_free(managers):
    _pm, xm = managers
    for name in ("dead", "shared", "free-1", "proven", "unknown"):
        xm.add(name, "10.7.0.1", 8080)
    pool = xm.sticky_pool
    pool.pin("other", "shared")
    pool.record_result("proven", True)
    pool.record_result("proven", False)  # proven with one failure
    chosen = pool._pick_replacement(exclude="dead",
                                    profile_name="prof")
    assert chosen == "proven"  # not shared, not free, proven>unknown


def test_m4_stats_latency_and_read_purity(managers):
    _pm, xm = managers
    xm.add("a", "10.8.0.1", 8080)
    xm.add("b", "10.8.0.2", 8080)
    pool = xm.sticky_pool
    stats = pool.pool_stats()
    assert stats["healthy"] == 0 and stats["unchecked"] == 2
    pool.record_result("a", True, latency_ms=42)
    pool.record_result("a", True, latency_ms=None)
    assert pool.health("a")["last_latency_ms"] == 42
    assert pool.pool_stats()["healthy"] == 1
    # Reads create no rows.
    assert pool.health("ghost")["checked"] is False
    assert pool.is_benched("ghost") is False
    with sqlite3.connect(xm._db_path) as conn:
        rows = conn.execute(
            "SELECT COUNT(*) FROM proxy_health"
            " WHERE proxy_name='ghost'").fetchone()[0]
    assert rows == 0


def test_m4_probe_self_heals_type(managers, monkeypatch):
    _pm, xm = managers
    xm.add("heal", "10.8.1.1", 1080, ptype="http")
    monkeypatch.setattr(
        xm, "check_endpoint",
        lambda *a, **kw: {"ok": True, "latency_ms": 1,
                          "exit_ip": "1.2.3.4", "error": None,
                          "detected_type": "socks5",
                          "http_status": 200})
    xm.sticky_pool.probe("heal")
    assert xm.get("heal")["type"] == "socks5"


# ------------------------------------------------------------------ M5
def test_m5_rotate_offers_alternative(managers):
    pm, _xm = managers
    current = _proxy("10.9.0.1")
    pm.create("p1", proxy=current)
    tools = _tools(managers)
    preview = tools.preview(
        "rotate", ["p1"],
        proxies=[current, _proxy("10.9.0.2")])
    assert preview["rows"][0]["action"] == "assign"
    assert preview["rows"][0]["target"]["host"] == "10.9.0.2"


# ------------------------------------------------------------------ M6
def test_m6_rotating_exit_ranks_above_unchecked(managers):
    pm, _xm = managers
    pm.create("p1")
    exits = iter(["198.51.100.1", "198.51.100.2", "198.51.100.3"])
    tools = _tools(managers, checker=lambda p: {
        "ok": True, "exit_ip": next(exits), "latency_ms": 10,
        "error": None})
    rotating = _proxy("10.10.0.1")
    verdict = tools.check_proxy(rotating)
    assert verdict["verdict"] == "unstable"
    assert verdict["reason"] == "rotating_exit"
    assert verdict["attempts"] == 2  # early exit once decided
    tools.add_spares([_proxy("10.10.0.2"), rotating])
    listed = tools.list_spares()
    assert listed[0]["host"] == "10.10.0.1"  # rotating before unknown


def test_m6_check_many_preserves_order(managers):
    tools = _tools(managers, checker=lambda p: {
        "ok": True, "exit_ip": "198.51.100.7", "latency_ms": 5,
        "error": None})
    proxies = [_proxy("10.10.1.%d" % i) for i in range(1, 6)]
    out = tools.check_many(proxies, attempts=1)
    assert [r["proxy"]["host"] for r in out] == \
        [p["host"] for p in proxies]


# ------------------------------------------------------------------ M7
def test_m7_row_template_applied_and_precedence(managers, tmp_path):
    from src.bulk.importer import bulk_import, save_template
    pm, xm = managers
    save_template("rowtmpl", {"timezone": "Europe/Berlin",
                              "client_tag": "tmpl-tag"})
    csv_path = tmp_path / "in.csv"
    csv_path.write_text(
        "name,template,client_tag\nprof1,rowtmpl,\n")
    out = bulk_import(str(csv_path), client_tag="arg-tag",
                      profile_manager=pm, proxy_manager=xm)
    assert out["created"] == 1 and not out["errors"]
    persona = pm.get("prof1")
    assert persona["timezone"] == "Europe/Berlin"
    # row > template > argument
    assert persona["client_tag"] == "tmpl-tag"


def test_m7_export_reimport_never_silently_direct(managers, tmp_path):
    from src.bulk.importer import bulk_export, bulk_import
    from src.profiles.manager import ProfileManager
    pm, xm = managers
    pm.create("emb", proxy={"host": "10.11.0.1", "port": 1080,
                            "type": "socks5", "username": "u",
                            "password": "throwaway-pw"})
    csv_path = tmp_path / "out.csv"
    assert bulk_export(str(csv_path), profile_manager=pm,
                       proxy_manager=xm) == 1
    text = csv_path.read_text()
    assert "throwaway-pw" not in text
    rows = list(csv.DictReader(text.splitlines()))
    assert rows[0]["proxy_name"]  # registered, not blank
    pm2 = ProfileManager(db_path=str(tmp_path / "other.db"))
    out = bulk_import(str(csv_path), profile_manager=pm2,
                      proxy_manager=xm)
    assert out["created"] == 1
    proxy = pm2.get("emb")["proxy"]
    assert proxy and proxy["host"] == "10.11.0.1"
    assert proxy["password"] == "throwaway-pw"


def test_m7_dry_run_uses_injected_managers(managers, tmp_path):
    from src.bulk.importer import bulk_import
    pm, xm = managers
    pm.create("exists")
    csv_path = tmp_path / "in.csv"
    csv_path.write_text("name\nexists\nfresh\n")
    out = bulk_import(str(csv_path), dry_run=True,
                      profile_manager=pm, proxy_manager=xm)
    actions = {r["name"]: r["action"] for r in out["rows"]}
    assert actions == {"exists": "skip_duplicate", "fresh": "create"}


# ------------------------------------------------------------------ M8
def test_m8_assign_and_sync_guards(managers, monkeypatch):
    pm, xm = managers
    pm.create("p1", timezone="Europe/Berlin", locale="de-DE")
    xm.add("px", "10.12.0.1", 8080)
    with pytest.raises(RuntimeError, match="running"):
        xm.assign_and_sync("p1", "px", profile_manager=pm,
                           running_fn=lambda n: True)
    from src.proxy import geosync
    monkeypatch.setattr(
        geosync.GeoSync, "sync_persona_to_ip",
        staticmethod(lambda persona: (
            {**persona, "timezone": None, "locale": None,
             "geolocation": None}, "synced to ZZ (proxy exit)")))
    xm.assign_and_sync("p1", "px", profile_manager=pm,
                       running_fn=lambda n: False)
    persona = pm.get("p1")
    assert persona["timezone"] == "Europe/Berlin"  # not wiped
    assert persona["locale"] == "de-DE"


# ------------------------------------------------------------------ M9
def test_m9_unknown_type_refused_no_coercion(managers):
    _pm, xm = managers
    for bad in ("httpx", "socks", "socks5h"):
        result = xm.check_endpoint("127.0.0.1", 1, bad, timeout=1)
        assert result["ok"] is False
        assert "unknown proxy type" in result["error"]


def test_m9_credentials_never_sent_to_alternate_protocol(managers):
    _pm, xm = managers
    received = []
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(5)
    port = server.getsockname()[1]

    def serve():
        server.settimeout(5)
        try:
            while True:
                conn, _ = server.accept()
                conn.settimeout(2)
                try:
                    data = conn.recv(4096)
                    if data:
                        received.append(data)
                except OSError:
                    pass
                conn.close()
        except OSError:
            pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        result = xm.check_endpoint(
            "127.0.0.1", port, "socks5", timeout=2,
            auth="alice:throwaway-pw",
            check_host="127.0.0.1", check_port=9)
    finally:
        server.close()
    assert result["ok"] is False
    blob = b"".join(received)
    assert b"Proxy-Authorization" not in blob
    assert b"throwaway-pw" not in blob


# ----------------------------------------------------------------- M11
def test_m11_password_only_socks_refused(managers, tmp_path):
    from src.proxy.bulk_tools import parse_proxy_lines
    from src.proxy.relay import needs_relay, validate_proxy_credentials
    proxy = {"type": "socks5", "host": "10.13.0.1", "port": 1080,
             "username": None, "password": "pw"}
    assert needs_relay(proxy) is True
    with pytest.raises(ValueError, match="password but no username"):
        validate_proxy_credentials(proxy)
    _pm, xm = managers
    with pytest.raises(ValueError):
        xm.add("pwonly", "10.13.0.1", 1080, ptype="socks5",
               password="pw")
    proxies, invalid = parse_proxy_lines(
        "socks5://:pw@10.13.0.1:1080")
    assert proxies == [] and invalid == 1
    # CSV embedded proxy cell: row error, not a launch-time surprise.
    from src.bulk.importer import bulk_import
    pm, _ = managers
    csv_path = tmp_path / "in.csv"
    csv_path.write_text(
        "name,proxy\nprof1,socks5://:pw@10.13.0.1:1080\n")
    out = bulk_import(str(csv_path), profile_manager=pm,
                      proxy_manager=xm)
    assert out["created"] == 0 and out["errors"]


# ----------------------------------------------------------------- M12
def test_m12_free_dedupe_and_early_exit(monkeypatch):
    from src.proxy import free_fetcher
    monkeypatch.setattr(free_fetcher, "_fetch_url",
                        lambda url, timeout=15: "10.14.0.1:8080\n")
    found = free_fetcher.fetch_free_proxies()
    assert {p["type"] for p in found} == {"http", "socks5"}

    candidates = [{"host": "10.14.1.%d" % i, "port": 1,
                   "type": "http"} for i in range(20)]
    monkeypatch.setattr(free_fetcher, "fetch_free_proxies",
                        lambda max_per_source=50: candidates)

    def checker(host, port, ptype, timeout):
        if host.endswith((".0", ".1")):
            return {"ok": True, "latency_ms": 5,
                    "exit_ip": "203.0.113.9"}
        time.sleep(3)
        return {"ok": False}

    started = time.monotonic()
    out = free_fetcher.fetch_and_test(max_proxies=1, workers=4,
                                      checker=checker)
    assert len(out) == 1
    assert time.monotonic() - started < 2.0  # did not wait for all


def test_m12_test_proxy_is_protocol_verified():
    from src.proxy.free_fetcher import test_proxy
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(5)
    port = server.getsockname()[1]

    def serve():
        server.settimeout(5)
        try:
            while True:
                conn, _ = server.accept()
                conn.sendall(b"garbage\r\n\r\n")
                conn.close()
        except OSError:
            pass

    threading.Thread(target=serve, daemon=True).start()
    try:
        ok, _latency = test_proxy("127.0.0.1", port, timeout=2)
    finally:
        server.close()
    assert ok is False


# ----------------------------------------------------------------- M13
def test_m13_geo_cache_bounded(monkeypatch):
    from src.proxy import geo_check
    monkeypatch.setenv(geo_check.REFUSE_ENV, "1")
    geo_check._cache.clear()
    checker = lambda persona: {"status": "ok", "verified": True}
    for i in range(geo_check._CACHE_MAX + 20):
        allowed, _ = geo_check.launch_geo_gate(
            {"name": "p%d" % i, "proxy": {"host": "10.15.0.1",
                                          "port": 8080}},
            checker=checker)
        assert allowed
    assert len(geo_check._cache) <= geo_check._CACHE_MAX
    geo_check._cache.clear()


# ----------------------------------------------------------------- M14
def test_m14_list_spares_read_does_not_prune(managers):
    pm, xm = managers
    tools = _tools(managers)
    spare = _proxy("10.16.0.1")
    tools.add_spares([spare])
    pm.create("p1", proxy=spare)
    listed = tools.list_spares()  # default: no mutation
    assert len(listed) == 1 and listed[0]["in_use"] is True
    assert tools.list_spares(prune_used=True) == []


def test_m14_pinned_proxy_not_handed_out(managers):
    pm, xm = managers
    tools = _tools(managers)
    pinned = xm.add("pinned", "10.16.1.1", 8080)
    tools.add_spares([pinned])
    xm.sticky_pool.pin("other", "pinned")
    pm.create("p1")
    with pytest.raises(ValueError, match="refuses IP sharing"):
        tools.preview("assign_pool", ["p1"])  # only spare is pinned


def test_m14_preview_over_500_refused(managers):
    tools = _tools(managers)
    with pytest.raises(ValueError, match="max 500"):
        tools.preview("assign_pool",
                      ["p%d" % i for i in range(501)])


# ------------------------------------------------------------------ lows
def test_low_bool_port_and_name_strip(managers):
    _pm, xm = managers
    with pytest.raises(ValueError):
        xm.add("boolport", "10.17.0.1", True)
    xm.add("  spaced  ", "10.17.0.2", 8080)
    assert xm.get("spaced")["name"] == "spaced"
    assert xm.get("  spaced ")["name"] == "spaced"
    with pytest.raises(ValueError):
        xm.update("spaced", port=False)
    assert xm.delete(" spaced ") is True


# ------------------------------------------------------- H2 verdict decay
def test_h2_verdict_decays_and_attach_is_honest():
    from src.proxy.relay import LocalProxyRelay, attach_relay_monitor
    relay = LocalProxyRelay(
        {"type": "socks5", "host": "203.0.113.9", "port": 1080,
         "username": "u", "password": "pw"}, alived_interval=0)
    relay.port = 43210
    relay._thread = threading.current_thread()
    relay._modstat(None, "127.0.0.1", "example.com")
    assert relay.status()["verdict"] == "proxy OK"
    relay._verbose("Connection timeout x")
    assert relay.status()["verdict"] == "site failing"
    relay._verbose("Connection timeout x")
    relay._verbose("Connection timeout x")
    # Historical success no longer masks repeated failure.
    assert relay.status()["verdict"] == "proxy dead"
    relay.port = None

    class FakeRelay:
        _proxy = {"host": "127.0.0.1", "port": 1}

        def is_alive(self):
            return True

        def status(self):
            return {"verdict": "no traffic yet",
                    "upstream": "127.0.0.1:1"}

        def death_state(self):
            return {}

    class FakeLaunched:
        _closed = False
        _owner_watchdog = True
        _proxy_name = None

    launched = FakeLaunched()
    launched._relay = FakeRelay()
    monitor = attach_relay_monitor(launched)
    try:
        assert launched.proxy_status == "proxy checking"
    finally:
        monitor.stop()


def test_m10_relay_single_use_guards():
    from src.proxy.relay import LocalProxyRelay
    relay = LocalProxyRelay(
        {"type": "socks5", "host": "127.0.0.1", "port": 9,
         "username": "u", "password": "pw"},
        alived_interval=0, udp=False)
    local = relay.start()
    try:
        again = relay.start()  # no competing supervisor
        assert again["port"] == local["port"]
        assert relay.status()["running"] is True
    finally:
        relay.stop()
    with pytest.raises(RuntimeError, match="single-use"):
        relay.start()


# ------------------------------------------- H2 live auth'd SOCKS proof
class _TargetHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"origin": "127.0.0.1"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _start_upstream(user, password):
    """Local authenticated SOCKS5 upstream (pproxy server)."""
    port = _free_port()
    uri = "socks5://127.0.0.1:%d#%s:%s" % (port, user, password)
    proc = subprocess.Popen(
        [sys.executable, "-m", "pproxy", "-l", uri, "--auth", "0"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port),
                                          timeout=0.2):
                return proc, port
        except OSError:
            time.sleep(0.1)
    proc.terminate()
    raise RuntimeError("upstream did not start")


def _wait_for(predicate, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.1)
    return predicate()


@pytest.mark.skipif(
    subprocess.run([sys.executable, "-c", "import pproxy"],
                   capture_output=True).returncode != 0,
    reason="pproxy not installed")
def test_h2_live_auth_dead_upstream_declared_dead():
    """Real probe through proxy: good auth -> OK, wrong auth -> dead.

    Fresh upstream per case (pproxy caches auth by source IP).
    """
    from src.proxy.relay import LocalProxyRelay, RelayMonitor
    target = HTTPServer(("127.0.0.1", 0), _TargetHandler)
    threading.Thread(target=target.serve_forever, daemon=True).start()
    tport = target.server_address[1]
    procs, relays = [], []
    try:
        # Good credentials: idle relay reaches honest ONLINE.
        proc, uport = _start_upstream("alice", "throwaway-pw")
        procs.append(proc)
        good = LocalProxyRelay(
            {"type": "socks5", "host": "127.0.0.1", "port": uport,
             "username": "alice", "password": "throwaway-pw"},
            alived_interval=1, udp=False,
            check_host="127.0.0.1", check_port=tport)
        relays.append(good)
        good.start()
        assert _wait_for(
            lambda: good.status()["upstream_alive"] is True)
        assert good.status()["verdict"] == "proxy OK"

        # Wrong password on a FRESH upstream: endpoint TCP-up,
        # auth dead. Must be declared dead, never green.
        proc2, uport2 = _start_upstream("alice", "throwaway-pw")
        procs.append(proc2)
        bad = LocalProxyRelay(
            {"type": "socks5", "host": "127.0.0.1", "port": uport2,
             "username": "alice", "password": "wrong-pw"},
            alived_interval=1, udp=False,
            check_host="127.0.0.1", check_port=tport)
        relays.append(bad)
        bad.start()
        assert _wait_for(
            lambda: bad.status()["upstream_alive"] is False)
        assert bad.status()["verdict"] == "proxy dead"
        assert "wrong-pw" not in json.dumps(bad.status())

        # Monitor surfaces it as proxy_status, starting from
        # "proxy checking" (never a pre-evidence "proxy OK").
        class FakeLaunched:
            _closed = False
            _owner_watchdog = True
            _proxy_name = None
            proxy_status = None
            proxy_error = None
            relay_dead_reason = None

        launched = FakeLaunched()
        monitor = RelayMonitor(launched, bad, poll_s=0.05,
                               probe_interval_s=0.2)
        launched.proxy_status = "proxy checking"
        monitor.start()
        try:
            assert _wait_for(
                lambda: launched.proxy_status == "proxy dead")
        finally:
            monitor.stop()
    finally:
        for relay in relays:
            relay.stop()
        for proc in procs:
            proc.terminate()
            proc.wait(timeout=5)
        target.shutdown()
