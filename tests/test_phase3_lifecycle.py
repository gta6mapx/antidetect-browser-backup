"""Phase 3 (lifecycle/proxy honesty) regression tests: B2-B14.

Each test names the audit finding it locks in. Real-browser /
real-process experiments live in the phase report; these are the
deterministic regressions.
"""

import json
import os
import socket
import threading
import time

import pytest


# ---------------------------------------------------------------- B4 locks

def test_b4_empty_lock_mid_acquisition_not_stolen(tmp_path):
    from src.profiles.locks import (
        ProfileLockedError, acquire_profile_lock, lock_path)
    path = lock_path("alpha", base_dir=str(tmp_path))
    open(path, "w").close()  # competitor between O_EXCL and JSON write
    with pytest.raises(ProfileLockedError):
        acquire_profile_lock("alpha", base_dir=str(tmp_path))
    assert os.path.exists(path)  # not unlinked/stolen


def test_b4_old_corrupt_lock_taken_over(tmp_path):
    from src.profiles.locks import acquire_profile_lock, lock_path
    path = lock_path("alpha", base_dir=str(tmp_path))
    open(path, "w").close()
    old = time.time() - 3600
    os.utime(path, (old, old))
    lock = acquire_profile_lock("alpha", base_dir=str(tmp_path))
    lock.release()
    assert not os.path.exists(path)


def test_b4_case_variants_share_one_lock(tmp_path):
    from src.profiles.locks import (
        ProfileLockedError, acquire_profile_lock, lock_path)
    assert lock_path("Foo", str(tmp_path)) == lock_path("foo", str(tmp_path))
    lock = acquire_profile_lock("Foo", base_dir=str(tmp_path))
    try:
        with pytest.raises(ProfileLockedError):
            acquire_profile_lock("foo", base_dir=str(tmp_path))
    finally:
        lock.release()


def test_b4_stale_takeover_race_one_winner(tmp_path):
    """Two takers-over of a stale lock: exactly one wins."""
    from src.profiles.locks import (
        ProfileLockedError, acquire_profile_lock, lock_path)
    path = lock_path("race", base_dir=str(tmp_path))
    with open(path, "w") as fh:
        json.dump({"profile": "race", "pid": 99999999,
                   "owner": "gui", "token": "stale"}, fh)
    results = []

    def take():
        try:
            results.append(acquire_profile_lock(
                "race", base_dir=str(tmp_path)))
        except ProfileLockedError:
            results.append(None)

    threads = [threading.Thread(target=take) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    winners = [r for r in results if r is not None]
    assert len(winners) == 1
    winners[0].release()


def test_b4_sweep_keeps_young_unreadable(tmp_path):
    from src.profiles.locks import lock_path, sweep_orphan_locks
    path = lock_path("young", base_dir=str(tmp_path))
    open(path, "w").close()
    assert sweep_orphan_locks(base_dir=str(tmp_path)) == []
    assert os.path.exists(path)


def test_b4_pid_alive_access_denied_is_alive(monkeypatch):
    import src.profiles.locks as locks
    import psutil

    class FakeProc:
        def __init__(self, pid):
            pass

        def is_running(self):
            return True

        def status(self):
            raise psutil.AccessDenied(pid=123)

    monkeypatch.setattr(psutil, "Process", FakeProc)
    assert locks.pid_alive(12345) is True


# ---------------------------------------------------------------- B9 tabs

def test_b9_empty_snapshot_keeps_saved_tabs(tmp_path):
    from src.browser.tabs import load_saved_tabs, save_tabs, snapshot_tabs
    d = str(tmp_path)
    assert save_tabs(d, ["https://a.example/", "https://b.example/"])
    assert snapshot_tabs([], d) is False  # pages gone (X-close/crash)
    assert load_saved_tabs(d) == ["https://a.example/",
                                  "https://b.example/"]


def test_b9_live_blank_session_clears_tabs(tmp_path):
    from src.browser.tabs import load_saved_tabs, save_tabs, snapshot_tabs

    class Page:
        url = "about:blank"

    d = str(tmp_path)
    save_tabs(d, ["https://a.example/"])
    assert snapshot_tabs([Page()], d) is True
    assert load_saved_tabs(d) == []


def test_b9_save_tabs_atomic_no_tmp_left(tmp_path):
    from src.browser.tabs import save_tabs
    save_tabs(str(tmp_path), ["https://a.example/"])
    assert os.listdir(tmp_path) == ["tabs.json"]


def test_b9_restore_budget_caps_total_time(tmp_path, monkeypatch):
    import src.browser.tabs as tabs
    monkeypatch.setattr(tabs, "RESTORE_BUDGET_S", 0.35)
    tabs.save_tabs(str(tmp_path),
                   ["https://slow.example/%d" % i for i in range(10)])

    class SlowPage:
        url = "about:blank"

        def goto(self, url, wait_until=None, timeout=None):
            time.sleep(0.2)
            self.url = url

    class Ctx:
        def __init__(self):
            self.pages = [SlowPage()]

        def new_page(self):
            page = SlowPage()
            self.pages.append(page)
            return page

    ctx = Ctx()
    start = time.monotonic()
    tabs.open_startup_and_saved_tabs(ctx, ctx.pages[0], [],
                                     user_data_dir=str(tmp_path))
    elapsed = time.monotonic() - start
    assert elapsed < 1.5  # not 10 sequential navigations
    assert len(ctx.pages) < 10


# ------------------------------------------------------- B6 health verdicts

def _serve(handler):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handler, args=(conn,),
                             daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return port


def test_b6_407_is_not_ok(tmp_path):
    from src.proxy.manager import ProxyManager
    body = json.dumps({"origin": "1.2.3.4"}).encode()

    def handler(conn):
        try:
            conn.settimeout(3)
            conn.recv(4096)
            conn.sendall(b"HTTP/1.0 407 Proxy Authentication Required\r\n"
                         b"Content-Length: " + str(len(body)).encode()
                         + b"\r\n\r\n" + body)
        except Exception:
            pass
        finally:
            conn.close()

    mgr = ProxyManager(db_path=str(tmp_path / "p.db"))
    result = mgr.check_endpoint("127.0.0.1", _serve(handler), "http",
                                timeout=5)
    assert result["ok"] is False
    assert result["http_status"] == 407
    assert result["exit_ip"] is None


def test_b6_parse_https_colon_password_percent_auth_ipv6():
    from src.proxy.manager import ProxyManager as M
    assert M.parse_proxy_line(
        "https://proxy.example:8443")["type"] == "https"
    parsed = M.parse_proxy_line("proxy.example:8080:user:pa:ss:word")
    assert parsed["auth"] == "user:pa:ss:word"
    parsed = M.parse_proxy_line(
        "http://user:p%40ss%3Aword@proxy.example:8080")
    assert parsed["auth"] == "user:p@ss:word"
    parsed = M.parse_proxy_line("[2001:db8::1]:8080")
    assert parsed["host"] == "2001:db8::1" and parsed["port"] == 8080
    assert M.parse_proxy_line("ssh://u:p@h.example:22") is None


def test_b6_free_fetcher_only_verified():
    from src.proxy import free_fetcher
    candidates = [{"host": "10.0.0.1", "port": 1, "type": "http"},
                  {"host": "10.0.0.2", "port": 2, "type": "http"}]
    orig = free_fetcher.fetch_free_proxies
    free_fetcher.fetch_free_proxies = lambda max_per_source=50: candidates
    try:
        def checker(host, port, ptype, timeout):
            if host.endswith(".1"):
                return {"ok": True, "latency_ms": 5,
                        "exit_ip": "203.0.113.9"}
            return {"ok": False, "error": "garbage"}
        out = free_fetcher.fetch_and_test(checker=checker)
    finally:
        free_fetcher.fetch_free_proxies = orig
    assert len(out) == 1
    assert out[0]["verified"] is True
    assert out[0]["exit_ip"] == "203.0.113.9"


def test_b12_host_validation(tmp_path):
    from src.proxy.manager import ProxyManager, validate_proxy_host
    for bad in ("a/b", "a#b", "a@b", "a b", "a:b:c:d:e", ""):
        with pytest.raises(ValueError):
            validate_proxy_host(bad)
    assert validate_proxy_host("proxy.example.com") == "proxy.example.com"
    assert validate_proxy_host("[2001:db8::1]") == "2001:db8::1"
    mgr = ProxyManager(db_path=str(tmp_path / "p.db"))
    with pytest.raises(ValueError):
        mgr.add("bad", "evil.example/path", 8080)


def test_b12_bulk_check_never_echoes_credentials(tmp_path):
    from src.proxy.manager import ProxyManager
    mgr = ProxyManager(db_path=str(tmp_path / "p.db"))
    out = mgr.bulk_check_proxies(["not a proxy user:secretpw"],
                                 timeout=2)
    assert out[0]["ok"] is False
    assert "secretpw" not in json.dumps(out)
    assert "line" not in out[0]


# ------------------------------------------------------------- B5 sticky

def _sticky(tmp_path):
    from src.proxy.manager import ProxyManager
    mgr = ProxyManager(db_path=str(tmp_path / "p.db"))
    mgr.add("px-a", "127.0.0.1", 18001, ptype="socks5")
    mgr.add("px-b", "127.0.0.1", 18002, ptype="socks5")
    return mgr, mgr.sticky_pool


def test_b5_success_unbenches_and_decays_ban(tmp_path):
    mgr, pool = _sticky(tmp_path)
    pool.record_result("px-a", False, http_status=407)
    assert pool.is_benched("px-a")
    assert pool.health("px-a")["ban_streak"] == 1
    pool.record_result("px-a", True)
    health = pool.health("px-a")
    assert health["benched_until"] == 0
    assert health["ban_streak"] == 0
    assert not pool.is_benched("px-a")


def test_b5_benched_pin_repins_or_refuses(tmp_path):
    from src.proxy.sticky import resolve_launch_persona
    mgr, pool = _sticky(tmp_path)
    pool.pin("prof", "px-a")
    persona = {"name": "prof", "proxy": mgr.get("px-a")}
    assert resolve_launch_persona(
        persona, proxy_manager=mgr)["proxy"]["name"] == "px-a"
    pool.record_result("px-a", False, http_status=407)  # bench a
    resolved = resolve_launch_persona(persona, proxy_manager=mgr)
    assert resolved["proxy"]["name"] == "px-b"  # pin drove launch
    assert pool.pinned_name("prof") == "px-b"
    pool.record_result("px-b", False, http_status=407)  # bench b too
    # px-a still benched: no replacement -> fail closed, never direct
    with pytest.raises(RuntimeError, match="benched"):
        resolve_launch_persona(persona, proxy_manager=mgr)


def test_b12_launch_resolves_fresh_store_proxy(tmp_path):
    from src.proxy.sticky import resolve_launch_persona
    mgr, pool = _sticky(tmp_path)
    persona = {"name": "prof", "proxy": mgr.get("px-a")}
    mgr.update("px-a", host="127.0.0.9", port=19001)
    resolved = resolve_launch_persona(persona, proxy_manager=mgr)
    assert resolved["proxy"]["host"] == "127.0.0.9"
    assert resolved["proxy"]["port"] == 19001
    assert resolved["_proxy_source"] == "store"


# ----------------------------------------------------------------- B7 geo

def test_b7_geosync_never_persists_machine_country():
    from src.proxy.geosync import sync_persona_to_ip
    persona = {"name": "p", "timezone": "Europe/Berlin",
               "locale": "de-DE",
               "proxy": {"host": "127.0.0.1", "port": 1,
                         "type": "socks5"}}
    synced, note = sync_persona_to_ip(
        persona,
        proxy_checker=lambda p: {"ok": False, "exit_ip": None,
                                 "error": "dead"},
        geo_lookup=lambda ip: {"country_code": "PK"})
    assert "unverified" in note
    assert synced["timezone"] == "Europe/Berlin"
    assert synced["locale"] == "de-DE"


def test_b7_geosync_uses_proxy_exit():
    from src.proxy.geosync import sync_persona_to_ip
    persona = {"name": "p", "timezone": "Asia/Karachi",
               "locale": "en-PK",
               "proxy": {"host": "127.0.0.1", "port": 1,
                         "type": "socks5"}}
    synced, note = sync_persona_to_ip(
        persona,
        proxy_checker=lambda p: {"ok": True, "exit_ip": "203.0.113.1"},
        geo_lookup=lambda ip: {"country_code": "DE",
                               "timezone": "Europe/Berlin",
                               "latitude": 52.5, "longitude": 13.4})
    assert note.startswith("synced to DE")
    assert synced["timezone"] == "Europe/Berlin"
    assert synced["locale"] == "de-DE"
    assert synced["geolocation"]["latitude"] == 52.5


def test_b7_geo_gate_cache_keyed_by_credentials(monkeypatch):
    import src.proxy.geo_check as geo
    monkeypatch.setenv(geo.REFUSE_ENV, "1")
    geo._cache.clear()
    calls = []

    def checker(persona):
        calls.append(persona["proxy"].get("username"))
        return {"status": "ok", "verified": True, "warnings": []}

    base = {"name": "p", "timezone": "Europe/Berlin",
            "locale": "de-DE",
            "proxy": {"host": "h.example", "port": 8080,
                      "type": "socks5", "username": "u1",
                      "password": "x"}}
    assert geo.launch_geo_gate(base, checker=checker)[0] is True
    assert geo.launch_geo_gate(base, checker=checker)[0] is True
    assert len(calls) == 1  # cached
    rotated = dict(base, proxy=dict(base["proxy"], username="u2"))
    assert geo.launch_geo_gate(rotated, checker=checker)[0] is True
    assert len(calls) == 2  # credential rotation = new verdict
    geo._cache.clear()


def test_b7_refuse_mode_refuses_unverifiable(monkeypatch):
    import src.proxy.geo_check as geo
    monkeypatch.setenv(geo.REFUSE_ENV, "1")
    geo._cache.clear()
    persona = {"name": "p", "timezone": "Europe/Berlin",
               "locale": "de-DE",
               "proxy": {"host": "h.example", "port": 8080,
                         "type": "socks5"}}
    dead = lambda p: {"status": "warn", "verified": False,
                      "warnings": ["exit unresolved"]}
    allowed, _ = geo.launch_geo_gate(persona, checker=dead)
    assert allowed is False
    soft = lambda p: {"status": "warn", "verified": True,
                      "warnings": ["locale region differs"]}
    allowed, _ = geo.launch_geo_gate(persona, checker=soft)
    assert allowed is True
    geo._cache.clear()


# ---------------------------------------------------------------- B8 bulk

def _bulk(tmp_path, clock=None):
    from src.profiles.manager import ProfileManager
    from src.proxy.bulk_tools import BulkProxyTools
    from src.proxy.manager import ProxyManager
    proxies = ProxyManager(db_path=str(tmp_path / "proxies.db"))
    profiles = ProfileManager(db_path=str(tmp_path / "profiles.db"))
    tools = BulkProxyTools(proxies, profiles,
                           now_fn=clock or time.time)
    return proxies, profiles, tools


def test_b8_verdict_expiry(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    now = [1_000_000.0]
    proxies, profiles, tools = _bulk(tmp_path, clock=lambda: now[0])
    proxy = {"host": "127.0.0.1", "port": 18001, "type": "http"}
    tools._store_verdict(proxy, {"verdict": "working", "reason": None,
                                 "attempts": 3, "successes": 3,
                                 "latency_ms": 5,
                                 "exit_ip": "203.0.113.1"})
    assert tools.verdict_for(proxy)["verdict"] == "working"
    now[0] += 25 * 3600
    assert tools.verdict_for(proxy) is None  # expired = unchecked
    stale = tools.verdict_for(proxy, include_stale=True)
    assert stale["stale"] is True


def test_b8_name_collision_renames_not_swaps(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    proxies, profiles, tools = _bulk(tmp_path)
    proxies.add("shared", "127.0.0.1", 18001, ptype="http")
    target = {"name": "shared", "host": "127.0.0.2", "port": 18002,
              "type": "http"}
    stored = tools._register_target(target)
    assert stored["name"] != "shared"
    assert stored["host"] == "127.0.0.2" and stored["port"] == 18002
    assert proxies.get("shared")["host"] == "127.0.0.1"  # untouched


def test_b8_preview_expires(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    now = [1_000_000.0]
    proxies, profiles, tools = _bulk(tmp_path, clock=lambda: now[0])
    profiles.create("prof1")
    preview = tools.preview(
        "assign_pool", ["prof1"],
        proxies=[{"host": "127.0.0.1", "port": 18001, "type": "http"}])
    now[0] += 16 * 60
    with pytest.raises(KeyError, match="expired"):
        tools.apply(preview["preview_id"])


def test_b8_replace_dead_includes_unchecked(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    proxies, profiles, tools = _bulk(tmp_path)
    profiles.create("prof1", proxy={"host": "127.0.0.9", "port": 1,
                                    "type": "http"})
    preview = tools.preview(
        "replace_dead", ["prof1"],
        proxies=[{"host": "127.0.0.1", "port": 18001, "type": "http"}])
    assert preview["rows"][0]["action"] == "assign"


# ------------------------------------------------------- B2/B3/B10/B11

def test_b2_camoufox_loopback_bypass_cleared(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.browser.launcher import build_launch_kwargs
    persona = {"name": "p1", "os": "windows",
               "language_mode": "custom", "timezone_mode": "custom",
               "locale": "de-DE", "timezone": "Europe/Berlin",
               "proxy": {"host": "127.0.0.1", "port": 9999,
                         "type": "socks5"}}
    prefs = build_launch_kwargs(persona)["firefox_user_prefs"]
    assert prefs["network.proxy.no_proxies_on"] == ""
    assert prefs["network.proxy.allow_hijacking_localhost"] is True


def test_b3_monitor_surfaces_upstream_and_relay_death():
    from src.proxy.relay import RelayMonitor, RelayDeathWatchdog

    class FakeRelay:
        _proxy = {"host": "127.0.0.1", "port": 1}  # nothing listening

        def __init__(self):
            self.alive = True

        def is_alive(self):
            return self.alive

        def status(self):
            return {"verdict": "proxy dead", "upstream_alive": False,
                    "upstream": "127.0.0.1:1", "connections_ok": 0,
                    "connections_failed": 3}

        def death_state(self):
            return {"declared_dead": True}

    class FakeLaunched:
        _closed = False
        _owner_watchdog = True  # owner loop closes; monitor marks
        _proxy_name = None
        proxy_status = None
        proxy_error = None
        relay_dead_reason = None

    launched, relay = FakeLaunched(), FakeRelay()
    monitor = RelayMonitor(
        launched, relay, poll_s=0.05, probe_interval_s=0.05,
        watchdog=RelayDeathWatchdog(startup_grace_s=0,
                                    confirm_polls=2,
                                    confirm_window_s=0))
    monitor.start()
    try:
        deadline = time.time() + 5
        while time.time() < deadline \
                and launched.proxy_status != "proxy dead":
            time.sleep(0.05)
        assert launched.proxy_status == "proxy dead"
        assert launched.proxy_error  # surfaced, not silent
        relay.alive = False
        deadline = time.time() + 5
        while time.time() < deadline \
                and not launched.relay_dead_reason:
            time.sleep(0.05)
        assert launched.relay_dead_reason
    finally:
        monitor.stop()


def test_b10_drive_close_timeout_stays_active():
    from src.drive import DriveSession

    class Page:
        url = "about:blank"

    class Launched:
        page = Page()
        browser = None
        _relay = None

        def close(self):
            time.sleep(3)

    session = DriveSession({"name": "p"}, lambda persona: Launched())
    session.start(timeout=5)
    # Shrink close waits: execute timeout is internal 30s; simulate
    # by wedging dispatch instead via a slow close + short join.
    import src.drive as drive
    orig_execute = session.execute

    def slow_execute(cmd, timeout=30, caller="agent"):
        raise drive.DriveError("timed out")

    session.execute = slow_execute
    assert session.close() is False
    assert session._close_pending is True
    assert session.active is True
    session.execute = orig_execute
    session.close()


def test_b11_relay_status_honesty_labels(tmp_path):
    from src.proxy.relay import LocalProxyRelay
    relay = LocalProxyRelay({"type": "socks5", "host": "127.0.0.1",
                             "port": 18001, "username": "u",
                             "password": "p"})
    status = relay.status()
    assert status["listener_auth"] == "none (loopback only)"
    assert "probes" in status["connections_note"]
    assert status["verdict_basis"] == "no evidence yet"


# ---------------------------------------------------------------- B13

def test_b13_score_no_neutral_gift_and_ip_required():
    from src.health.checker import HealthChecker, _extract_ipv4
    score = HealthChecker._compute_score(
        {"total": 10, "passed": 10},
        {"status": "error"},
        {"creepjs": {"status": "error"},
         "pixelscan": {"status": "error"}})
    assert score == 60.0  # consistency only; no +15 neutral
    assert _extract_ipv4("lan 192.168.1.1 exit 203.0.113.7") == \
        "203.0.113.7"
    assert _extract_ipv4("only 127.0.0.1 here") is None
