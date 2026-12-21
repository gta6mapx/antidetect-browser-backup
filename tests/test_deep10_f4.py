"""Deep-audit lane 4 (engines/lifecycle) regression tests.

Each test names the finding it pins (H1-H4, M1-M16, L1-L12 in
antidetect-audit/deep10-2026-12-13/lane4-engines-lifecycle.md).
Unit/fake level here; real-browser proof is run separately.
"""

import json
import os
import sys
import threading
import time
import types
import zipfile

import pytest


def _wait_for(pred, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pred():
            return True
        time.sleep(0.02)
    return pred()


# ---------------------------------------------------------------- tabs M3/M4

def test_m4_snapshot_dead_pages_keep_saved_tabs(tmp_path):
    from src.browser.tabs import load_saved_tabs, save_tabs, snapshot_tabs
    d = str(tmp_path)
    save_tabs(d, ["https://a.example/", "https://b.example/"])

    class DeadPage:
        @property
        def url(self):
            raise RuntimeError("Target closed")

    assert snapshot_tabs([DeadPage(), DeadPage()], d) is False
    assert load_saved_tabs(d) == ["https://a.example/",
                                  "https://b.example/"]


def test_m3_failed_restore_tab_survives_close_snapshot(tmp_path):
    from src.browser.tabs import (load_saved_tabs,
                                  open_startup_and_saved_tabs,
                                  save_tabs, snapshot_tabs)
    d = str(tmp_path)
    save_tabs(d, ["https://one.example/", "https://two.example/"])

    class Page:
        def __init__(self, url="about:blank"):
            self.url = url

        def goto(self, url, **kw):
            if "two" in url:
                raise TimeoutError("restore goto timed out")
            self.url = url

    class Ctx:
        def __init__(self):
            self.pages = [Page()]

        def new_page(self):
            page = Page()
            self.pages.append(page)
            return page

    ctx = Ctx()
    open_startup_and_saved_tabs(ctx, ctx.pages[0], [],
                                user_data_dir=d)
    # Close snapshot sees only /one open; /two must not be lost.
    assert snapshot_tabs(ctx, d) is True
    assert load_saved_tabs(d) == ["https://one.example/",
                                  "https://two.example/"]


def test_m3_l11_tab_caps_and_http_only(tmp_path):
    from src.browser.tabs import (MAX_TABS, collect_tab_urls,
                                  normalize_startup_urls)
    urls = ["https://x.example/%d" % i for i in range(40)]
    assert len(normalize_startup_urls(urls)) == MAX_TABS

    class P:
        def __init__(self, url):
            self.url = url

    pages = [P("file:///etc/passwd"), P("chrome://settings"),
             P("https://ok.example/"), P("about:blank")]
    assert collect_tab_urls(pages) == ["https://ok.example/"]


# ---------------------------------------------------------------- health M6-M8

def test_m6_unknown_detection_scores_zero():
    from src.health.checker import HealthChecker
    score = HealthChecker._compute_score(
        {"total": 10, "passed": 10}, {"status": "ok"},
        {"creepjs": {"status": "ok", "verdict": "unknown"},
         "pixelscan": {"status": "ok", "verdict": "unknown"}})
    assert score == 70.0  # 60 consistency + 10 network + 0 detection


def test_m7_detector_chrome_not_suspicious():
    from src.health.detectors import parse_creepjs, parse_pixelscan
    assert parse_creepjs(
        "We check for lies and mismatch. Trust score 99%"
    )["verdict"] == "clean"
    assert parse_pixelscan(
        "Proxy and VPN checks. Your score: 95")["verdict"] == "unknown"
    assert parse_pixelscan(
        "Consistency score: 98")["verdict"] == "clean"
    assert parse_creepjs("3 lies")["verdict"] == "suspicious"
    assert parse_pixelscan("proxy detected")["verdict"] == "suspicious"
    assert parse_pixelscan("Risk score: 95")["verdict"] == "suspicious"


def test_m8_probe_zone_webrtc_and_never_raises():
    from src.health.probe import assess_probe, parse_webrtc_candidates
    verdict = assess_probe(
        {"timezone": "Africa/Algiers",
         "webrtc": {"candidates": [], "gathering_complete": False,
                    "error": "ice gathering timed out"}},
        {"timezone": "Europe/Berlin"})
    by = {i["check"]: i["status"] for i in verdict["items"]}
    assert by["timezone"] == "fail"  # same offset in winter only
    assert by["webrtc"] == "warn"    # unverified, not "blocked ok"
    assert by["language"] == "warn"  # missing != omitted/ok
    # Malformed readback must not raise.
    assess_probe({"screen": [1920], "cores": "x"},
                 {"hardware_concurrency": "y", "screen": "z"})
    assess_probe(None, None)
    relay = ("candidate:1 1 udp 1 203.0.113.5 9 typ relay "
             "raddr 10.0.0.1 rport 9")
    summary = parse_webrtc_candidates([relay])
    assert summary["relay_ips"] == ["203.0.113.5"]
    # srflx differing from known proxy exit is a leak (fail).
    srflx = "candidate:2 1 udp 1 198.51.100.7 9 typ srflx"
    verdict = assess_probe(
        {"webrtc": {"candidates": [srflx]}},
        {"proxy": {"host": "h", "exit_ip": "203.0.113.9"}})
    by = {i["check"]: i["status"] for i in verdict["items"]}
    assert by["webrtc"] == "fail"


def test_m14_wire_checks_budgeted(monkeypatch):
    from src.health.checker import HealthChecker
    monkeypatch.setattr(
        HealthChecker, "_run_wire_checks",
        staticmethod(lambda persona: time.sleep(2) or []))
    started = time.time()
    out = HealthChecker._run_wire_checks_budgeted({}, budget_s=0.2)
    assert time.time() - started < 1.5
    assert out[0]["passed"] is False
    assert "timed out" in out[0]["detail"]


# ---------------------------------------------------------------- extensions M5/L8

def _add_ext(tmp_path, monkeypatch, name="Ext"):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.extensions.manager import add_extension
    pkg = tmp_path / "ext.zip"
    with zipfile.ZipFile(pkg, "w") as zf:
        zf.writestr("manifest.json", json.dumps(
            {"name": name, "version": "1", "manifest_version": 3}))
    return add_extension("prof", str(pkg))


def test_m5_enabled_extension_missing_manifest_surfaced(
        tmp_path, monkeypatch):
    item = _add_ext(tmp_path, monkeypatch)
    from src.extensions import manager as ext
    dirs, errors = ext.enabled_extension_resolution(
        "prof", engine="patchright")
    assert len(dirs) == 1 and errors == []
    os.remove(os.path.join(dirs[0], "manifest.json"))
    dirs, errors = ext.enabled_extension_resolution(
        "prof", engine="patchright")
    assert dirs == []
    assert errors and "manifest.json missing" in errors[0]["reason"]
    health = ext.apply_extension_health(
        {"status": "ok", "errors": []},
        {"_extension_errors": errors})
    assert health["status"] == "drift"
    assert any("not loaded" in e for e in health["errors"])
    assert item["name"] == "Ext"


def test_l8_extension_profile_name_confined(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.extensions.manager import list_extensions
    with pytest.raises(ValueError):
        list_extensions("../escape")


# ---------------------------------------------------------------- drive H2/H3/M13

class _FakePage:
    def __init__(self, url="about:blank"):
        self.url = url
        self.closed = False
        self.context = None

    def is_closed(self):
        return self.closed

    def title(self):
        return "Fake"

    def close(self):
        self.closed = True


class _FakeContext:
    def __init__(self, page):
        self.pages = [page]

    def on(self, *a):
        pass


def _drive_session():
    from src.drive import DriveSession
    page = _FakePage()
    ctx = _FakeContext(page)
    page.context = ctx

    class Launched:
        pass

    launched = Launched()
    launched.page = page
    launched.browser = ctx
    launched.closed = False
    launched.close = lambda: setattr(launched, "closed", True)
    session = DriveSession({"name": "p"}, lambda persona: launched)
    session.start(timeout=5)
    return session, page, ctx, launched


def test_h2_drive_dead_browser_detected_and_closed():
    session, page, ctx, launched = _drive_session()
    assert session.execute({"action": "tabs"})["ok"]
    # X-close simulation: context loses all pages.
    page.closed = True
    ctx.pages = []
    assert _wait_for(lambda: not session.active)
    status = session.status()
    assert status["closed"] is True
    assert status["browser_dead"] is True
    assert status["close_reason"]
    assert launched.closed is True
    from src.drive import DriveError
    with pytest.raises(DriveError):
        session.execute({"action": "tabs"})


def test_h3_abandoned_close_stays_active_until_teardown_done():
    from src.drive import DriveError, DriveRegistry, DriveSession
    release = threading.Event()
    close_started = threading.Event()
    close_release = threading.Event()

    class Launched:
        page = None

        def close(self):
            close_started.set()
            close_release.wait(timeout=5)

    def slow_launch(persona):
        release.wait(timeout=5)
        return Launched()

    registry = DriveRegistry()
    session = DriveSession({"name": "slow"}, slow_launch)
    registry._sessions["slow"] = session
    with pytest.raises(DriveError):
        session.start(timeout=0.2)
    release.set()
    assert close_started.wait(timeout=5)
    # During teardown: still active, not yet closed, reopen blocked.
    assert session.active is True
    assert session.status()["closed"] is False
    assert session.status()["close_pending"] is True
    with pytest.raises(DriveError):
        registry.open({"name": "slow"}, slow_launch)
    close_release.set()
    assert _wait_for(lambda: not session.active)
    assert session.status()["closed"] is True


def test_m13_drive_tab_close_bounds_and_eval_cap():
    session, page, ctx, launched = _drive_session()
    try:
        ctx.pages.append(_FakePage("https://x.example/"))
        result = session.execute({"action": "tab_close", "index": 9})
        assert result["ok"] is False
        assert "out of range" in result["error"]
        result = session.execute(
            {"action": "eval", "script": "x" * 100001})
        assert result["ok"] is False
    finally:
        session.close()


# ---------------------------------------------------------------- sync H1/H4/M2/L9

class _SyncPage:
    def __init__(self):
        self.url = "https://example.test/"
        self.closed = False
        self.evaluates = 0
        self.handlers = {}
        self.main_frame = object()
        self.context = None
        self.calls = []
        outer = self

        class Mouse:
            def move(self, x, y):
                outer.calls.append(("move", x, y))

            def down(self, button="left"):
                outer.calls.append(("down",))

            def up(self, button="left"):
                outer.calls.append(("up",))

            def wheel(self, dx, dy):
                outer.calls.append(("wheel", dx, dy))

            def dblclick(self, x, y):
                outer.calls.append(("dblclick",))

        class Keyboard:
            def type(self, text):
                outer.calls.append(("type", text))

            def press(self, key):
                outer.calls.append(("press", key))

        self.mouse = Mouse()
        self.keyboard = Keyboard()

    def is_closed(self):
        return self.closed

    def evaluate(self, script):
        self.evaluates += 1
        # Lane D: simulate the capture flag (hash value set by
        # injection, read back by the flag query).
        import re as _re
        match = _re.search(r"FLAGVAL = '([0-9a-f]+)'", script or "")
        if match:
            self._sync_flag = match.group(1)
            return None
        if "__adsb_sync_on" in (script or ""):
            return getattr(self, "_sync_flag", None)
        return True

    def on(self, event, fn):
        self.handlers.setdefault(event, []).append(fn)

    def goto(self, url, **kw):
        self.url = url
        self.calls.append(("goto", url))

    def locator(self, sel):
        class Loc:
            first = None

            def bounding_box(self, timeout=None):
                return {"x": 0, "y": 0, "width": 10, "height": 10}
        loc = Loc()
        loc.first = loc
        return loc


class _SyncContext:
    def __init__(self, page):
        self.pages = [page]
        self.binding = None
        page.context = self

    def expose_binding(self, name, fn):
        self.binding = fn

    def add_init_script(self, script):
        pass

    def on(self, event, fn):
        pass


class _SyncLaunched:
    def __init__(self):
        self.page = _SyncPage()
        self.browser = _SyncContext(self.page)
        self.closed = False

    def close(self):
        self.closed = True
        return True


def _patchright_mgr(launch):
    from src.sync.manager import SyncManager
    personas = {
        "master": {"name": "master", "engine": "chromium"},
        "fol": {"name": "fol", "engine": "patchright"},
    }
    return SyncManager(persona_getter=lambda n: personas[n],
                       launchers={"patchright": launch})


def test_h1_capture_reinjected_and_status_honest():
    launched = {}

    def launch(persona, headless=True):
        launched[persona["name"]] = _SyncLaunched()
        return launched[persona["name"]]

    mgr = _patchright_mgr(launch)  # chromium alias accepted (L9)
    sid = mgr.create("master", ["fol"])
    try:
        assert _wait_for(
            lambda: mgr.status(sid)["capture_state"] == "ready")
        master_page = launched["master"].page
        before = master_page.evaluates
        # Simulate navigation: framenavigated handler re-injects,
        # and the pump re-verifies periodically.
        frame = types.SimpleNamespace(
            page=master_page, url="https://example.test/two")
        master_page.main_frame = frame
        for handler in master_page.handlers.get("framenavigated", []):
            handler(frame)
        assert master_page.evaluates > before
        assert _wait_for(
            lambda: master_page.evaluates > before + 1, timeout=2)
    finally:
        final = mgr.stop(sid)
    assert final["alive"] is False
    assert final["exit_unconfirmed"] is False  # M1 healthy stop


def test_h4_patchright_dead_master_session_ends_and_frees():
    launched = []

    def launch(persona, headless=True):
        if persona["name"] == "master":
            raise RuntimeError("bad master persona")
        launched.append(persona["name"])
        return _SyncLaunched()

    mgr = _patchright_mgr(launch)
    sid = mgr.create("master", ["fol"])
    assert _wait_for(
        lambda: not mgr._sessions[sid]._any_alive())
    status = mgr.status(sid)
    assert status["master_ready"] is False
    assert status["followers"]["fol"]["state"] == "failed"
    assert launched == []  # follower never launched
    # M2: profiles are free again without a manual stop.
    sid2 = mgr.create("master", ["fol"])
    assert _wait_for(
        lambda: not mgr._sessions[sid2]._any_alive())


def test_h4_camoufox_dead_master_no_follower_launch(monkeypatch):
    fake_pw = types.ModuleType("playwright.sync_api")

    class FakePW:
        def __enter__(self):
            return object()

        def __exit__(self, *a):
            return False

    fake_pw.sync_playwright = lambda: FakePW()
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_pw)
    from src.sync.manager import SyncManager
    personas = {"m": {"name": "m", "engine": "firefox"},
                "f": {"name": "f", "engine": "camoufox"}}
    launched = []

    def launch_on(pw, persona, headless=True):
        launched.append(persona["name"])
        raise RuntimeError("master launch boom")

    mgr = SyncManager(persona_getter=lambda n: personas[n],
                      launchers={"camoufox_on": launch_on})
    sid = mgr.create("m", ["f"])
    assert _wait_for(lambda: not mgr._sessions[sid]._any_alive())
    assert launched == ["m"]  # follower never opened
    assert mgr.status(sid)["followers"]["f"]["state"] == "failed"


def test_l9_unknown_key_and_zero_wheel_not_failures():
    launched = {}

    def launch(persona, headless=True):
        launched[persona["name"]] = _SyncLaunched()
        return launched[persona["name"]]

    mgr = _patchright_mgr(launch)
    sid = mgr.create("master", ["fol"])
    try:
        assert _wait_for(
            lambda: mgr.status(sid)["followers"]["fol"]["state"]
            == "ready")
        # Wait on the attribute, THEN capture: capturing first freezes
        # the local at None if expose_binding has not run yet, and the
        # wait can never succeed (lane10 F1 flake; cf. test_improve_c).
        assert _wait_for(
            lambda: launched["master"].browser.binding is not None)
        binding = launched["master"].browser.binding
        # Lane D: binding events must carry the session nonce.
        nonce = mgr._sessions[sid]._binding_nonce
        for _ in range(6):
            binding(None, json.dumps(
                {"t": "key", "key": "F5", "text": "", "mods": [],
                 "n": nonce}))
            binding(None, json.dumps(
                {"t": "wheel", "x": 1, "y": 1, "dx": 0, "dy": 0,
                 "n": nonce}))
        time.sleep(0.6)
        fol = mgr.status(sid)["followers"]["fol"]
        assert fol["state"] == "ready"  # not degraded
        assert fol["mirrored"] == 0
    finally:
        mgr.stop(sid)


def test_l9_sync_drive_stale_command_not_executed():
    from src.sync.manager import SyncManager, _SyncSession
    mgr = SyncManager(persona_getter=lambda n: {"name": n})
    session = _SyncSession(mgr, "abc123", "m", ["f"])
    ran = []
    session._drive.put((lambda s: ran.append(1),
                        threading.Event(), {},
                        time.monotonic() - 1))
    session._drain_drive()
    assert ran == []


# ---------------------------------------------------------------- close M16 / locks L1-L7

def test_m16_close_page_failure_does_not_wedge():
    from src.browser.launcher import SharedBrowser
    from src.engines.patchright_engine import LaunchedPatchrightProfile

    class BadPage:
        def close(self):
            raise RuntimeError("page close boom")

    class Ctx:
        pages = []

        def close(self):
            pass

    class PW:
        def stop(self):
            pass

    launched = LaunchedPatchrightProfile(PW(), Ctx(), BadPage())
    assert launched.close() is True
    assert launched.close() is True
    shared = SharedBrowser(Ctx(), BadPage())
    assert shared.close() is True


def test_l1_stale_locks_parentlock_and_exact_match(tmp_path):
    from src.browser.launcher import _clear_stale_locks
    for name in ("parent.lock", ".parentlock"):
        (tmp_path / name).write_text("x")
    _clear_stale_locks(str(tmp_path))
    assert not (tmp_path / "parent.lock").exists()
    assert not (tmp_path / ".parentlock").exists()


def test_l2_policies_merged_not_clobbered(tmp_path):
    from src.browser.launcher import _fix_broken_search_engine
    dist = tmp_path / "distribution"
    dist.mkdir()
    (dist / "policies.json").write_text(json.dumps(
        {"policies": {"DisableTelemetry": True}}))
    _fix_broken_search_engine(str(tmp_path))
    data = json.loads((dist / "policies.json").read_text())
    assert data["policies"]["DisableTelemetry"] is True
    assert data["policies"]["SearchEngines"]["Default"] == "Google"
    # Second run is a no-op (search.json not churned).
    (tmp_path / "search.json.mozlz4").write_text("x")
    _fix_broken_search_engine(str(tmp_path))
    assert (tmp_path / "search.json.mozlz4").exists()


def test_l3_proxy_ipv6_and_password_without_user():
    from src.browser.launcher import _build_proxy_kwargs
    from src.engines.patchright_engine import _playwright_proxy
    out = _build_proxy_kwargs(
        {"type": "http", "host": "::1", "port": 8080})
    assert out["proxy"]["server"] == "http://[::1]:8080"
    out = _playwright_proxy(
        {"type": "socks5", "host": "2001:db8::1", "port": 1080})
    assert out["server"] == "socks5://[2001:db8::1]:1080"
    with pytest.raises(ValueError):
        _build_proxy_kwargs({"host": "h", "port": 1, "password": "x"})
    with pytest.raises(ValueError):
        _playwright_proxy({"host": "h", "port": 1, "password": "x"})


def test_l5_webrtc_pref_corrupt_quarantined(tmp_path):
    from src.engines.patchright_engine import _apply_webrtc_pref
    default = tmp_path / "Default"
    default.mkdir()
    (default / "Preferences").write_text("{corrupt")
    _apply_webrtc_pref(str(tmp_path), "disable_non_proxied_udp")
    prefs = json.loads((default / "Preferences").read_text())
    assert prefs["webrtc"]["ip_handling_policy"] == \
        "disable_non_proxied_udp"
    assert list(default.glob("Preferences.corrupt-*"))


def test_l11_challenge_title_exact():
    from src.browser.challenge import detect
    assert detect("https://x/", "Just a moment...", []) == "cloudflare"
    assert detect("https://x/", "Just a moment please", []) is None
