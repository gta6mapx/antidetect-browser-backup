#!/usr/bin/env python3
"""Lane G tests: agent security guards, challenge field, new MCP/v1
tools, fingerprint probe, geo cross-check, snapshot refs/diff.

Runnable: .venv/bin/python -m pytest tests/test_lane_g.py
"""

import asyncio
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401

import pytest

from src.agent_guard import GuardError, check_upload_files, check_url
from src.browser.challenge import detect as detect_challenge
from src.drive import DriveSession
from src.health.probe import assess_probe, parse_webrtc_candidates
from src.proxy.geo_check import assess_geo, check_profile_geo, \
    launch_geo_gate

ROOT = os.path.join(os.path.dirname(__file__), "..")


# ---------------------------------------------------------------------------
# 1. URL scheme guard
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("url,expected", [
    ("https://example.com/x", "https://example.com/x"),
    ("http://example.com", "http://example.com"),
    ("example.com/x", "https://example.com/x"),
    ("about:blank", "about:blank"),
])
def test_check_url_allows(url, expected):
    assert check_url(url) == expected


@pytest.mark.parametrize("url", [
    "file:///etc/passwd", "file://C:/Users/x/.ssh/id_rsa",
    "about:config", "about:logins", "javascript:alert(1)",
    "data:text/html,hi", "chrome://settings", "view-source:https://x",
    "%66ile:///etc/passwd", "java%73cript:alert(1)",
    "localhost:8080/x", "http://127.0.0.1:8765/",  # D3 private
    "https://exa mple.com", "", "  ", None,
])
def test_check_url_refuses(url):
    with pytest.raises(GuardError):
        check_url(url)


def test_check_url_operator_widening(monkeypatch):
    monkeypatch.setenv("ANTIDETECT_AGENT_ALLOW_SCHEMES",
                       "chrome-extension")
    assert check_url("chrome-extension://abc/page.html").startswith(
        "chrome-extension://")
    with pytest.raises(GuardError):
        check_url("file:///etc/passwd")


# ---------------------------------------------------------------------------
# 1b. Upload allowlist
# ---------------------------------------------------------------------------

@pytest.fixture()
def upload_env(tmp_path, monkeypatch):
    allowed = tmp_path / "Pictures"
    allowed.mkdir()
    monkeypatch.setenv("ANTIDETECT_UPLOAD_DIRS", str(allowed))
    monkeypatch.delenv("ANTIDETECT_UPLOAD_EXTENSIONS", raising=False)
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path / "home"))
    return allowed


def test_upload_allowlist_ok(upload_env):
    pic = upload_env / "a.png"
    pic.write_bytes(b"png")
    assert check_upload_files([str(pic)]) == [os.path.realpath(str(pic))]


def test_upload_refuses_outside_and_bad_ext(upload_env, tmp_path):
    outside = tmp_path / "b.png"
    outside.write_bytes(b"x")
    with pytest.raises(GuardError, match="outside the upload"):
        check_upload_files([str(outside)])
    doc = upload_env / "notes.txt"
    doc.write_text("x")
    with pytest.raises(GuardError, match="not an allowed file type"):
        check_upload_files([str(doc)])


def test_upload_refuses_hidden_secret_and_data_home(upload_env, tmp_path):
    hidden = upload_env / ".hidden.png"
    hidden.write_bytes(b"x")
    with pytest.raises(GuardError, match="hidden"):
        check_upload_files([str(hidden)])
    key = upload_env / "id_rsa.png"
    key.write_bytes(b"x")
    with pytest.raises(GuardError, match="key or secret"):
        check_upload_files([str(key)])
    # Data home inside an allowed dir is still always refused.
    home = tmp_path / "home"
    home.mkdir()
    secret = home / "cookie.png"
    secret.write_bytes(b"x")
    os.environ["ANTIDETECT_UPLOAD_DIRS"] = str(tmp_path)
    with pytest.raises(GuardError, match="data home"):
        check_upload_files([str(secret)])


def test_upload_refuses_symlink_escape(upload_env, tmp_path):
    outside = tmp_path / "real.png"
    outside.write_bytes(b"x")
    link = upload_env / "link.png"
    link.symlink_to(outside)
    with pytest.raises(GuardError, match="outside the upload"):
        check_upload_files([str(link)])


# ---------------------------------------------------------------------------
# 2. Challenge detection
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("url,title,frames,kind", [
    ("https://x/", "Just a moment...", [], "cloudflare"),
    ("https://x/?__cf_chl=1", "hi", [], "cloudflare"),
    ("https://x/", "hi", ["https://challenges.cloudflare.com/turnstile"],
     "turnstile"),
    ("https://x/", "hi",
     ["https://www.google.com/recaptcha/api2/anchor?k=1"], "recaptcha"),
    ("https://x/", "hi",
     ["https://www.google.com/recaptcha/api2/anchor?size=invisible"],
     None),
    ("https://x/", "hi",
     ["https://newassets.hcaptcha.com/captcha/v1/frame=checkbox"],
     "hcaptcha"),
    ("https://x/", "hi",
     ["https://newassets.hcaptcha.com/frame=checkbox-invisible"], None),
    ("https://x/", "Welcome", ["https://example.com/frame"], None),
    ("https://x/", "hi", ["https://geo.captcha-delivery.com/captcha"],
     "datadome"),
    ("https://x/", "hi", ["https://client-api.arkoselabs.com/fc/gt2/"],
     "arkose"),
])
def test_challenge_detect(url, title, frames, kind):
    assert detect_challenge(url, title, frames) == kind


# ---------------------------------------------------------------------------
# Drive fakes for new actions / refs / diff / logs / storage / probe
# ---------------------------------------------------------------------------

class _Keyboard:
    def __init__(self, page):
        self.page = page

    def press(self, key):
        self.page.calls.append(("press", key))

    def type(self, text, delay=None):
        self.page.calls.append(("keyboard_type", text, delay))


class _Mouse:
    def __init__(self, page):
        self.page = page

    def click(self, x, y):
        self.page.calls.append(("click_at", x, y))

    def wheel(self, dx, dy):
        self.page.calls.append(("wheel", dx, dy))


class _Locator:
    def __init__(self, page, selector):
        self.page, self.selector = page, selector
        self.first = self

    def drag_to(self, target, timeout=None):
        self.page.calls.append(("drag", self.selector, target.selector))

    def set_input_files(self, files, timeout=None):
        self.page.calls.append(("upload", self.selector, list(files)))

    def hover(self, timeout=None):
        self.page.calls.append(("hover", self.selector))

    def wait_for(self, state=None, timeout=None):
        pass

    def scroll_into_view_if_needed(self, timeout=None):
        pass


class _Frame:
    def __init__(self, url):
        self.url = url


_PROBE_OK = {
    "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) "
          "Gecko/20100101 Firefox/128.0",
    "platform": "Win32", "webdriver": False, "language": "de-DE",
    "languages": ["de-DE"], "cores": 8, "touch": 0,
    "timezone": "Europe/Berlin", "screen": [1920, 1080],
    "webgl": {"vendor": "Google", "renderer": "ANGLE (NVIDIA Direct3D11)"},
    "webrtc": {"candidates": [], "error": None},
}

_PERSONA = {"name": "p1", "os": "windows", "engine": "camoufox",
            "timezone": "Europe/Berlin", "locale": "de-DE",
            "touch_points": 0, "hardware_concurrency": 8,
            "screen": {"width": 1920, "height": 1080},
            "user_agent": _PROBE_OK["ua"], "humanize": False}


class _Page:
    def __init__(self):
        self.url = "about:blank"
        self.calls = []
        self.keyboard = _Keyboard(self)
        self.mouse = _Mouse(self)
        self.frames = []
        self.handlers = {}
        self._title = "Fake"
        self.storage = {"local": {"k1": "v1"}, "session": {}}
        self.elements = [
            {"tag": "button", "role": "", "name": "Go", "id": "go",
             "type": "", "selector": "#go"},
            {"tag": "input", "role": "", "name": "Name", "id": "name",
             "type": "text", "selector": "#name"},
        ]
        self.context = _Context(self)

    def on(self, event, handler):
        self.handlers.setdefault(event, []).append(handler)

    def emit(self, event, arg):
        for handler in self.handlers.get(event, []):
            handler(arg)

    def goto(self, url, wait_until=None, timeout=None):
        self.calls.append(("goto", url))
        self.url = url

    def reload(self, wait_until=None, timeout=None):
        self.calls.append(("reload",))

    def title(self):
        return self._title

    def click(self, selector, timeout=None):
        self.calls.append(("click", selector))

    def fill(self, selector, text, timeout=None):
        if selector == "#missing":
            raise RuntimeError("not found")
        self.calls.append(("fill", selector, text))

    def locator(self, selector):
        return _Locator(self, selector)

    def evaluate(self, script, arg=None):
        if "RTCPeerConnection" in script:
            return dict(_PROBE_OK)
        if "sessionStorage" in script and "Object.entries" in script:
            store = self.storage[arg["kind"]]
            if arg.get("clear"):
                store.clear()
            for k, v in arg["items"].items():
                if v is None:
                    store.pop(k, None)
                else:
                    store[k] = str(v)
            return len(arg["items"])
        if "sessionStorage" in script:
            return dict(self.storage[arg])
        if "querySelectorAll" in script:
            return [dict(e) for e in self.elements]
        return {"ok": True}

    def inner_text(self, selector):
        return "hello"

    def screenshot(self, full_page=False):
        return b"png"


class _Context:
    def __init__(self, page):
        self.pages = [page]
        self._page = page

    def new_page(self):
        probe = _Page()
        probe.context = self
        self.pages.append(probe)
        return probe


class _Launched:
    def __init__(self, page):
        self.page = page
        self.browser = page.context

    def close(self):
        pass


def _session(page=None, persona=None):
    page = page or _Page()
    session = DriveSession(dict(persona or _PERSONA),
                           lambda p: _Launched(page)).start()
    return session, page


def test_drive_guards_and_challenge_field():
    session, page = _session()
    try:
        r = session.execute({"action": "goto", "url": "file:///etc/passwd"})
        assert r["ok"] is False and "not allowed" in r["error"]
        assert ("goto", "file:///etc/passwd") not in page.calls
        page._title = "Just a moment..."
        r = session.execute({"action": "goto", "url": "https://x.test/"})
        assert r["ok"] and r["challenge"] == "cloudflare"
        assert "drive_request_human" in r["challenge_hint"]
        page._title = "Welcome"
        r = session.execute({"action": "content"})
        assert r["ok"] and r["challenge"] is None
        r = session.execute({"action": "upload", "selector": "#f",
                             "files": [os.path.expanduser("~/.ssh/id_rsa")]})
        assert r["ok"] is False
    finally:
        session.close()


def test_drive_new_actions():
    session, page = _session()
    try:
        assert session.execute({"action": "reload"})["ok"]
        assert session.execute({"action": "drag", "selector": "#a",
                                "target": "#b"})["ok"]
        assert session.execute({"action": "keyboard_type",
                                "text": "hi"})["ok"]
        assert session.execute({"action": "click_at",
                                "x": 10, "y": 20})["ok"]
        r = session.execute({"action": "fill_form", "fields": [
            {"selector": "#name", "text": "Ada"},
            {"selector": "#missing", "text": "x"}]})
        assert r["ok"] and r["filled"] == 1 and r["errors"]
        r = session.execute({"action": "fill_form",
                             "fields": {"#name": "Bo"}})
        assert r["ok"] and r["filled"] == 1
        r = session.execute({"action": "get_storage"})
        assert r["items"] == {"k1": "v1"}
        r = session.execute({"action": "set_storage",
                             "items": {"k2": "v2", "k1": None}})
        assert r["ok"] and r["count"] == 2
        r = session.execute({"action": "get_storage"})
        assert r["items"] == {"k2": "v2"}
        assert ("drag", "#a", "#b") in page.calls
        assert ("click_at", 10.0, 20.0) in page.calls
    finally:
        session.close()


def test_drive_console_network_logs_query_stripped():
    session, page = _session()

    class Msg:
        type, text = "error", "boom"

    class Req:
        method, resource_type = "GET", "fetch"
        url = "https://api.test/data?token=secret123"

    class Resp:
        url, status, request = Req.url, 200, Req()

    try:
        page.emit("console", Msg())
        page.emit("response", Resp())
        r = session.execute({"action": "console_logs"})
        assert r["entries"][0]["text"] == "boom" and r["total"] == 1
        r = session.execute({"action": "network_log"})
        assert r["entries"][0]["url"] == "https://api.test/data"
        assert "secret123" not in str(r)
    finally:
        session.close()


def test_drive_snapshot_refs_and_changes_diff():
    session, page = _session()
    try:
        r = session.execute({"action": "snapshot"})
        assert [e["ref"] for e in r["elements"]] == ["e1", "e2"]
        assert session.execute({"action": "click",
                                "selector": "e1"})["ok"]
        assert ("click", "#go") in page.calls
        # changes diff: element appears after the click
        page.elements = page.elements + [
            {"tag": "button", "role": "", "name": "New", "id": "new",
             "type": "", "selector": "#new"}]
        # before-snapshot is taken inside dispatch; simulate by
        # removing then re-adding via a goto that mutates elements
        orig_goto = page.goto

        def goto(url, wait_until=None, timeout=None):
            orig_goto(url, wait_until=wait_until, timeout=timeout)
            page.elements = page.elements + [
                {"tag": "a", "role": "", "name": "Later", "id": "later",
                 "type": "", "selector": "#later"}]
        page.goto = goto
        r = session.execute({"action": "goto", "url": "https://x.test/",
                             "changes": True})
        assert r["ok"]
        assert [e["selector"] for e in r["changes"]["added"]] == ["#later"]
        assert r["changes"]["removed"] == []
    finally:
        session.close()


def test_drive_check_fingerprint_action():
    session, page = _session()
    try:
        r = session.execute({"action": "check_fingerprint"})
        assert r["ok"] and r["status"] == "ok"
        assert r["probe_tab"] == "background-https"
        assert {i["check"] for i in r["items"]} >= {
            "webrtc", "touch", "timezone", "user_agent"}
    finally:
        session.close()


# ---------------------------------------------------------------------------
# 4. Probe assessment
# ---------------------------------------------------------------------------

def test_probe_assess_failures():
    probe = dict(_PROBE_OK, touch=10, timezone="America/New_York",
                 webdriver=True)
    verdict = assess_probe(probe, _PERSONA)
    assert verdict["status"] == "fail"
    by_check = {i["check"]: i["status"] for i in verdict["items"]}
    assert by_check["touch"] == "fail"
    assert by_check["timezone"] == "fail"
    assert by_check["webdriver"] == "fail"


def test_probe_webrtc_leak():
    host = ("candidate:1 1 udp 2122260223 192.168.1.50 54321 "
            "typ host generation 0")
    srflx = ("candidate:2 1 udp 1686052607 203.0.113.9 54322 "
             "typ srflx raddr 192.168.1.50 rport 54321")
    summary = parse_webrtc_candidates([host, srflx])
    assert summary["host_ips"] == ["192.168.1.50"]
    assert summary["srflx_ips"] == ["203.0.113.9"]
    probe = dict(_PROBE_OK, webrtc={"candidates": [host]})
    verdict = assess_probe(probe, _PERSONA)
    assert verdict["status"] == "fail"
    # srflx + proxy = warn (verify against proxy exit)
    persona = dict(_PERSONA, proxy={"host": "1.2.3.4", "port": 1080})
    probe = dict(_PROBE_OK, webrtc={"candidates": [srflx]})
    verdict = assess_probe(probe, persona)
    webrtc_item = [i for i in verdict["items"]
                   if i["check"] == "webrtc"][0]
    assert webrtc_item["status"] == "warn"
    # mDNS host candidate is not a leak
    mdns = ("candidate:1 1 udp 2122260223 abc123.local 54321 typ host")
    assert parse_webrtc_candidates([mdns])["host_ips"] == []


# ---------------------------------------------------------------------------
# 5. Geo cross-check + launch gate
# ---------------------------------------------------------------------------

def test_geo_assess():
    persona = {"timezone": "Europe/Berlin", "locale": "de-DE"}
    ok = assess_geo(persona, "203.0.113.1",
                    {"country_code": "DE", "timezone": "Europe/Berlin"})
    assert ok["status"] == "ok"
    bad = assess_geo(persona, "203.0.113.1",
                     {"country_code": "US",
                      "timezone": "America/New_York"})
    assert bad["status"] == "fail" and bad["warnings"]
    warn = assess_geo({"timezone": "Europe/Berlin", "locale": "en-US"},
                      "203.0.113.1", {"country_code": "DE"})
    assert warn["status"] == "warn"
    unknown = assess_geo(persona, "203.0.113.1", None)
    assert unknown["status"] == "warn"


def test_geo_check_profile_injected():
    persona = {"timezone": "Europe/Berlin", "locale": "de-DE",
               "proxy": {"type": "socks5", "host": "1.2.3.4",
                         "port": 1080, "username": "u",
                         "password": "secretpw"}}
    result = check_profile_geo(
        persona,
        proxy_checker=lambda p: {"ok": True, "exit_ip": "203.0.113.1",
                                 "latency_ms": 42, "error": None},
        geo_lookup=lambda ip: {"country_code": "DE", "city": "Berlin",
                               "timezone": "Europe/Berlin"})
    assert result["status"] == "ok" and result["country"] == "DE"
    assert "secretpw" not in str(result)
    assert check_profile_geo({})["status"] == "no_proxy"


def test_geo_launch_gate_opt_in(monkeypatch):
    persona = {"name": "p1", "timezone": "Europe/Berlin",
               "locale": "de-DE",
               "proxy": {"host": "1.2.3.4", "port": 1080}}
    failing = lambda p: {"status": "fail", "warnings": ["mismatch"]}
    monkeypatch.delenv("ANTIDETECT_GEO_REFUSE_LAUNCH", raising=False)
    allowed, result = launch_geo_gate(persona, checker=failing)
    assert allowed is True and result is None  # warn-only default
    monkeypatch.setenv("ANTIDETECT_GEO_REFUSE_LAUNCH", "1")
    allowed, result = launch_geo_gate(persona, checker=failing)
    assert allowed is False and result["status"] == "fail"
    import src.proxy.geo_check as geo_check
    geo_check._cache.clear()  # definite verdicts cache for 5 minutes
    # Phase 3 / B7: refuse mode refuses unverifiable proxies;
    # a verified soft warn still passes.
    allowed, _ = launch_geo_gate(
        persona, checker=lambda p: {"status": "warn", "warnings": []})
    assert allowed is False
    geo_check._cache.clear()
    allowed, _ = launch_geo_gate(
        persona, checker=lambda p: {"status": "warn",
                                    "verified": True, "warnings": []})
    assert allowed is True


# ---------------------------------------------------------------------------
# 3. v1 handlers (real managers in tmp home)
# ---------------------------------------------------------------------------

@pytest.fixture()
def v1_env(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.api import v1 as v1mod
    from src.profiles.manager import ProfileManager
    manager = ProfileManager()
    v1mod._stores.clear()
    v1mod.configure(v1mod.ApiContext(
        lambda: manager, profile_status=lambda n: "stopped"))
    return v1mod, manager


def _add_proxy(name):
    from src.proxy.manager import ProxyManager
    return ProxyManager().add(name, "proxy.test", 1080,
                              username="u", password="secretpw",
                              ptype="socks5")


def test_v1_bulk_create_and_order_refusal(v1_env):
    from fastapi import HTTPException
    v1mod, manager = v1_env
    _add_proxy("px1")
    with pytest.raises(HTTPException) as exc:
        v1mod.v1_create_profiles_bulk(v1mod.BulkCreateBody(
            pattern="fb-{n}", count=3, proxy_names=["px1"],
            proxy_mode="order"))
    assert exc.value.status_code == 400
    result = v1mod.v1_create_profiles_bulk(v1mod.BulkCreateBody(
        pattern="fb-{n}", count=2, proxy_names=["px1", "px1"],
        proxy_mode="order", client_tag="c1"))
    assert result["created"] == ["fb-1", "fb-2"]
    assert "secretpw" not in str(result)
    again = v1mod.v1_create_profiles_bulk(v1mod.BulkCreateBody(
        pattern="fb-{n}", count=2))
    assert again["created"] == [] and again["skipped"] == ["fb-1", "fb-2"]


def test_v1_clone_fresh_identity_no_session(v1_env):
    v1mod, manager = v1_env
    _add_proxy("px1")
    from src.proxy.manager import ProxyManager
    source = manager.create("src1", os="windows",
                            proxy=ProxyManager().get("px1"),
                            client_tag="c1", tags=["t1"])
    manager.update("src1", timezone="Europe/Berlin", locale="de-DE")
    with manager._connect() as conn:
        conn.execute(
            "UPDATE profiles SET cookie_json = ?, startup_urls = ? "
            "WHERE name = 'src1'",
            ('[{"name":"sid","value":"topsecret"}]',
             '["https://example.com/"]'))
    result = v1mod.v1_clone_profile(
        "src1", v1mod.CloneBody(new_name="clone1"))
    assert result["session_copied"] is False
    assert "topsecret" not in str(result)
    clone = manager.get("clone1")
    assert not clone.get("cookie_json")
    assert clone.get("startup_urls") == []
    assert not clone.get("proxy")  # not silently shared
    assert clone["canvas_seed"] != manager.get("src1")["canvas_seed"]
    assert clone["timezone"] == "Europe/Berlin"
    assert clone["tags"] == ["t1"]
    from src import paths
    assert os.path.exists(os.path.join(
        paths.profile_dir("clone1"), "fingerprint.json"))


def test_v1_set_proxies_pool_and_pairs(v1_env):
    v1mod, manager = v1_env
    _add_proxy("px1")
    _add_proxy("px2")
    manager.create("a1")
    manager.create("a2")
    result = v1mod.v1_set_proxies(v1mod.SetProxiesBody(
        profiles=["a1", "a2"], proxy_names=["px1", "px2"], mode="order"))
    assert result["errors"] == []
    assert manager.get("a1")["proxy"]["name"] == "px1"
    assert "secretpw" not in str(result)
    result = v1mod.v1_set_proxies(v1mod.SetProxiesBody(assignments=[
        {"profile": "a1", "proxy_name": ""},
        {"profile": "ghost", "proxy_name": "px1"}]))
    assert manager.get("a1").get("proxy") is None
    assert result["errors"][0]["profile"] == "ghost"


def test_v1_extensions_and_checks_shaped(v1_env, monkeypatch):
    v1mod, manager = v1_env
    manager.create("e1")
    from src import paths
    ext_dir = os.path.join(paths.profiles_dir(), "e1", "extensions")
    os.makedirs(ext_dir, exist_ok=True)
    with open(os.path.join(ext_dir, "manifest.json"), "w") as fh:
        fh.write('[{"name": "Blocker", "enabled": true, '
                 '"engine": "chromium", "version": "1.0", '
                 '"dir": "/secret/path"}]')
    result = v1mod.v1_list_extensions("e1")
    assert result["extensions"][0]["name"] == "Blocker"
    assert "/secret/path" not in str(result)

    _add_proxy("px1")
    from src.proxy.manager import ProxyManager
    monkeypatch.setattr(
        ProxyManager, "test_with_latency",
        lambda self, name: {"ok": True, "latency_ms": 10,
                            "exit_ip": "203.0.113.1", "error": None,
                            "detected_type": None})
    result = v1mod.v1_check_proxy("px1")
    assert result["ok"] and "secretpw" not in str(result)

    import src.proxy.geo_check as geo_check
    monkeypatch.setattr(geo_check, "check_profile_geo",
                        lambda persona: {"status": "ok",
                                         "country": "DE"})
    assert v1mod.v1_check_profile_ip("e1")["status"] == "ok"


def test_v1_check_fingerprint_requires_drive(v1_env):
    from fastapi import HTTPException
    v1mod, manager = v1_env
    manager.create("f1")
    with pytest.raises(HTTPException) as exc:
        v1mod.v1_check_fingerprint("f1")
    assert exc.value.status_code == 409
    persona = dict(manager.get("f1"), **{k: _PERSONA[k] for k in (
        "timezone", "locale", "touch_points", "hardware_concurrency",
        "screen", "user_agent")})
    page = _Page()
    v1mod.get_drive_registry().open(persona, lambda p: _Launched(page))
    try:
        result = v1mod.v1_check_fingerprint("f1")
        assert result["status"] in ("ok", "warn", "fail")
        assert result["items"]
    finally:
        v1mod.get_drive_registry().close("f1")


def test_v1_startup_urls_scheme_guard(v1_env):
    from fastapi import HTTPException
    v1mod, manager = v1_env
    manager.create("s1")
    with pytest.raises(HTTPException) as exc:
        v1mod.v1_edit_profile("s1", v1mod.ProfileEditBody(
            startup_urls=["file:///etc/passwd"]))
    assert exc.value.status_code == 400
    result = v1mod.v1_edit_profile("s1", v1mod.ProfileEditBody(
        startup_urls=["example.com"]))
    assert manager.get("s1")["startup_urls"] == ["https://example.com"]


def test_v1_get_profile_no_secrets(v1_env):
    v1mod, manager = v1_env
    _add_proxy("px1")
    from src.proxy.manager import ProxyManager
    manager.create("g1", proxy=ProxyManager().get("px1"))
    result = v1mod.v1_get_profile("g1")
    assert result["profile"]["name"] == "g1"
    assert "secretpw" not in str(result)


# ---------------------------------------------------------------------------
# Tool table / annotations / sync
# ---------------------------------------------------------------------------

def test_tool_table_and_annotations():
    from src.api.v1 import MCP_TOOL_TABLE
    assert len(MCP_TOOL_TABLE) == 54
    names = [r["name"] for r in MCP_TOOL_TABLE]
    assert len(set(names)) == 54
    from src.mcp_host import build_mcp_server
    server = build_mcp_server()
    tools = asyncio.run(server.list_tools())
    assert {t.name for t in tools} == set(names)
    by_name = {t.name: t for t in tools}
    assert by_name["delete_profile"].annotations.destructiveHint is True
    assert by_name["list_profiles"].annotations.readOnlyHint is True
    assert by_name["drive_goto"].annotations.openWorldHint is True
    for row in MCP_TOOL_TABLE:
        ann = by_name[row["name"]].annotations
        assert ann.readOnlyHint == bool(row.get("read_only")), row["name"]
        assert ann.destructiveHint == bool(row.get("destructive")), \
            row["name"]


def test_sync_mcp_surfaces():
    proc = subprocess.run(
        [sys.executable, "agent/sync_mcp.py"], cwd=ROOT,
        capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "54 tools" in proc.stdout


def test_v1_lane_g_scopes(tmp_path, monkeypatch):
    """Read-only key: extensions pass; active probes + writes 403."""
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from starlette.middleware.base import BaseHTTPMiddleware
    from src import api as api_pkg
    from src.api import v1 as v1mod
    from src.profiles.manager import ProfileManager

    manager = ProfileManager()
    manager.create("sc1")
    v1mod._stores.clear()
    api_pkg._bearer_store = None
    app = FastAPI()

    async def _fake_session(request, call_next):
        if not request.headers.get("authorization", "").lower().startswith(
                "bearer "):
            request.state.user = {"username": "admin", "role": "admin"}
        return await call_next(request)

    app.add_middleware(BaseHTTPMiddleware, dispatch=_fake_session)
    api_pkg.mount_api(app, lambda: manager,
                      profile_status=lambda n: "stopped")
    client = TestClient(app, raise_server_exceptions=False)
    raw, _ = v1mod.get_key_store().issue("reader", ["profiles:read"])
    headers = {"Authorization": "Bearer " + raw}
    assert client.get("/api/v1/profiles/sc1/extensions",
                      headers=headers).status_code == 200
    # ip/check is an ACTIVE probe (outbound via the proxy): write
    # scope, not read. A write key gets the honest no_proxy verdict.
    assert client.post("/api/v1/profiles/sc1/ip/check",
                       headers=headers).status_code == 403
    raw_w, _ = v1mod.get_key_store().issue("writer",
                                           ["profiles:write"])
    assert client.post(
        "/api/v1/profiles/sc1/ip/check",
        headers={"Authorization": "Bearer " + raw_w}
    ).json()["status"] == "no_proxy"
    assert client.post("/api/v1/profiles/bulk", headers=headers,
                       json={"pattern": "x-{n}", "count": 1}
                       ).status_code == 403
    assert client.post("/api/v1/profiles/sc1/clone", headers=headers,
                       json={"new_name": "sc2"}).status_code == 403
    assert client.post("/api/v1/profiles/set-proxies", headers=headers,
                       json={"profiles": ["sc1"], "proxy_names": []}
                       ).status_code == 403
    assert client.post("/api/v1/profiles/sc1/fingerprint/check",
                       headers=headers).status_code == 403
