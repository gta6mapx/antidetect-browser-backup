#!/usr/bin/env python3
"""Create/Edit Profile section deep-fix (Dec 13).

Husnain: the Overview/New-fingerprint block appeared duplicated
below every section, and every Create Profile section (General,
Proxy, Platform, Fingerprint, Advanced) must have correct logic,
AdsPower-style. Root cause was one extra </div> closing the create
form/wrap early. These tests pin: form structure (all panes inside
the form, Overview aside exactly once as the wrap's side column),
section inventory for both forms, advanced/custom-mode fields
persisting through create+edit, and launch application of the new
Advanced toggles (restore_tabs, hardware_acceleration).
"""
import os
import sys
from html.parser import HTMLParser

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import src._vendor  # noqa: F401
import pytest

STATIC = os.path.join(os.path.dirname(__file__), "..", "src", "gui", "static")


def _read(name):
    with open(os.path.join(STATIC, name), encoding="utf-8") as fh:
        return fh.read()


class _Tree(HTMLParser):
    VOID = {"input", "br", "img", "hr", "meta", "link", "source"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack = []
        self.nodes = []  # (attrs, ancestor ids/classes)

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        ancestors = [a.get("id") or a.get("class", "")
                     for _, a in self.stack]
        self.nodes.append((d, ancestors))
        if tag not in self.VOID:
            self.stack.append((tag, d))

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break


def _tree():
    t = _Tree()
    t.feed(_read("index.html"))
    return t


def test_create_panes_inside_form_overview_once():
    t = _tree()
    panes = [(d, anc) for d, anc in t.nodes if d.get("data-pane")]
    create = [(d, anc) for d, anc in panes
              if "view-new-profile" in anc]
    assert [d["data-pane"] for d, _ in create] == [
        "general", "proxy", "platform", "fingerprint", "advanced"]
    for d, anc in create:
        assert "form-new-page" in anc, d["data-pane"]
        assert "ps-new-wrap" in anc, d["data-pane"]
    asides = [(d, anc) for d, anc in t.nodes
              if "ps-new-side" in d.get("class", "")]
    assert len(asides) == 1
    assert "ps-new-wrap" in asides[0][1]
    assert "form-new-page" not in asides[0][1]
    html = _read("index.html")
    assert html.count('id="np-overview"') == 1
    assert html.count('id="np-new-fp"') == 1
    assert html.count('id="edit-overview"') == 1
    # No duplicate ids anywhere.
    ids = [d["id"] for d, _ in t.nodes if d.get("id")]
    assert len(ids) == len(set(ids))


SECTION_IDS = [
    # Advanced parity + custom-mode value inputs, both forms
    "np-ext", "np-sync-mode", "np-bsettings-mode", "np-humanize",
    "np-restore-tabs", "np-hw-accel", "np-rand-fp",
    "edit-ext-mode", "edit-sync-mode", "edit-bsettings-mode",
    "edit-restore-tabs", "edit-hw-accel",
    "np-lat", "np-lng", "edit-lat", "edit-lng",
    "np-display-locale", "edit-display-locale",
    "np-fonts", "edit-fonts",
    "np-px-test-saved", "edit-px-test-saved",
    "np-platform-list",
]


def test_section_inventory_and_wiring():
    html, js = _read("index.html"), _read("app.js")
    for cid in SECTION_IDS:
        assert f'id="{cid}"' in html, cid
    for needle in ("parseProxyText", "mergeCookiesInto",
                   "testSavedProxyUI", "renderPlatformChip",
                   "restore_tabs:", "hardware_acceleration:",
                   "display_locale:", "latitude:", "fonts:",
                   "tags: $(\"edit-multi-tags\")"):
        assert needle in js, needle
    # Dead pseudo-controls removed.
    assert "mediadevice-edit" not in html
    assert 'id="edit-regen"' not in html
    # No real proxy endpoint baked into placeholders.
    assert "45.90.49.12" not in html


@pytest.fixture()
def gui(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)
    from fastapi.testclient import TestClient
    client = TestClient(srv.create_app(), raise_server_exceptions=False)
    srv._user_store.create_user("boss", "pw-test-123", role="admin")
    r = client.post("/api/login",
                    json={"username": "boss", "password": "pw-test-123"})
    assert r.status_code == 200, r.text
    return srv, client


def test_advanced_and_custom_fields_persist_create_and_edit(gui):
    srv, client = gui
    r = client.post("/api/profiles", json={
        "name": "sections", "os": "windows", "engine": "patchright",
        "location_mode": "custom", "latitude": 52.52,
        "longitude": 13.405, "display_lang_mode": "custom",
        "display_locale": "de-DE", "fonts_mode": "custom",
        "fonts": ["Arial", "Verdana"], "humanize": True,
        "sync_mode": "custom", "bsettings_mode": "custom",
        "restore_tabs": False, "hardware_acceleration": False,
        "ext_mode": "none", "random_fingerprint": True,
    })
    assert r.status_code in (200, 201), r.text
    p = srv._profile_manager.get("sections")
    assert p["geolocation"] == {"latitude": 52.52, "longitude": 13.405}
    assert p["display_locale"] == "de-DE"
    assert p["fonts"] == ["Arial", "Verdana"]
    assert p["humanize"] is True
    assert p["restore_tabs"] is False
    assert p["hardware_acceleration"] is False
    assert p["ext_mode"] == "none"
    # Edit round-trip: detail exposes them, PUT changes them.
    r = client.get("/api/profiles/sections")
    assert r.status_code == 200, r.text
    fp = r.json()["profile"]["fingerprint"]
    assert fp["restore_tabs"] is False
    assert fp["display_locale"] == "de-DE"
    r = client.put("/api/profiles/sections", json={
        "restore_tabs": True, "hardware_acceleration": True,
        "latitude": 48.14, "longitude": 11.58,
        "fonts": ["Georgia"], "tags": ["vip", "eu"]})
    assert r.status_code == 200, r.text
    p = srv._profile_manager.get("sections")
    assert p["restore_tabs"] is True
    assert p["geolocation"]["latitude"] == 48.14
    assert p["fonts"] == ["Georgia"]
    assert set(p.get("tags") or []) == {"vip", "eu"}


def test_restore_tabs_and_hw_accel_applied():
    from src.browser.tabs import open_startup_and_saved_tabs
    import json
    import tempfile

    class Page:
        url = "about:blank"

        def goto(self, url, **kw):
            self.url = url

    class Ctx:
        def __init__(self):
            self.pages = [Page()]

        def new_page(self):
            pg = Page()
            self.pages.append(pg)
            return pg

    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "tabs.json"), "w") as fh:
            json.dump({"tabs": ["https://saved.example/"]}, fh)
        ctx = Ctx()
        open_startup_and_saved_tabs(
            ctx, ctx.pages[0], ["https://start.example/"],
            user_data_dir=d, restore_tabs=False)
        urls = [p.url for p in ctx.pages]
        assert "https://start.example/" in urls
        assert "https://saved.example/" not in urls
        ctx2 = Ctx()
        open_startup_and_saved_tabs(
            ctx2, ctx2.pages[0], ["https://start.example/"],
            user_data_dir=d, restore_tabs=True)
        assert "https://saved.example/" in [p.url for p in ctx2.pages]

    from src.engines.patchright_engine import build_context_kwargs
    persona = {"name": "x", "user_agent": "Mozilla/5.0 Chrome/150",
               "platform": "Win32", "hardware_acceleration": False}
    kwargs = build_context_kwargs(persona)
    assert "--disable-gpu" in kwargs.get("args", [])
    persona["hardware_acceleration"] = True
    kwargs = build_context_kwargs(persona)
    assert "--disable-gpu" not in kwargs.get("args", [])


def test_camoufox_custom_location_without_coords_no_ip_fallback():
    from src.browser.launcher import build_launch_kwargs
    base = {"name": "p", "os": "windows", "locale": "de-DE",
            "timezone": "Europe/Berlin", "language_mode": "ip",
            "timezone_mode": "ip", "location_mode": "custom",
            "geolocation": None,
            "proxy": {"type": "socks5", "host": "127.0.0.1",
                      "port": 1080}}
    kwargs = build_launch_kwargs(base)
    assert kwargs.get("geoip") is False
    assert "geolocation" not in kwargs
    # IP-derived tz/locale still resolved explicitly.
    assert kwargs.get("timezone_id") == "Europe/Berlin"
    assert kwargs.get("locale")


def test_edit_blank_proxy_secrets_preserved_same_endpoint(gui):
    srv, client = gui
    r = client.post("/api/profiles", json={
        "name": "secret-keep", "os": "windows",
        "custom_proxy": {"type": "http", "host": "127.0.0.1",
                         "port": 18080, "username": "u",
                         "password": "pw", "ip_checker": "ipapi",
                         "change_ip_url": "https://example.com/r"}})
    assert r.status_code in (200, 201), r.text
    # Member-shaped edit: same endpoint, blank secrets.
    r = client.put("/api/profiles/secret-keep", json={
        "custom_proxy": {"type": "http", "host": "127.0.0.1",
                         "port": 18080, "username": None,
                         "password": None, "ip_checker": None,
                         "change_ip_url": None}})
    assert r.status_code == 200, r.text
    px = srv._profile_manager.get("secret-keep")["proxy"]
    assert px["password"] == "pw"
    assert px["change_ip_url"] == "https://example.com/r"
    assert px["ip_checker"] == "ipapi"
