#!/usr/bin/env python3
"""Dec 12 UI restoration: create-profile AdsPower feature set pinned.

Husnain: create-profile features (proxy add + Check Proxy test, the
full AdsPower fingerprint options) must not be removed/redesigned
again. This inventory test fails if a restored control, its JS
wiring, or its backend field disappears.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import src._vendor  # noqa: F401
import pytest

STATIC = os.path.join(os.path.dirname(__file__), "..", "src", "gui", "static")

CREATE_IDS = [
    # general (82a62c6)
    "np-name", "np-browser", "np-os", "np-ua", "np-ua-shuffle",
    "np-group", "np-tags-btn", "np-tags", "np-cookie",
    "np-merge-cookie", "np-remark",
    # proxy add + test (mirrors old Edit proxy pane)
    "np-proxy-mode", "np-proxy-saved", "np-proxy", "np-proxy-custom",
    "np-proxy-type", "np-px-ipchecker", "np-proxy-host",
    "np-proxy-port", "np-px-test", "np-px-paste", "np-px-result",
    "np-proxy-user", "np-proxy-pass", "np-px-changeurl",
    "np-px-refresh-url", "np-px-name",
    # platform
    "np-platform-box", "np-add-platform", "np-platform-acct", "np-tabs",
    # full AdsPower fingerprint set
    "np-webrtc", "np-timezone", "np-tz", "np-loc-mode", "np-lang-mode",
    "np-locale", "np-displang-mode", "np-screen-mode",
    "np-screen-preset", "np-screen-custom", "np-sw", "np-sh",
    "np-fonts-mode", "np-webgl-mode", "np-webgl-vendor",
    "np-webgl-renderer", "np-renderer-shuffle", "np-webgpu-mode",
    "np-fp-more", "np-fp-advanced", "np-platform", "np-hw", "np-mem",
    "np-ext", "np-rand-fp", "np-overview", "np-new-fp",
]
CREATE_LABELS = [
    "New Browser Profile", "Proxy setting", "Custom", "Saved Proxies",
    "Proxy type", "IP checker", "Host:Port", "Check Proxy",
    "Proxy username", "Proxy Password", "Change IP URL", "Save as",
    "+ Add Platform Account", "WebRTC", "Timezone", "Location",
    "Language", "Display language", "Screen Resolution", "Fonts",
    "Hardware noise", "Canvas", "WebGL Image", "AudioContext",
    "Media device [Auto]", "ClientRects", "SpeechVoices",
    "WebGL metadata", "Vendor", "Renderer", "WebGPU", "Show more",
    "Platform", "Hardware concurrency", "Device memory (GB)",
    "Android", "iOS", "🏷️ Tags", "+ Merge cookie",
]


def _read(name):
    with open(os.path.join(STATIC, name), encoding="utf-8") as fh:
        return fh.read()


def test_create_form_inventory_present():
    html = _read("index.html")
    for cid in CREATE_IDS:
        assert f'id="{cid}"' in html, f"create control #{cid} missing"
    for label in CREATE_LABELS:
        assert label in html, f"create label {label!r} missing"
    # Old table header + sidebar features all present.
    assert "<th>No.</th><th>Status</th>" in html
    for nav in ("nav-sync", "nav-rpa", "nav-warmup", "nav-proxy-tools",
                "nav-backups", "nav-api", "nav-prefs"):
        assert f'id="{nav}"' in html


def test_create_controls_wired_in_js():
    js = _read("app.js")
    for needle in ('$("np-px-test")', "api.testCustomProxy",
                   "api.testProxy(name)", '$("np-px-paste")',
                   '$("np-tags-btn")', '$("np-merge-cookie")',
                   '$("np-add-platform")', '$("np-fp-more")',
                   '$("np-renderer-shuffle")',
                   "location_mode: pillVal", "screen_width",
                   "webgl_renderer:", "save_name:", "ip_checker:",
                   "change_ip_url:"):
        assert needle in js, f"create wiring missing: {needle}"


@pytest.fixture()
def gui(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)
    from fastapi.testclient import TestClient
    return srv, TestClient(srv.create_app(),
                           raise_server_exceptions=False)


def test_create_persists_full_fingerprint_and_proxy(gui):
    srv, client = gui
    srv._user_store.create_user("boss", "pw-test-123", role="admin")
    r = client.post("/api/login",
                    json={"username": "boss", "password": "pw-test-123"})
    assert r.status_code == 200, r.text
    r = client.post("/api/profiles", json={
        "name": "restored-ui", "os": "windows", "engine": "patchright",
        "custom_proxy": {"type": "socks5", "host": "127.0.0.1",
                         "port": 1080, "username": "u", "password": "p",
                         "ip_checker": "ipapi",
                         "change_ip_url": "https://example.com/rotate",
                         "save_name": "restored-proxy"},
        "webrtc_mode": "proxy", "timezone_mode": "custom",
        "timezone": "Europe/Berlin", "location_mode": "custom",
        "location_perm": "allow", "language_mode": "custom",
        "locale": "de-DE", "display_lang_mode": "real",
        "screen_mode": "custom", "screen_width": 1600,
        "screen_height": 900, "fonts_mode": "custom",
        "webgl_mode": "custom", "webgl_vendor": "Google Inc. (NVIDIA)",
        "webgl_renderer": "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 "
                          "Direct3D11 vs_5_0 ps_5_0, D3D11)",
        "webgpu_mode": "disabled", "platform": "Win32",
        "hardware_concurrency": 8, "device_memory": 8,
        "noise_canvas": True, "noise_webgl": True,
    })
    assert r.status_code in (200, 201), r.text
    persona = srv._profile_manager.get("restored-ui")
    assert persona["timezone"] == "Europe/Berlin"
    assert persona["locale"] == "de-DE"
    assert persona["location_mode"] == "custom"
    assert persona["screen"] == {"width": 1600, "height": 900}
    assert persona["webgl_vendor"] == "Google Inc. (NVIDIA)"
    assert "RTX 4060" in persona["webgl_renderer"]
    assert persona["hardware_concurrency"] == 8
    assert persona["proxy"]["ip_checker"] == "ipapi"
    assert persona["proxy"]["name"] == "restored-proxy"
    assert srv._proxy_manager.get("restored-proxy")["host"] == "127.0.0.1"
