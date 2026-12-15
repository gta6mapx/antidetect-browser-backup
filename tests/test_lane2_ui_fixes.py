#!/usr/bin/env python3
"""Master-scan lane2 UI fixes (Dec 15 2026): headless-Chromium proof.

Serves src/gui/static over a local HTTP server, mocks /api/** with
Playwright routes, and drives the real dashboard DOM: M1 prefs
failure, M2 dead-controls window, M3 UA race, M4 dirty-edit X, M5
shown-once API key, M6 disabled Android/iOS edit pills, M7 sync
adoption after reload, M8 groups failure, L2 tab reset, L3/L4 edit
payload/hints, L7 toast cap, L8 nav highlight + origin snippet,
L9 IPv6 proxy host, L12 secret clearing, L13 unscored trust ring.

Skips cleanly where Playwright/Chromium is unavailable.
Runnable: .venv/bin/python -m pytest tests/test_lane2_ui_fixes.py
"""

import functools
import http.server
import json
import os
import threading
import urllib.parse

import pytest

playwright = pytest.importorskip("playwright.sync_api")

STATIC = os.path.join(os.path.dirname(__file__), "..",
                      "src", "gui", "static")

UA = {
    "windows": "Mozilla/5.0 (Windows NT 10.0) Firefox/140.0",
    "macos": "Mozilla/5.0 (Macintosh; Intel Mac OS X) Firefox/140.0",
    "linux": "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0",
}
SYNC_LIVE = {
    "session_id": "s1", "master": "Master1",
    "followers": {"Follower1": {"state": "ready", "mirrored": 1,
                                "dropped": 0, "queue_depth": 0}},
    "alive": True, "state": "ready", "mirrored_total": 1,
    "typing_enabled": False, "headless": False, "master_ready": True,
}


@pytest.fixture(scope="module")
def base_url():
    handler = functools.partial(
        http.server.SimpleHTTPRequestHandler, directory=STATIC)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture()
def ui(base_url):
    cfg = {"prefs_status": 200, "prefs_pending": False,
           "ua_race": False, "groups_status": 200,
           "pending": {}, "errors": []}
    with playwright.sync_playwright() as pw:
        try:
            browser = pw.chromium.launch(args=["--no-sandbox"])
        except Exception:
            # Headless-shell build may be absent while full Chromium
            # is cached (this VM): launch that binary directly.
            import glob
            candidates = sorted(glob.glob(os.path.expanduser(
                "~/.cache/ms-playwright/chromium-*/"
                "chrome-linux64/chrome")))
            if not candidates:
                pytest.skip("chromium unavailable")
            browser = pw.chromium.launch(
                executable_path=candidates[-1], args=["--no-sandbox"])
        page = browser.new_page()
        page.on("pageerror", lambda e: cfg["errors"].append(str(e)))

        def fulfill(route, body, status=200):
            route.fulfill(status=status,
                          content_type="application/json",
                          body=json.dumps(body))

        def handler(route):
            url = urllib.parse.urlparse(route.request.url)
            path, qs = url.path, urllib.parse.parse_qs(url.query)
            if path == "/api/me":
                fulfill(route, {"username": "admin", "role": "admin",
                                "build": "test",
                                "must_change_password": False})
            elif path == "/api/update-check":
                fulfill(route, {})
            elif path == "/api/proxies":
                fulfill(route, {"proxies": []})
            elif path == "/api/groups":
                if cfg["groups_status"] != 200:
                    fulfill(route, {"error": "groups down"},
                            cfg["groups_status"])
                else:
                    fulfill(route, {"groups": [
                        {"name": "G1", "profile_count": 1}]})
            elif path == "/api/profiles":
                fulfill(route, {"profiles": [], "total": 0,
                                "total_pages": 1, "tag_counts": {},
                                "multi_tag_counts": {},
                                "aggregates": None})
            elif path == "/api/preferences":
                if cfg["prefs_pending"]:
                    cfg["pending"]["prefs"] = route
                elif cfg["prefs_status"] != 200:
                    fulfill(route, {"error": "prefs down"},
                            cfg["prefs_status"])
                else:
                    fulfill(route, {"preferences": {
                        "default_os": "macos",
                        "default_engine": "camoufox",
                        "default_timezone_mode": "ip",
                        "default_language_mode": "ip",
                        "default_dns_mode": "auto",
                        "default_startup_urls": ""}})
            elif path == "/api/fingerprint/random-ua":
                os_name = (qs.get("os") or ["windows"])[0]
                if cfg["ua_race"] and os_name == "macos":
                    cfg["pending"]["ua_macos"] = route  # lands last
                else:
                    fulfill(route, {"user_agent": UA[os_name]})
                    if cfg["ua_race"] and "ua_macos" in cfg["pending"]:
                        fulfill(cfg["pending"].pop("ua_macos"),
                                {"user_agent": UA["macos"]})
            elif path == "/api/profile-picker":
                fulfill(route, {"profiles": [
                    {"name": "Master1", "status": "running",
                     "engine": "camoufox"},
                    {"name": "Follower1", "status": "running",
                     "engine": "camoufox"},
                    {"name": "Other1", "status": "stopped",
                     "engine": "camoufox"}], "total": 3})
            elif path == "/api/sync/status":
                if "session_id" in qs:
                    fulfill(route, SYNC_LIVE)
                else:
                    fulfill(route, {"sessions": [SYNC_LIVE]})
            elif path == "/api/analytics/overview":
                fulfill(route, {"profiles": {"total": 1},
                                "trust": {"avg": None, "scored": 0,
                                          "total": 1, "buckets": {}},
                                "sessions": {}, "gmail": {},
                                "groups": {}, "proxies": {}})
            elif path in ("/api/v1/keys",):
                fulfill(route, {"keys": []})
            elif path in ("/api/v1/webhooks",):
                fulfill(route, {"webhooks": []})
            elif path == "/api/adspower-compat":
                fulfill(route, {"enabled": False})
            else:
                fulfill(route, {})

        page.route("**/api/**", handler)
        page.goto(base_url + "/index.html")
        page.wait_for_timeout(400)
        yield page, cfg, base_url
        assert not cfg["errors"], f"pageerrors: {cfg['errors']}"
        browser.close()


def test_m1_prefs_failure_does_not_open(ui):
    page, cfg, _ = ui
    cfg["prefs_status"] = 500
    page.click("#nav-prefs")
    page.wait_for_function(
        "document.querySelector('#toasts').textContent"
        ".includes('Could not load preferences')")
    assert page.evaluate("document.getElementById('modal-prefs').hidden")


def test_m2_controls_live_during_prefs_and_l2_tab_reset(ui):
    page, cfg, _ = ui
    cfg["prefs_pending"] = True
    page.click("#btn-new")
    page.wait_for_timeout(200)
    # Controls must respond before the prefs fetch settles (M2).
    page.click('#np-os .ps-pill[data-val="linux"]')
    assert page.evaluate(
        "document.querySelector('#np-os .ps-pill.active').dataset.val"
    ) == "linux"
    # Prefs land late (default macos): the user's click wins.
    cfg["prefs_pending"] = False
    cfg["pending"].pop("prefs").fulfill(
        status=200, content_type="application/json",
        body=json.dumps({"preferences": {"default_os": "macos"}}))
    page.wait_for_timeout(300)
    assert page.evaluate(
        "document.querySelector('#np-os .ps-pill.active').dataset.val"
    ) == "linux"
    # L2: leave on Advanced, reopen -> General.
    page.click('#new-tabs .ps-tab[data-tab="advanced"]')
    page.evaluate("showView('profiles')")
    page.click("#btn-new")
    page.wait_for_timeout(300)
    assert page.evaluate(
        "document.querySelector('#new-tabs .ps-tab.active').dataset.tab"
    ) == "general"


def test_m3_ua_race_stale_reply_dropped(ui):
    page, cfg, _ = ui
    page.click("#btn-new")
    page.wait_for_timeout(400)
    cfg["ua_race"] = True
    page.evaluate(
        "document.querySelector('#np-os .ps-pill[data-val=macos]').click();"
        "document.querySelector('#np-os .ps-pill[data-val=linux]').click();")
    page.wait_for_timeout(500)
    ua = page.evaluate("document.getElementById('np-ua').value")
    assert "Linux" in ua, ua


def test_m4_m6_l3_l4_edit_form(ui):
    page, cfg, _ = ui
    page.evaluate(
        "openModal('modal-edit');"
        "fillEditForm({name:'P1', group_name:'GhostGroup',"
        " fingerprint:{timezone:'Europe/Berlin', locale:'de-DE'},"
        " mode_field_scopes:{sync_mode:'CUSTOM SCOPE'}})")
    page.wait_for_timeout(200)
    # M8: current group stays selectable though not in the list.
    assert page.evaluate(
        "document.getElementById('edit-group').value") == "GhostGroup"
    # L4: edit hint updated, create hint untouched; absent scope resets.
    assert page.evaluate(
        "document.querySelector('#modal-edit [data-scope-for=sync_mode]')"
        ".textContent") == "CUSTOM SCOPE"
    create_hint = page.evaluate(
        "document.querySelector('#view-new-profile [data-scope-for=sync_mode]')"
        ".textContent")
    assert "CUSTOM" not in create_hint
    page.evaluate(
        "fillEditForm({name:'P1', fingerprint:{}, mode_field_scopes:{}})")
    assert "CUSTOM" not in page.evaluate(
        "document.querySelector('#modal-edit [data-scope-for=sync_mode]')"
        ".textContent")
    # M6: android/ios pills disabled.
    assert page.evaluate(
        "[...document.querySelectorAll('#edit-os-pills .ps-os-pill')]"
        ".filter(p=>p.disabled).map(p=>p.dataset.val).join(',')"
    ) == "android,ios"
    # L3: non-custom tz/locale collect as null.
    payload = page.evaluate(
        "document.getElementById('edit-tz').value='Europe/Berlin';"
        "collectEditPayload()")
    assert payload["timezone"] is None and payload["locale"] is None
    # M4: dirty edit + X -> discard confirm, modal stays.
    page.evaluate(
        "window.__editInitial = collectEditPayload();"
        "document.getElementById('edit-remark').value='changed';")
    page.click("#modal-edit [data-close]")
    page.wait_for_timeout(200)
    assert not page.evaluate(
        "document.getElementById('modal-confirm').hidden")
    assert not page.evaluate(
        "document.getElementById('modal-edit').hidden")
    page.click("#confirm-cancel")


def test_m5_l8_l12_api_modal(ui):
    page, cfg, base = ui
    page.evaluate(
        "const b=document.getElementById('api-key-once');"
        "b.hidden=false; b.textContent='SECRET-KEY';")
    page.click("#nav-api")
    page.wait_for_function(
        "!document.getElementById('modal-api').hidden")
    page.wait_for_timeout(200)
    assert page.evaluate(
        "document.getElementById('api-key-once').hidden &&"
        " !document.getElementById('api-key-once').textContent")
    # L8: nav highlight + origin-aware snippet.
    assert page.evaluate(
        "document.getElementById('nav-api').classList.contains('active')")
    snippet = page.evaluate(
        "document.getElementById('api-snippet').textContent")
    assert base in snippet and "8765" not in snippet
    page.keyboard.press("Escape")
    page.wait_for_timeout(200)
    assert page.evaluate(
        "document.getElementById('nav-profiles')"
        ".classList.contains('active')")
    # L12: typed secret cleared on modal open.
    page.evaluate(
        "document.getElementById('bk-password').value='typed';"
        "openModal('modal-backups')")
    assert page.evaluate(
        "document.getElementById('bk-password').value") == ""


def test_m7_sync_adoption_after_reload(ui):
    page, cfg, _ = ui
    page.click("#nav-sync")
    page.wait_for_function(
        "document.getElementById('sync-master').value === 'Master1'")
    assert page.evaluate(
        "!document.getElementById('btn-sync-stop').hidden")
    assert page.evaluate(
        "document.getElementById('btn-sync-start').disabled")
    assert page.evaluate(
        "const cb=document.querySelector("
        "'#sync-followers input[value=Follower1]');"
        "cb.checked && cb.disabled")


def test_m8_groups_failure_keeps_last_known(ui):
    page, cfg, _ = ui
    assert "G1" in page.evaluate(
        "document.getElementById('group-filter').textContent")
    cfg["groups_status"] = 500
    page.evaluate("refreshGroups()")
    page.wait_for_function(
        "document.querySelector('#toasts').textContent"
        ".includes('Could not load groups')")
    assert "G1" in page.evaluate(
        "document.getElementById('group-filter').textContent")


def test_l7_l9_l13_misc(ui):
    page, cfg, _ = ui
    # L9 IPv6 proxy label host.
    assert page.evaluate("proxyHostFromLabel('::1:8080')") == "::1"
    assert page.evaluate("proxyHostFromLabel('[2001:db8::1]:3128')") \
        == "2001:db8::1"
    assert page.evaluate("proxyHostFromLabel('1.2.3.4:8080')") == "1.2.3.4"
    # L7 toast stack capped, dismiss button present.
    page.evaluate("for (let i=0;i<7;i++) toast('t'+i, 'error')")
    assert page.evaluate(
        "document.getElementById('toasts').children.length") == 5
    assert page.evaluate(
        "!!document.querySelector('.ps-toast-close')")
    # L13 unscored trust ring shows —, not 0.
    page.evaluate("showView('analytics')")
    page.wait_for_function(
        "document.getElementById('analytics-body').textContent"
        ".includes('Trust Score')")
    texts = page.evaluate(
        "[...document.querySelectorAll('#analytics-body svg text')]"
        ".map(t=>t.textContent)")
    assert "—" in texts, texts
