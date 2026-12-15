"""Executable dashboard JS proof (previously string contracts only).

The profile list once shipped broken for everyone while the suite was
green, because ~71 asserts only pinned that strings exist in app.js.
This loads the real index.html + app.js in real Chromium (patchright),
stubs /api/** with fixture JSON, and asserts a profile row actually
renders with no page errors. Also syntax-checks app.js with node
when available. Skips carry explicit reasons (-rs in pytest.ini).
"""
import functools
import json
import os
import shutil
import subprocess
import sys
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import src._vendor  # noqa: F401

import pytest

ROOT = os.path.join(os.path.dirname(__file__), "..")


def test_app_js_syntax():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not on PATH — app.js syntax check cannot run")
    r = subprocess.run([node, "--check",
                        os.path.join(ROOT, "src/gui/static/app.js")],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr


@pytest.fixture()
def static_server():
    handler = functools.partial(
        SimpleHTTPRequestHandler,
        directory=os.path.join(ROOT, "src/gui/static"))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:%d" % server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def test_dashboard_renders_profile_row(static_server):
    from src.engines.patchright_engine import (
        _ensure_node, chromium_binary_present, chromium_executable)
    if not chromium_binary_present():
        pytest.skip("patchright chromium binary missing — dashboard "
                    "render proof cannot run in this environment")
    _ensure_node()
    from patchright.sync_api import sync_playwright

    errors = []
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            headless=True, executable_path=chromium_executable())
        try:
            page = browser.new_page()
            page.on("pageerror", lambda e: errors.append(str(e)))

            def route(r):
                url = r.request.url
                if "/api/profiles" in url:
                    body = {"profiles": [{
                        "name": "render-test", "status": "stopped",
                        "os": "windows", "engine": "camoufox",
                        "proxy_label": "No proxy", "group": None,
                        "tags": []}], "total": 1}
                elif "/api/me" in url:
                    body = {"username": "admin", "role": "admin"}
                else:
                    body = {}
                r.fulfill(status=200, content_type="application/json",
                          body=json.dumps(body))

            page.route("**/api/**", route)
            page.goto(static_server + "/index.html")
            # The row must actually render (not just exist as a string
            # in app.js): wait for the profile name in the DOM.
            page.wait_for_selector("text=render-test", timeout=15000)
            body_text = page.inner_text("body")
            assert "render-test" in body_text
            assert "1 profile" in body_text
            # Executable modal wiring (lane10 F2): clicking New Profile
            # must actually open the create view, not just have the
            # handler string present in app.js.
            page.click("#btn-new")
            page.wait_for_selector("#view-new-profile:visible",
                                   timeout=10000)
        finally:
            browser.close()
    assert errors == [], "page errors during dashboard boot: %s" % errors
