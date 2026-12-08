#!/usr/bin/env python3
"""PROOF TEST for the Full Session Import spike (the exit gate).

End-to-end, with a REAL Chromium and no mocks:

1. a stdlib HTTP test server serves /login (sets a session cookie;
   shows LOGGED IN when the cookie comes back), /app (a page whose
   localStorage marker the test reads/writes) and /other (second tab);
2. a SOURCE Chromium is launched with a remote-debugging port, logs in,
   writes the localStorage marker and opens three tabs;
3. ``session_extract.extract_session`` pulls the session over CDP into
   a package — tabs, cookies and localStorage must all be captured;
4. ``session_import.import_session_package`` restores the package into
   a brand-new profile in a temp ANTIDETECT_HOME;
5. the imported profile is launched through the normal engine path and
   must show: the session cookie present, /login answering LOGGED IN
   with NO re-login, the localStorage marker intact, and the recorded
   startup tabs openable at the expected URLs.

All cookie/marker values are throwaway constants created by this test.
If the patchright Chromium binary is missing the test SKIPS with the
reason — the spike report treats that as "proof not run", never as a
pass. Runnable with pytest:
``.venv/bin/python -m pytest tests/test_session_import_spike.py``
"""

import os
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import pytest

COOKIE_NAME = "spike_session"
COOKIE_VALUE = "spike-test-token"
MARKER_NAME = "spike_marker"
MARKER_VALUE = "spike-marker-42"
PROFILE_NAME = "spike imported"


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body, extra_headers=()):
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for key, value in extra_headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/login":
            cookie = self.headers.get("Cookie") or ""
            if "%s=%s" % (COOKIE_NAME, COOKIE_VALUE) in cookie:
                self._send("<title>Login</title><body>LOGGED IN</body>")
            else:
                self._send(
                    "<title>Login</title><body>COOKIE SET</body>",
                    [("Set-Cookie",
                      "%s=%s; Path=/" % (COOKIE_NAME, COOKIE_VALUE))])
        elif self.path == "/app":
            self._send("<title>Spike App</title><body>app</body>")
        elif self.path == "/other":
            self._send("<title>Other Tab</title><body>other</body>")
        else:
            self._send("<title>Root</title><body>root</body>")


@pytest.fixture()
def test_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:%d" % server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def _free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def test_full_session_import_proof(test_server, tmp_path, monkeypatch):
    from src.engines.patchright_engine import (
        _ensure_node,
        chromium_binary_present,
        chromium_executable,
    )
    if not chromium_binary_present():
        pytest.skip("patchright chromium binary missing — "
                    "real-browser proof cannot run in this environment")
    _ensure_node()
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))

    from patchright.sync_api import sync_playwright

    from src.migrate.session_extract import extract_session
    from src.migrate.session_import import import_session_package

    base = test_server
    expected_tabs = [base + "/login", base + "/app", base + "/other"]
    debug_port = _free_port()

    # -- 1+2: source browser logs in, marks storage, opens tabs --------
    # The source is a PERSISTENT context, like a real AdsPower profile:
    # over CDP, Playwright only exposes storage for the default
    # (persistent) context — a throwaway new_context() reports empty
    # cookies/storage through the CDP handle (verified experimentally).
    pw = sync_playwright().start()
    try:
        context = pw.chromium.launch_persistent_context(
            str(tmp_path / "source-profile"), headless=True,
            executable_path=chromium_executable(),
            args=["--remote-debugging-port=%d" % debug_port])
        p1 = context.pages[0] if context.pages else context.new_page()
        p1.goto(base + "/login")            # sets the session cookie
        p1.goto(base + "/login")            # now recognised
        assert "LOGGED IN" in p1.content()
        p2 = context.new_page()
        p2.goto(base + "/app")
        p2.evaluate("(kv) => localStorage.setItem(kv[0], kv[1])",
                    [MARKER_NAME, MARKER_VALUE])
        p3 = context.new_page()
        p3.goto(base + "/other")

        # -- 3: extract over CDP ----------------------------------------
        pkg = extract_session(
            "http://127.0.0.1:%d" % debug_port, source="adspower",
            profile_name=PROFILE_NAME, playwright=pw)
    finally:
        try:
            context.close()
        except Exception:
            pass
        pw.stop()

    # NOTE: page order over CDP follows target-discovery order, not the
    # visual tab order — compare as sets.
    assert sorted(t["url"] for t in pkg["tabs"]) == sorted(expected_tabs)
    cookie_names = [c["name"] for c in pkg["storage_state"]["cookies"]]
    assert COOKIE_NAME in cookie_names
    origins = {o["origin"]: o["localStorage"]
               for o in pkg["storage_state"]["origins"]}
    assert base in origins
    assert {"name": MARKER_NAME, "value": MARKER_VALUE} in origins[base]

    # -- 4: import into a fresh profile ----------------------------------
    result = import_session_package(pkg)
    assert result["profile"] == PROFILE_NAME
    assert result["cookies_applied"] >= 1
    assert result["session_cookies_made_persistent"] >= 1
    assert result["origins_applied"] == 1
    assert result["tabs"] == 3

    # -- 5: launch the imported profile via the normal engine path ------
    from src.engines import get_engine
    from src.profiles.manager import ProfileManager

    persona = ProfileManager().get(PROFILE_NAME)
    assert persona["engine"] == "patchright"
    assert sorted(persona["startup_urls"]) == sorted(expected_tabs)

    launched = get_engine(persona["engine"]).launch_profile(
        persona, headless=True)
    try:
        ctx = launched.browser
        restored_names = [c["name"] for c in ctx.cookies()]
        assert COOKIE_NAME in restored_names

        page = launched.page
        page.goto(base + "/login")
        assert "LOGGED IN" in page.content()  # no re-login happened

        page.goto(base + "/app")
        marker = page.evaluate(
            "(k) => localStorage.getItem(k)", MARKER_NAME)
        assert marker == MARKER_VALUE

        for url in persona["startup_urls"]:
            ctx.new_page().goto(url)
        open_urls = [p.url for p in ctx.pages
                     if p.url.startswith("http")]
        for url in expected_tabs:
            assert url in open_urls
    finally:
        launched.close()
