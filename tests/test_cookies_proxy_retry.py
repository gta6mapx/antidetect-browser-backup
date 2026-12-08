#!/usr/bin/env python3
"""Regression tests: cookie import must survive a proxy the browser
cannot launch with.

Chromium (Patchright) refuses authenticated SOCKS5 proxies outright:
"BrowserType.launch_persistent_context: Browser does not support
socks5 proxy authentication" (seen live on the user's PC, Dec 8 2026,
importing cookies into a Patchright profile whose German proxy is
socks5+auth). Cookie I/O never visits a site, so the proxy is
irrelevant to it: ``_launch_headless`` retries with the proxy stripped
(the profile itself keeps its proxy for real browsing).

Runnable with pytest: ``.venv/bin/python -m pytest tests/test_cookies_proxy_retry.py``
"""

import json
import os
import sys
import tempfile
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import pytest

from src.cookies import manager as ck

COOKIES = [
    {"domain": ".example.com", "name": "a", "value": "1", "path": "/",
     "secure": True, "httpOnly": False, "expirationDate": 1893456000.0,
     "sameSite": "lax"},
    {"domain": ".example.com", "name": "b", "value": "2", "path": "/",
     "secure": False, "httpOnly": True, "session": True,
     "sameSite": "unspecified"},
]

PERSONA = {
    "name": "proxied",
    "proxy": {"type": "socks5", "host": "1.2.3.4", "port": 1080,
              "username": "u", "password": "p"},
}


class FakeContext:
    def __init__(self):
        self.added = None
        self.cleared = False

    def clear_cookies(self):
        self.cleared = True

    def add_cookies(self, cookies):
        self.added = cookies


class FakeLaunched:
    def __init__(self):
        self.browser = FakeContext()
        self.closed = False

    def close(self):
        self.closed = True


@pytest.fixture()
def cookie_file(tmp_path):
    path = tmp_path / "cookies.json"
    path.write_text(json.dumps(COOKIES))
    return str(path)


def _stub_pm(persona=PERSONA):
    return SimpleNamespace(get=lambda name: dict(persona))


def test_import_retries_without_proxy_on_socks5_auth_error(
        cookie_file, monkeypatch):
    import src.browser.launcher as launcher
    monkeypatch.setattr(launcher, "browser_binary_present", lambda: True)
    launched = FakeLaunched()
    attempts = []

    def fake_launch(persona, headless=True):
        attempts.append(bool(persona.get("proxy")))
        if persona.get("proxy"):
            raise Exception(
                "BrowserType.launch_persistent_context: Browser does "
                "not support socks5 proxy authentication")
        return launched

    monkeypatch.setattr(launcher, "launch_profile", fake_launch)
    result = ck.import_cookies("proxied", cookie_file,
                               profile_manager=_stub_pm())
    assert result == {"imported": 2}
    assert attempts == [True, False]  # proxied first, then stripped
    assert launched.browser.added is not None
    assert len(launched.browser.added) == 2
    assert launched.closed is True


def test_import_does_not_retry_on_unrelated_launch_error(
        cookie_file, monkeypatch):
    import src.browser.launcher as launcher
    monkeypatch.setattr(launcher, "browser_binary_present", lambda: True)
    attempts = []

    def fake_launch(persona, headless=True):
        attempts.append(bool(persona.get("proxy")))
        raise Exception("browser binary corrupted")

    monkeypatch.setattr(launcher, "launch_profile", fake_launch)
    result = ck.import_cookies("proxied", cookie_file,
                               profile_manager=_stub_pm())
    assert "error" in result
    assert attempts == [True]  # no stripped retry for other failures
