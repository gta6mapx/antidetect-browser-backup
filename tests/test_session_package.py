#!/usr/bin/env python3
"""Unit tests for the Full Session Import spike pieces that do NOT need
a real browser: the session-package format (round-trip + validation)
and the AdsPower Local API client (against a fake HTTP server returning
the documented v1 response shapes).

Cookie values used here are throwaway test constants, never real
sessions. Runnable with pytest:
``.venv/bin/python -m pytest tests/test_session_package.py``
"""

import json
import os
import stat
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import pytest

from src.migrate.session_package import (
    PACKAGE_VERSION,
    build_package,
    load_package,
    parse_package,
    save_package,
    serialize_package,
    validate_package,
)
from src.migrate.adspower_live import AdsPowerClient, AdsPowerError


def _sample_package():
    return build_package(
        source="adspower",
        profile={"name": "unit test profile", "os": "windows",
                 "proxy": {"host": "127.0.0.1", "port": 8080,
                           "type": "http"}},
        tabs=[{"url": "http://127.0.0.1:9/app", "title": "App"}],
        storage_state={
            "cookies": [{"name": "unit_cookie", "value": "unit-value",
                         "domain": "127.0.0.1", "path": "/",
                         "expires": -1, "httpOnly": False,
                         "secure": False, "sameSite": "Lax"}],
            "origins": [{"origin": "http://127.0.0.1:9",
                         "localStorage": [{"name": "k", "value": "v"}]}],
        })


# ---------------------------------------------------------------- package

def test_package_round_trip():
    pkg = _sample_package()
    assert pkg["version"] == PACKAGE_VERSION
    text = serialize_package(pkg)
    back = parse_package(text)
    assert back == pkg
    assert back["storage_state"]["cookies"][0]["name"] == "unit_cookie"
    assert back["tabs"][0]["url"] == "http://127.0.0.1:9/app"


def test_package_save_load_and_permissions(tmp_path):
    path = save_package(_sample_package(), str(tmp_path / "pkg.json"))
    assert os.path.isfile(path)
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    loaded = load_package(path)
    assert loaded["profile"]["name"] == "unit test profile"


def test_package_default_path_under_data_home(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    path = save_package(_sample_package())
    assert path.startswith(str(tmp_path))
    assert os.path.basename(os.path.dirname(path)) == "migrations"


@pytest.mark.parametrize("mutate", [
    lambda p: p.update(version=99),
    lambda p: p.update(source=""),
    lambda p: p["profile"].update(name="  "),
    lambda p: p["profile"].update(os="solaris"),
    lambda p: p["tabs"].append({"url": "ftp://x", "title": ""}),
    lambda p: p["storage_state"]["cookies"].append({"value": "v"}),
    lambda p: p["storage_state"]["cookies"].append(
        {"name": "n", "value": "v"}),  # no domain/url
    lambda p: p["storage_state"]["origins"].append(
        {"origin": "http://x", "localStorage": [{"name": 1, "value": "v"}]}),
    lambda p: p.update(storage_state=None),
])
def test_package_validation_rejects_bad_shapes(mutate):
    pkg = json.loads(serialize_package(_sample_package()))
    mutate(pkg)
    with pytest.raises(ValueError):
        validate_package(pkg)


def test_parse_package_rejects_non_json():
    with pytest.raises(ValueError):
        parse_package("{not json")


# ------------------------------------------------------- AdsPower client

class _FakeAdsPower(BaseHTTPRequestHandler):
    """Serves the documented AdsPower v1 response shapes."""

    seen = []  # (method, path, authorization header)

    def log_message(self, *args):  # keep test output clean
        pass

    def _send(self, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _record(self):
        type(self).seen.append(
            (self.command, self.path, self.headers.get("Authorization")))

    def do_GET(self):
        self._record()
        if self.path.startswith("/api/v1/user/list"):
            self._send({"code": 0, "msg": "success", "data": {
                "list": [{"user_id": "k1abc", "name": "Fake One",
                          "group_name": "g"}],
                "page": 1, "page_size": 100, "total": 1}})
        elif self.path.startswith("/api/v1/browser/active"):
            self._send({"code": 0, "msg": "success",
                        "data": {"status": "Active"}})
        else:
            self._send({"code": 404, "msg": "no such route", "data": {}})

    def do_POST(self):
        self._record()
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)  # drain the body
        if self.path == "/api/v1/browser/start":
            self._send({"code": 0, "msg": "success", "data": {
                "ws": {"puppeteer": "ws://127.0.0.1:9222/devtools/browser/x",
                       "selenium": "127.0.0.1:9222"},
                "debug_port": "9222",
                "webdriver": "/fake/chromedriver"}})
        elif self.path == "/api/v1/browser/stop":
            self._send({"code": 0, "msg": "success", "data": {}})
        else:
            self._send({"code": 500, "msg": "boom", "data": {}})


@pytest.fixture()
def fake_adspower():
    _FakeAdsPower.seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeAdsPower)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:%d" % server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def test_adspower_client_list_start_stop(fake_adspower):
    client = AdsPowerClient(base_url=fake_adspower)
    profiles = client.list_profiles()
    assert [p["user_id"] for p in profiles] == ["k1abc"]

    data = client.start_profile("k1abc")
    assert data["debug_port"] == "9222"
    assert client.cdp_endpoint(data) == "http://127.0.0.1:9222"

    assert client.active_profile("k1abc")["status"] == "Active"
    assert client.stop_profile("k1abc") == {}


def test_adspower_client_sends_api_key_header(fake_adspower):
    client = AdsPowerClient(base_url=fake_adspower, api_key="unit-test-key")
    client.list_profiles()
    auths = {auth for _, _, auth in _FakeAdsPower.seen}
    assert auths == {"Bearer unit-test-key"}


def test_adspower_client_error_surfaces(fake_adspower):
    client = AdsPowerClient(base_url=fake_adspower)
    with pytest.raises(AdsPowerError):
        client._request("POST", "/api/v1/browser/unknown", body={})
    with pytest.raises(AdsPowerError):
        AdsPowerClient.cdp_endpoint({})
    with pytest.raises(AdsPowerError):
        AdsPowerClient(base_url="http://127.0.0.1:1",
                       timeout=2).list_profiles()
