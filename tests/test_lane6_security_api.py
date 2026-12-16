#!/usr/bin/env python3
"""Lane 6 security/API regression tests.

Pins four fixes, each reproduced before the fix:
1. Chunked transfer-encoding bypassed the 16 MiB body cap (the old
   middleware trusted Content-Length only) — unauthenticated memory
   DoS on the public login route.
2. The Bearer failure throttle was checked before verification, so
   30 bad attempts from a shared IP (loopback/tunnel/NAT) locked out
   the valid key holder with 429.
3. MCP tool errors echoed submitted secrets (raw pydantic
   ValidationError carries input_value: proxy password, typed text).
4. Dashboard/API responses carried no standard security headers.
"""

import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import src._vendor  # noqa: F401

import pytest

CANARY = "lane6-canary-secret-value"


@pytest.fixture()
def gui(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)
    from src import api as api_pkg
    from src.api import v1 as v1mod
    v1mod._stores.clear()
    api_pkg._bearer_store = None
    api_pkg._bearer_failures.clear()
    app = srv.create_app()
    from fastapi.testclient import TestClient
    client = TestClient(app, raise_server_exceptions=False)
    yield srv, client
    api_pkg._bearer_failures.clear()


def _login(srv, client):
    srv._user_store.create_user("boss", "pw-test-123", role="admin")
    r = client.post("/api/login",
                    json={"username": "boss", "password": "pw-test-123"})
    assert r.status_code == 200, r.text
    return r


def _chunked(payload: bytes, size=512):
    for i in range(0, len(payload), size):
        yield payload[i:i + size]


# ---------------------------------------------------------------------------
# 1. Body-size limit: chunked must not bypass
# ---------------------------------------------------------------------------

def test_default_body_limit_is_16_mib(gui):
    srv, _ = gui
    assert srv._body_limit_for("/api/login") == (16 * 1024 * 1024, False)
    limit, stream_only = srv._body_limit_for("/api/bulk/import")
    assert stream_only and limit > 10 * 1024 * 1024
    limit, stream_only = srv._body_limit_for(
        "/api/profiles/x/extensions")
    assert stream_only and limit > 200 * 1024 * 1024


def test_chunked_body_over_limit_refused_before_handler(gui, monkeypatch):
    srv, client = gui
    monkeypatch.setattr(srv, "_BODY_LIMIT_BYTES", 1024)
    payload = json.dumps(
        {"username": "a", "password": "x" * 4096}).encode()
    # Generator body => Transfer-Encoding: chunked, no Content-Length.
    r = client.post("/api/login", content=_chunked(payload),
                    headers={"Content-Type": "application/json"})
    assert r.status_code == 413, r.text
    assert r.json() == {"error": "request body too large"}
    # Same body with Content-Length: same answer.
    r = client.post("/api/login", content=payload,
                    headers={"Content-Type": "application/json"})
    assert r.status_code == 413, r.text


def test_chunked_body_under_limit_reaches_handler(gui, monkeypatch):
    srv, client = gui
    monkeypatch.setattr(srv, "_BODY_LIMIT_BYTES", 1024)
    srv._user_store.create_user("boss", "pw-test-123", role="admin")
    payload = json.dumps(
        {"username": "boss", "password": "pw-test-123"}).encode()
    r = client.post("/api/login", content=_chunked(payload, size=7),
                    headers={"Content-Type": "application/json"})
    assert r.status_code == 200, r.text
    assert r.json()["username"] == "boss"


def test_chunked_upload_over_streaming_cap_refused(gui, monkeypatch):
    srv, client = gui
    _login(srv, client)
    monkeypatch.setitem(srv._UPLOAD_BODY_LIMITS, "/api/bulk/import", 2048)
    boundary = "lane6boundary"
    body = (
        "--%s\r\nContent-Disposition: form-data; name=\"file\"; "
        "filename=\"x.csv\"\r\nContent-Type: text/csv\r\n\r\n"
        % boundary).encode() + b"name\n" + b"p" * 8192 + (
        "\r\n--%s--\r\n" % boundary).encode()
    r = client.post(
        "/api/bulk/import", content=_chunked(body),
        headers={"Content-Type":
                 "multipart/form-data; boundary=%s" % boundary})
    assert r.status_code == 413, r.text


def test_body_limit_middleware_bad_and_duplicate_content_length(gui):
    srv, _ = gui

    async def run(headers):
        sent = []

        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200,
                        "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        async def receive():
            return {"type": "http.request", "body": b"{}",
                    "more_body": False}

        async def send(message):
            sent.append(message)

        scope = {"type": "http", "method": "POST", "path": "/api/login",
                 "headers": headers}
        await srv._BodyLimitMiddleware(app)(scope, receive, send)
        return sent[0]["status"]

    assert asyncio.run(run([(b"content-length", b"bogus")])) == 400
    assert asyncio.run(run([(b"content-length", b"-1")])) == 400
    assert asyncio.run(run([(b"content-length", b"2"),
                            (b"content-length", b"3")])) == 400
    assert asyncio.run(run([(b"content-length", b"2")])) == 200


# ---------------------------------------------------------------------------
# 2. Bearer throttle must not lock out valid keys
# ---------------------------------------------------------------------------

def test_bearer_throttle_never_locks_out_valid_key(gui):
    srv, client = gui
    from src.api import v1 as v1mod
    raw, _ = v1mod.get_key_store().issue("lane6", ["profiles:read"])
    bad = {"Authorization": "Bearer sk_" + "z" * 43}
    good = {"Authorization": "Bearer " + raw}
    # 30 invalid attempts: 401 each; the budget is then exhausted.
    for _ in range(30):
        assert client.get("/api/v1/profiles",
                          headers=bad).status_code == 401
    # Further invalid attempts are throttled...
    assert client.get("/api/v1/profiles",
                      headers=bad).status_code == 429
    # ...but the valid key holder is never punished (was 429).
    r = client.get("/api/v1/profiles", headers=good)
    assert r.status_code == 200, r.text
    # A success does not reset the attacker's budget either.
    assert client.get("/api/v1/profiles",
                      headers=bad).status_code == 429
    assert client.get("/api/v1/profiles",
                      headers=good).status_code == 200
    # Same on /mcp: valid key is not answered 429/401.
    r = client.post("/mcp", json={}, headers=good)
    assert r.status_code not in (401, 429), r.text


# ---------------------------------------------------------------------------
# 3. Errors must not echo submitted secrets
# ---------------------------------------------------------------------------

def test_mcp_edit_profile_error_does_not_echo_secret(gui):
    from src.mcp_host import build_mcp_server
    server = build_mcp_server()
    fn = server._tool_manager.get_tool("edit_profile").fn
    fields = json.dumps({
        "custom_proxy": {"type": "socks5", "host": "h", "port": 1,
                         "password": CANARY},
        "bogus_field": CANARY,
    })
    with pytest.raises(RuntimeError) as excinfo:
        asyncio.run(fn(name="p", fields_json=fields))
    assert CANARY not in str(excinfo.value)
    assert "bogus_field" in str(excinfo.value)


def test_mcp_drive_and_cookie_body_errors_do_not_echo_secret(gui):
    from src import mcp_host
    with pytest.raises(RuntimeError) as excinfo:
        asyncio.run(mcp_host._drive(
            "p", {"action": "fill", "selector": "#pw",
                  "text": CANARY, "bogus": CANARY}))
    assert CANARY not in str(excinfo.value)

    from src.api import v1 as v1mod
    with pytest.raises(RuntimeError) as excinfo:
        mcp_host._make_body(
            v1mod.CookieImportBody,
            cookies=[{"name": "s", "value": CANARY}],
            clear=CANARY)
    assert CANARY not in str(excinfo.value)


def test_rest_validation_error_does_not_echo_secret(gui):
    srv, client = gui
    r = client.post("/api/login", json={
        "username": "a", "password": 12345678, "extra": CANARY})
    assert r.status_code == 422
    assert CANARY not in r.text


def test_redact_error_text_masks_credentials_keeps_prose(gui):
    from src.api.v1 import redact_error_text
    assert CANARY not in redact_error_text(
        "proxy {'password': '%s'} failed" % CANARY)
    assert CANARY not in redact_error_text("password=%s" % CANARY)
    assert CANARY not in redact_error_text(
        "Authorization: Bearer %s" % CANARY)
    assert CANARY not in redact_error_text(
        "connect socks5://user:%s@host:1080 failed" % CANARY)
    # Readable prose is not mangled.
    assert redact_error_text("current password is wrong") == \
        "current password is wrong"


# ---------------------------------------------------------------------------
# 4. Security headers on dashboard/API responses
# ---------------------------------------------------------------------------

def _assert_security_headers(response):
    h = response.headers
    assert h.get("x-content-type-options") == "nosniff"
    assert h.get("x-frame-options") == "DENY"
    assert h.get("referrer-policy") == "no-referrer"
    csp = h.get("content-security-policy") or ""
    assert "frame-ancestors 'none'" in csp
    assert "object-src 'none'" in csp
    assert h.get("permissions-policy")
    assert h.get("cross-origin-opener-policy") == "same-origin"


def test_security_headers_on_dashboard_api_and_errors(gui, monkeypatch):
    srv, client = gui
    for method, path, kwargs in [
            ("GET", "/login", {}),
            ("GET", "/", {}),
            ("GET", "/health", {}),
            ("GET", "/some-page", {}),          # 302 to /login
            ("GET", "/api/v1/profiles", {}),    # 401, no key
            ("POST", "/mcp", {"json": {}}),     # 401, no key
            ("POST", "/api/login",
             {"json": {"username": "a", "password": "b"}}),  # 401
    ]:
        r = client.request(method, path, **kwargs)
        _assert_security_headers(r)
    # API/MCP/login responses are not cacheable.
    assert client.get("/api/v1/profiles").headers.get(
        "cache-control") == "no-store"
    assert client.get("/login").headers.get("cache-control") == "no-store"
    # The 413 body-limit rejection carries them too.
    monkeypatch.setattr(srv, "_BODY_LIMIT_BYTES", 16)
    r = client.post("/api/login", content=_chunked(b"x" * 256),
                    headers={"Content-Type": "application/json"})
    assert r.status_code == 413
    _assert_security_headers(r)
    # HSTS only over HTTPS (never pin loopback HTTP).
    assert "strict-transport-security" not in client.get("/login").headers
    from fastapi.testclient import TestClient
    https_client = TestClient(client.app, base_url="https://testserver",
                              raise_server_exceptions=False)
    r = https_client.get("/login")
    assert r.headers.get("strict-transport-security") == \
        "max-age=31536000"
    _assert_security_headers(r)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
