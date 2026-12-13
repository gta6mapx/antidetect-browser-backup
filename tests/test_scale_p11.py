"""Tests for session-status logic (1000-profile session health).

These call the REAL route endpoint (the server's _session_status_for
closure via GET /api/profiles/{name}/session-status), not a mirror
copy of the logic pasted into the test file. The previous mirror had
already diverged: it returned "never" for unknown profiles (real:
404), "healthy" for any >1KB cookies.sqlite (real: "no_gmail" when
no Google session cookies), so it passed regardless of server
behaviour. The Google-session audit is stubbed at its module seam
(src.session.audit.google_session_cookies, imported inside the
endpoint) so healthy/no_gmail are deterministic offline; everything
else — profile lookup, dir handling, size/age logic — is real.
"""
import os
import shutil
import time

import pytest


@pytest.fixture()
def gui(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)
    app = srv.create_app()
    routes = {}
    for r in app.routes:
        path = getattr(r, "path", "")
        for m in (getattr(r, "methods", set()) or set()):
            routes[(path, m)] = r.endpoint
    return srv, routes, paths


def _status_fn(routes):
    return routes[("/api/profiles/{name}/session-status", "GET")]


def _make_profile(srv, paths, name, cookie_bytes=2048, age_days=0):
    srv._profile_manager.create(name, os="windows")
    pdir = paths.profile_dir(name)
    os.makedirs(pdir, exist_ok=True)
    fp = os.path.join(pdir, "cookies.sqlite")
    if cookie_bytes:
        with open(fp, "wb") as f:
            f.write(b"x" * cookie_bytes)
        if age_days:
            old = time.time() - age_days * 86400
            os.utime(fp, (old, old))
    return pdir, fp


def _stub_audit(monkeypatch, present):
    """Point the endpoint's audit at the profile's real cookie file."""
    import src.session.audit as audit

    def fake(pdir):
        for root, _dirs, files in os.walk(pdir):
            if "cookies.sqlite" in files:
                return {"present": list(present), "count": len(present),
                        "db": os.path.join(root, "cookies.sqlite")}
        return {"present": [], "count": 0, "db": None}

    monkeypatch.setattr(audit, "google_session_cookies", fake)


def test_unknown_profile_404(gui):
    _srv, routes, _paths = gui
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as exc:
        _status_fn(routes)("nope")
    assert exc.value.status_code == 404


def test_never_launched(gui, monkeypatch):
    srv, routes, paths = gui
    srv._profile_manager.create("never1", os="windows")
    pdir = paths.profile_dir("never1")
    if os.path.isdir(pdir):
        shutil.rmtree(pdir)
    _stub_audit(monkeypatch, [])
    assert _status_fn(routes)("never1")["status"] == "never"


def test_empty_profile(gui, monkeypatch):
    srv, routes, paths = gui
    _make_profile(srv, paths, "empty1", cookie_bytes=0)
    _stub_audit(monkeypatch, [])
    assert _status_fn(routes)("empty1")["status"] == "empty"


def test_healthy(gui, monkeypatch):
    srv, routes, paths = gui
    _make_profile(srv, paths, "h1")
    _stub_audit(monkeypatch, ["SID", "HSID"])
    out = _status_fn(routes)("h1")
    assert out["status"] == "healthy"
    assert out["gmail_logged_in"] is True


def test_no_gmail(gui, monkeypatch):
    """Cookies exist but no Google session: real server says no_gmail
    (the old mirror wrongly said healthy for this fixture)."""
    srv, routes, paths = gui
    _make_profile(srv, paths, "ng1")
    _stub_audit(monkeypatch, [])
    out = _status_fn(routes)("ng1")
    assert out["status"] == "no_gmail"
    assert out["gmail_logged_in"] is False


def test_stale(gui, monkeypatch):
    srv, routes, paths = gui
    _make_profile(srv, paths, "s1", age_days=40)
    _stub_audit(monkeypatch, ["SID"])
    assert _status_fn(routes)("s1")["status"] == "stale"


def test_nested_cookies(gui, monkeypatch):
    """cookies.sqlite inside Firefox profile subdir is found."""
    srv, routes, paths = gui
    srv._profile_manager.create("n1", os="windows")
    pdir = os.path.join(paths.profile_dir("n1"), "abc.default")
    os.makedirs(pdir, exist_ok=True)
    with open(os.path.join(pdir, "cookies.sqlite"), "wb") as f:
        f.write(b"x" * 2048)
    _stub_audit(monkeypatch, ["SID"])
    assert _status_fn(routes)("n1")["status"] == "healthy"


def test_analytics_overview_shape(gui):
    """Analytics endpoint returns the VIP dashboard payload shape."""
    # gui fixture: isolated ANTIDETECT_HOME (previously this test
    # reloaded the server against the operator's real data home).
    srv, _routes, _paths = gui
    app = srv.create_app()
    # Find the route function and call it directly (bypass auth).
    fn = None
    for r in app.routes:
        if getattr(r, "path", "") == "/api/analytics/overview":
            fn = r.endpoint
            break
    assert fn is not None
    data = fn()
    for key in ("profiles", "gmail", "sessions", "proxies", "groups",
                "engines", "issues", "issue_count",
                "trust", "disk", "activity"):
        assert key in data, key
    assert data["gmail"]["pct"] == 0
    assert "buckets" in data["trust"]
    assert "top" in data["groups"]


def test_check_endpoint_bad_input():
    """check_endpoint validates host/port without network."""
    from src.proxy.manager import ProxyManager
    from unittest import mock
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        m = ProxyManager(db_path=tmp + "/p.db")
        with mock.patch("socket.create_connection",
                        side_effect=ConnectionRefusedError("refused")):
            r = m.check_endpoint("", 0)
            assert r["ok"] is False
            r = m.check_endpoint("127.0.0.1", 999999)
            assert r["ok"] is False


def test_check_endpoint_unreachable():
    """Unreachable port returns ok=False quickly (no real network)."""
    from src.proxy.manager import ProxyManager
    from unittest import mock
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        m = ProxyManager(db_path=tmp + "/p.db")
        with mock.patch("socket.create_connection",
                        side_effect=ConnectionRefusedError("refused")), \
             mock.patch("urllib.request.urlopen",
                        side_effect=Exception("no route")):
            r = m.check_endpoint("127.0.0.1", 1, timeout=3)
            assert r["ok"] is False
            assert r["latency_ms"] is None


def test_warmup_match_filters():
    """Manual filter logic for the urllib fallback path."""
    from src.proxy.manager import ProxyManager
    m = ProxyManager.__new__(ProxyManager)
    row = {"ptype": "socks5", "proxy": "1.2.3.4:1080", "country": "US",
           "latency": 500, "anonymity": "elite",
           "sites": {"google": True}, "datacenter": False}
    assert m._warmup_match(row, {}) is True
    assert m._warmup_match(row, {"types": ["http"]}) is False
    assert m._warmup_match(row, {"types": ["socks5"]}) is True
    assert m._warmup_match(row, {"countries": ["DE"]}) is False
    assert m._warmup_match(row, {"countries": ["us"]}) is True
    assert m._warmup_match(row, {"anonymity": "transparent"}) is False
    assert m._warmup_match(row, {"anonymity": "elite"}) is True
    assert m._warmup_match(row, {"google_only": True}) is True
    row2 = dict(row, sites={})
    assert m._warmup_match(row2, {"google_only": True}) is False
    assert m._warmup_match(row, {"max_latency": 100}) is False
    assert m._warmup_match(row, {"max_latency": 1000}) is True
    row3 = dict(row, datacenter=True)
    assert m._warmup_match(row3, {"no_datacenter": True}) is False
    assert m._warmup_match(row3, {}) is True


def test_fetch_warmup_negative_limit():
    from src.proxy.manager import ProxyManager
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        m = ProxyManager(db_path=tmp + "/p.db")
        try:
            m.fetch_warmup_proxies(limit=-1)
            assert False, "should raise"
        except ValueError:
            pass


def test_parse_proxy_line():
    from src.proxy.manager import ProxyManager
    p = ProxyManager.parse_proxy_line
    assert p("1.2.3.4:8080") == {"host": "1.2.3.4", "port": 8080, "type": "http"}
    assert p("socks5://1.2.3.4:1080")["type"] == "socks5"
    assert p("socks4://1.2.3.4:1080")["type"] == "socks4"
    assert p("http://1.2.3.4:8080")["type"] == "http"
    d = p("1.2.3.4:8080:user:pw")
    assert d["auth"] == "user:pw" and d["port"] == 8080
    assert p("") is None
    assert p("# comment") is None
    assert p("notaproxy") is None
    assert p("1.2.3.4:99999") is None
    assert p("ftp://1.2.3.4:21") is None


def test_bulk_check_invalid_lines():
    from src.proxy.manager import ProxyManager
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        m = ProxyManager(db_path=tmp + "/p.db")
        out = m.bulk_check_proxies(["badline", "", "127.0.0.1:1"], timeout=3, workers=2)
        assert len(out) == 3  # every line reported
        assert out[0]["ok"] is False and "invalid format" in out[0]["error"]
        assert out[1]["ok"] is False  # blank line
        # 127.0.0.1:1 -> refused; real check attempted, structured result
        assert out[2]["host"] == "127.0.0.1" and "latency_ms" in out[2]


def test_list_profiles_endpoint_shape(gui):
    """Regression: coordinator's nested _profile_view shadowed the module one.

    /api/profiles must serialize persona dicts via the module-level
    _profile_view(persona), not pass dicts as names into manager.get().
    """
    srv, _routes, _paths = gui
    app = srv.create_app()
    fn = None
    for r in app.routes:
        if getattr(r, "path", "") == "/api/profiles":
            fn = r.endpoint
            break
    assert fn is not None
    # Create one profile, then call the endpoint (bypass auth).
    mgr = srv._profile_manager
    mgr.create("regression-view-test", os="windows")
    try:
        data = fn()
        assert data["total"] >= 1
        views = data["profiles"]
        assert views, "expected at least one profile view"
        v = views[0]
        assert v["name"] == "regression-view-test"
        assert "proxy_label" in v and "status" in v
    finally:
        mgr.delete("regression-view-test", permanent=True)
