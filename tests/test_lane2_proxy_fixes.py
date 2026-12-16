"""Lane 2 proxy fixes: parse @/encoded/scheme-less, bulk neutral
verdict, free transparency wiring, 502/429/0x05 TLS leg, duration cap.
"""
import socket
import ssl
import struct
import threading
import time

import pytest

from src.proxy.manager import ProxyManager


def _checker():
    return ProxyManager.__new__(ProxyManager)


# 1. Password containing @ in host:port:user:pass --------------------
def test_parse_at_in_password_colon_format():
    p = ProxyManager.parse_proxy_line
    d = p("proxy.example:8080:user:p@ss")
    assert d == {"host": "proxy.example", "port": 8080, "type": "http",
                 "auth": "user:p@ss"}
    d = p("socks5://proxy.example:1080:user:p@ss:word")
    assert d["type"] == "socks5" and d["auth"] == "user:p@ss:word"
    # Email username in colon format is not the userinfo separator.
    d = p("proxy.example:8080:user@dom.example:pw")
    assert d["auth"] == "user@dom.example:pw"
    # Classic user:pass@host:port (incl. @ in password) still works.
    d = p("user:p@ss@proxy.example:8080")
    assert d["host"] == "proxy.example" and d["auth"] == "user:p@ss"
    d = p("[2001:db8::1]:8080:user:p@ss")
    assert d["host"] == "2001:db8::1" and d["auth"] == "user:p@ss"


# 6. Scheme-less SOCKS5 must not silently become HTTP ----------------
def test_parse_schemeless_socks5_preserved():
    from src.proxy.bulk_tools import parse_proxy_lines
    p = ProxyManager.parse_proxy_line
    assert p("socks5:proxy.example:1080:user:pw")["type"] == "socks5"
    assert p("socks5h:proxy.example:1080")["type"] == "socks5"
    assert p("socks5 proxy.example:1080")["type"] == "socks5"
    # Caller-declared default type is honoured for scheme-less lines.
    proxies, invalid = parse_proxy_lines(
        "proxy.example:1080:user:pw", default_type="socks5")
    assert invalid == 0 and proxies[0]["type"] == "socks5"
    # Explicit scheme wins over the default.
    proxies, _ = parse_proxy_lines(
        "http://proxy.example:8080", default_type="socks5")
    assert proxies[0]["type"] == "http"
    # Host literally named socks5 still parses as a host.
    assert p("socks5:1080")["host"] == "socks5"


# 7. URL-encoded username not silently mangled -----------------------
def test_parse_url_encoded_username():
    from src.proxy.bulk_tools import parse_proxy_lines
    proxies, invalid = parse_proxy_lines(
        "http://user%40dom.example:pw@proxy.example:8080")
    assert invalid == 0
    assert proxies[0]["username"] == "user@dom.example"
    assert proxies[0]["password"] == "pw"
    proxies, invalid = parse_proxy_lines(
        "proxy.example:8080:user%40dom.example:pw")
    assert invalid == 0
    assert proxies[0]["username"] == "user@dom.example"
    # %3A decodes to ':' which user:pass cannot represent: refused
    # as invalid, never silently split into user/name:pw.
    assert ProxyManager.parse_proxy_line(
        "http://user%3Aname:pw@proxy.example:8080") is None
    proxies, invalid = parse_proxy_lines(
        "http://user%3Aname:pw@proxy.example:8080")
    assert proxies == [] and invalid == 1
    assert ProxyManager.parse_proxy_line(
        "proxy.example:8080:user%3Aname:pw") is None


# 2. Bulk: neutral-probe OK is not dead/failed/unreachable -----------
def _bulk(tmp_path, checker):
    from src.proxy.bulk_tools import BulkProxyTools

    class _PM:
        _db_path = str(tmp_path / "p.db")

    class _Prof:
        def list(self):
            return []

    return BulkProxyTools(_PM(), _Prof(), checker=checker,
                          db_path=str(tmp_path / "p.db"))


_PROXY = {"host": "203.0.113.1", "port": 8080, "type": "http",
          "username": "u", "password": "p"}
_NEUTRAL = {"ok": True, "exit_ip": None, "latency_ms": 12,
            "error": None,
            "note": "HTTPS tunnel OK via neutral probe; geo unverified"}


def test_bulk_neutral_ok_not_failed(tmp_path):
    bt = _bulk(tmp_path, lambda p: dict(_NEUTRAL))
    out = bt.check_proxy(dict(_PROXY))
    assert out["verdict"] == "unstable"
    assert out["reason"] == "exit_unverified"
    assert out["tunnel_successes"] == 3
    assert out["exit_verified"] is False
    assert out["latency_ms"] == 12
    # Persisted verdict is not a dead verdict either.
    stored = bt.verdict_for(dict(_PROXY))
    assert stored["verdict"] == "unstable"
    assert stored["reason"] == "exit_unverified"


def test_bulk_neutral_mixed_and_partial(tmp_path):
    seq = [dict(_NEUTRAL),
           {"ok": True, "exit_ip": "5.6.7.8", "latency_ms": 9},
           dict(_NEUTRAL)]
    bt = _bulk(tmp_path, lambda p: seq.pop(0))
    out = bt.check_proxy(dict(_PROXY))
    assert out["verdict"] == "unstable"
    assert out["reason"] == "exit_unverified"
    assert out["exit_ip"] == "5.6.7.8"
    seq = [dict(_NEUTRAL), {"ok": False, "error": "timed out"},
           {"ok": False, "error": "timed out"}]
    bt = _bulk(tmp_path, lambda p: seq.pop(0))
    out = bt.check_proxy(dict(_PROXY))
    assert out["verdict"] == "unstable"  # tunnel proven once
    assert out["reason"] == "exit_unverified"


# 3. Free-proxy transparency check actually runs on the real path ----
def test_free_transparency_real_path_filters_direct_leak(monkeypatch):
    from src.proxy import free_fetcher
    import src.proxy.manager as mgrmod
    monkeypatch.setattr(
        free_fetcher, "fetch_free_proxies",
        lambda max_per_source=50: [
            {"host": "10.0.0.1", "port": 1, "type": "http"},
            {"host": "10.0.0.2", "port": 2, "type": "http"}])
    called = []
    monkeypatch.setattr(
        free_fetcher, "_direct_ip",
        lambda timeout=5: called.append(1) or "198.51.100.7")

    class _FakeMgr:
        def check_endpoint(self, host, port, ptype, timeout=5):
            exit_ip = ("198.51.100.7" if host.endswith(".1")
                       else "203.0.113.9")
            return {"ok": True, "latency_ms": 5, "exit_ip": exit_ip}

    monkeypatch.setattr(mgrmod, "ProxyManager", _FakeMgr)
    out = free_fetcher.fetch_and_test()  # checker=None: real path
    assert called, "direct-IP lookup never ran (dead code)"
    # Exit == direct (transparent/bypassed) dropped; clean kept.
    assert [r["host"] for r in out] == ["10.0.0.2"]
    assert out[0]["transparency_checked"] is True


# 4/5. Mock proxy servers ---------------------------------------------
def _tls_context(tmp_path):
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(
        NameOID.COMMON_NAME, "api.ipify.org")])
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
            .not_valid_after(datetime.datetime.now(datetime.timezone.utc)
                             + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName(
                [x509.DNSName(h) for h in (
                    "api.ipify.org", "httpbin.org", "icanhazip.com",
                    "checkip.amazonaws.com", "ipinfo.io",
                    "example.com")]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert_path), str(key_path))
    return ctx


def _serve(handler):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(50)

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handler, args=(conn,),
                             daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv


def _read_head(conn):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


@pytest.mark.parametrize("status", [502, 429])
def test_check_http_502_429_tries_tls_leg(tmp_path, monkeypatch, status):
    monkeypatch.setattr(ssl, "create_default_context",
                        lambda *a, **k: ssl._create_unverified_context())
    tls_ctx = _tls_context(tmp_path)
    requests = []

    def handle(conn):
        try:
            data = _read_head(conn)
            requests.append(data.split(b"\r\n", 1)[0])
            if data.startswith(b"CONNECT"):
                conn.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                tls = tls_ctx.wrap_socket(conn, server_side=True)
                tls.recv(4096)
                body = b'{"ip": "5.6.7.8"}'
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d"
                            b"\r\n\r\n%s" % (len(body), body))
                tls.close()
            else:
                conn.sendall(b"HTTP/1.1 %d X\r\nContent-Length: 0"
                             b"\r\n\r\n" % status)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    srv = _serve(handle)
    try:
        result = _checker().check_endpoint(
            "127.0.0.1", srv.getsockname()[1], "http", timeout=5,
            auth="u:p")
    finally:
        srv.close()
    assert result["ok"] is True, result
    assert result["exit_ip"] == "5.6.7.8"
    assert any(r.startswith(b"CONNECT api.ipify.org:443")
               for r in requests)


def test_check_socks5_0x05_tries_tls_leg(tmp_path, monkeypatch):
    monkeypatch.setattr(ssl, "create_default_context",
                        lambda *a, **k: ssl._create_unverified_context())
    tls_ctx = _tls_context(tmp_path)
    seen = []

    def handle(conn):
        try:
            greet = conn.recv(16)
            if 0x02 in greet[2:2 + greet[1]]:
                conn.sendall(b"\x05\x02")
                conn.recv(64)
                conn.sendall(b"\x01\x00")
            else:
                conn.sendall(b"\x05\x00")
            req = conn.recv(64)
            ln = req[4]
            host = req[5:5 + ln].decode()
            port = struct.unpack(">H", req[5 + ln:7 + ln])[0]
            seen.append((host, port))
            if port == 80:  # 0x05 general failure / refused
                conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00"
                             b"\x00\x00")
                return
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
            tls = tls_ctx.wrap_socket(conn, server_side=True)
            tls.recv(4096)
            body = b'{"ip": "5.6.7.8"}'
            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d"
                        b"\r\n\r\n%s" % (len(body), body))
            tls.close()
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    srv = _serve(handle)
    try:
        result = _checker().check_endpoint(
            "127.0.0.1", srv.getsockname()[1], "socks5", timeout=5,
            auth="u:p")
    finally:
        srv.close()
    assert result["ok"] is True, result
    assert result["exit_ip"] == "5.6.7.8"
    assert seen == [("api.ipify.org", 80), ("api.ipify.org", 443)]


def test_check_407_fail_fast_and_pinned_single_target():
    requests = []

    def handle(conn):
        try:
            data = _read_head(conn)
            if data:
                requests.append(data.split(b"\r\n", 1)[0])
            conn.sendall(b"HTTP/1.1 407 Proxy Authentication Required"
                         b"\r\nContent-Length: 0\r\n\r\n")
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    srv = _serve(handle)
    try:
        result = _checker().check_endpoint(
            "127.0.0.1", srv.getsockname()[1], "http", timeout=5,
            auth="u:wrong")
    finally:
        srv.close()
    assert result["ok"] is False
    assert len(requests) == 1  # no second target, no TLS leg

    requests.clear()

    def handle502(conn):
        try:
            data = _read_head(conn)
            if data:
                requests.append(data.split(b"\r\n", 1)[0])
            conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\n"
                         b"Content-Length: 0\r\n\r\n")
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    srv = _serve(handle502)
    try:
        result = _checker().check_endpoint(
            "127.0.0.1", srv.getsockname()[1], "http", timeout=5,
            auth="u:p", check_host="check.example", check_port=80)
    finally:
        srv.close()
    assert result["ok"] is False
    assert len(requests) == 1  # pinned: exactly the one target
    assert b"check.example" in requests[0]


# 5. Total duration bounded (~2x timeout, not 3-4x) -------------------
def test_check_total_duration_bounded():
    requests = []

    def handle(conn):
        try:
            data = _read_head(conn)
            line = data.split(b"\r\n", 1)[0]
            requests.append(line)
            if line.startswith(b"CONNECT example.com"):
                time.sleep(5)  # neutral probe stalls
                return
            if line.startswith(b"CONNECT"):
                time.sleep(0.09)  # each TLS echo target slow-fails
                conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\n"
                             b"Content-Length: 0\r\n\r\n")
                return
            time.sleep(0.2)  # each port-80 target slow-403s
            conn.sendall(b"HTTP/1.1 403 Forbidden\r\n"
                         b"Content-Length: 0\r\n\r\n")
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    srv = _serve(handle)
    try:
        started = time.monotonic()
        result = _checker().check_endpoint(
            "127.0.0.1", srv.getsockname()[1], "http", timeout=0.5,
            auth="u:p")
        elapsed = time.monotonic() - started
    finally:
        srv.close()
    assert result["ok"] is False
    # Plain (~0.4s) + TLS echoes (~0.45s) + neutral stall must be
    # cut at the 2x hard cap (1.0s), not extended per leg (~2s+).
    assert any(r.startswith(b"CONNECT example.com") for r in requests)
    assert elapsed < 1.4, elapsed
