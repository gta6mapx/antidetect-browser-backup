"""Regression tests: proxy health must be honest.

Bug (reported Oct 2026): a proxy whose endpoint accepted TCP connections
but could not carry any proxy traffic was reported ``ok: True`` by
check_endpoint ("TCP ok, HTTP failed"), so the sticky pool showed
10/10 healthy green while the browser could not load a single page
through it. Also, test_with_latency read the stored type from the
wrong dict key ("ptype" instead of "type"), so every proxy was
primarily tested as HTTP.
"""

import json
import socket
import threading

import pytest

from src.proxy.manager import ProxyManager


def _serve(handler):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(5)

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handler, args=(conn,),
                             daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return port


def _garbage(conn):
    try:
        conn.settimeout(3)
        conn.recv(4096)
        conn.sendall(b"GARBAGE NOT A PROXY\r\n\r\n")
    except Exception:
        pass
    finally:
        conn.close()


def _real_http_proxy(conn):
    try:
        conn.settimeout(3)
        conn.recv(4096)
        body = json.dumps({"origin": "1.2.3.4"}).encode()
        conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n"
                     b"Content-Length: " + str(len(body)).encode()
                     + b"\r\n\r\n" + body)
    except Exception:
        pass
    finally:
        conn.close()


@pytest.fixture()
def manager(tmp_path):
    return ProxyManager(db_path=str(tmp_path / "p.db"))


def test_tcp_only_endpoint_is_not_ok(manager):
    """Endpoint accepts TCP but is not a proxy -> ok must be False."""
    port = _serve(_garbage)
    r = manager.check_endpoint("127.0.0.1", port, "http", timeout=5)
    assert r["ok"] is False
    assert r["exit_ip"] is None
    assert "TCP ok" in (r["error"] or "")


def test_working_proxy_is_ok(manager):
    port = _serve(_real_http_proxy)
    r = manager.check_endpoint("127.0.0.1", port, "http", timeout=5)
    assert r["ok"] is True
    assert r["exit_ip"] == "1.2.3.4"


def test_with_latency_uses_stored_type_and_self_heals(manager):
    """Stored as socks5 but actually HTTP: the test must detect HTTP and
    update the stored type so browser launches use the working protocol."""
    port = _serve(_real_http_proxy)
    manager.add("px", "127.0.0.1", port, ptype="socks5")
    r = manager.test_with_latency("px")
    assert r["ok"] is True
    assert r.get("detected_type") == "http"
    assert r.get("type_updated") == "http"
    assert manager.get("px")["type"] == "http"


def test_with_latency_dead_proxy_not_ok(manager):
    port = _serve(_garbage)
    manager.add("dead", "127.0.0.1", port, ptype="http")
    r = manager.test_with_latency("dead")
    assert r["ok"] is False
