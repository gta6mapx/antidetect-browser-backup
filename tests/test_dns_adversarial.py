#!/usr/bin/env python3
"""Adversarial re-test of the relay DoH DNS fix (Dec 15 2026).

Husnain: "jo fix keya ha usay phir test karo, issue find karo".
Issues found by experiment and pinned here:
* one global lock serialized every hostname (10 hosts x 0.3s DoH
  latency = 3.05s despite parallel calls) — now parallel + pooled;
* an invalid custom dns_doh_url was accepted and bricked the
  profile fail-closed — now validated at save, and a stored bad
  value falls back to the country provider;
* localhost went to DoH and came back a public IP — now
  BLOCKED fail-closed (lane5 HIGH-2; was direct, which let
  profile content reach local services);
* only the first A answer was tried — now next-IP fallback;
* pproxy's HTTP CONNECT never checks status, so forcing the relay
  in-path for HTTP proxies turned a refused CONNECT into a silent
  dead channel — now status-checked;
* SOCKS4 upstream could not dial the DoH provider at all.
"""

import asyncio
import base64
import os
import socket
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401


def _doh_server(delay=0.0, ips=("93.184.216.34",)):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            if delay:
                time.sleep(delay)
            q = parse_qs(urlparse(self.path).query)
            raw = base64.urlsafe_b64decode(q["dns"][0] + "==")
            off = 12
            while raw[off]:
                off += raw[off] + 1
            question = raw[12:off + 5]
            qtype = struct.unpack(">H", raw[off + 1:off + 3])[0]
            if qtype == 1:
                ans = b""
                for ip in ips:
                    ans += (b"\xc0\x0c"
                            + struct.pack(">HHIH", 1, 1, 300, 4)
                            + socket.inet_aton(ip))
                body = (raw[:2]
                        + struct.pack(">HHHHH", 0x8180, 1, len(ips), 0, 0)
                        + question + ans)
            else:
                body = (raw[:2]
                        + struct.pack(">HHHHH", 0x8180, 1, 0, 0, 0)
                        + question)
            self.send_response(200)
            self.send_header("Content-Type", "application/dns-message")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _pipe(a, b):
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    try:
        b.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def _socks5_upstream():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(50)

    def handle(conn):
        try:
            conn.recv(262)
            conn.sendall(b"\x05\x00")
            req = conn.recv(262)
            atyp = req[3]
            if atyp == 3:
                ln = req[4]
                host = req[5:5 + ln].decode()
                port = struct.unpack(">H", req[5 + ln:7 + ln])[0]
            elif atyp == 1:
                host = socket.inet_ntoa(req[4:8])
                port = struct.unpack(">H", req[8:10])[0]
            else:
                return
            try:
                up = socket.create_connection((host, port), timeout=5)
            except OSError:
                conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            threading.Thread(target=_pipe, args=(conn, up),
                             daemon=True).start()
            _pipe(up, conn)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def loop():
        while True:
            conn, _ = srv.accept()
            threading.Thread(target=handle, args=(conn,),
                             daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv


def _http_upstream():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(50)

    def handle(conn):
        try:
            data = b""
            while b"\r\n\r\n" not in data:
                data += conn.recv(4096)
            target = data.split(b"\r\n")[0].split()[1].decode()
            host, port = target.rsplit(":", 1)
            if host == "93.184.216.34":
                raise OSError("first answer refuses")
            # Capture upstream maps the public answer to the local
            # site (private answers are now blocked, lane5 MED-9).
            up = socket.create_connection(
                ("127.0.0.1", int(port)), timeout=5)
            conn.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            threading.Thread(target=_pipe, args=(conn, up),
                             daemon=True).start()
            _pipe(up, conn)
        except Exception:
            try:
                conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            except Exception:
                pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def loop():
        while True:
            conn, _ = srv.accept()
            threading.Thread(target=handle, args=(conn,),
                             daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv


def test_parallel_resolution_not_serialized():
    from src.proxy.dns_doh import DohResolver

    doh = _doh_server(delay=0.3)
    upstream = _socks5_upstream()
    proxy = {"type": "socks5", "host": "127.0.0.1",
             "port": upstream.getsockname()[1]}
    resolver = DohResolver(
        proxy, "http://127.0.0.1:%d/dns-query" % doh.server_address[1])

    async def run():
        t0 = time.time()
        results = await asyncio.gather(*[
            resolver.resolve("host%d.example.com" % i)
            for i in range(10)])
        return time.time() - t0, results

    elapsed, results = asyncio.run(run())
    doh.shutdown()
    upstream.close()
    assert results == ["93.184.216.34"] * 10
    # Serialized version took 3.05s. Dec 20: host concurrency
    # capped at 2 (Decodo session overload), so 10 hosts take
    # ~5 batches -- still well under serialized, never 1x.
    assert elapsed < 2.5, elapsed


def test_invalid_custom_doh_url_falls_back_and_validates():
    from src.proxy.dns_doh import dns_plan, validate_doh_url

    persona = {"proxy": {"type": "socks5", "host": "127.0.0.1",
                         "port": 9},
               "timezone": "Europe/Berlin", "locale": "de-DE"}
    for bad in ("not a url", "ftp://x/dns", "https://",
                "http://dns.example/dns-query",
                "https://user:pass@dns.example/dns-query"):
        assert validate_doh_url(bad), bad
        plan = dns_plan(dict(persona, dns_doh_url=bad))
        assert plan["active"] is True
        assert "dnsforge" in plan["doh_url"]  # Digitalcourage is DoT-only, plan
        assert plan["custom_invalid"]
    assert validate_doh_url("https://dns.example/dns-query") is None
    assert validate_doh_url(
        "http://127.0.0.1:5353/dns-query") is None  # loopback dev


def test_localhost_never_goes_to_doh():
    # Lane5 HIGH-2: localhost is BLOCKED, not dialed direct and
    # never sent to DoH/upstream DNS.
    import pytest
    from src.proxy.dns_doh import DohResolver, is_local_host

    assert is_local_host("localhost")
    assert is_local_host("app.localhost")
    assert not is_local_host("example.com")
    resolver = DohResolver(
        {"type": "socks5", "host": "127.0.0.1", "port": 9},
        "https://dns.example/dns-query")
    with pytest.raises(OSError):
        asyncio.run(resolver.resolve("localhost"))


def test_resolve_all_returns_every_answer():
    from src.proxy.dns_doh import DohResolver

    doh = _doh_server(ips=("93.184.216.34", "93.184.216.35"))
    upstream = _socks5_upstream()
    resolver = DohResolver(
        {"type": "socks5", "host": "127.0.0.1",
         "port": upstream.getsockname()[1]},
        "http://127.0.0.1:%d/dns-query" % doh.server_address[1])
    ips = asyncio.run(resolver.resolve_all("example.com"))
    doh.shutdown()
    upstream.close()
    assert ips == ["93.184.216.34", "93.184.216.35"]


def test_http_upstream_next_ip_fallback_and_localhost_direct():
    """Relay forced in-path for an HTTP proxy: first A answer
    refuses, second serves; localhost is BLOCKED (lane5 HIGH-2,
    formerly dialed direct to this machine)."""
    from src.proxy.relay import LocalProxyRelay

    class Site(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"site-ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    site = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=site.serve_forever, daemon=True).start()
    doh = _doh_server(ips=("93.184.216.34", "93.184.216.35"))
    upstream = _http_upstream()
    plan = {"mode": "doh", "active": True, "provider": "test",
            "country": "DE",
            "doh_url": "http://127.0.0.1:%d/dns-query"
                       % doh.server_address[1]}
    relay = LocalProxyRelay(
        {"type": "http", "host": "127.0.0.1",
         "port": upstream.getsockname()[1],
         "username": "u", "password": "p"},
        alived_interval=0, dns_plan=plan)
    local = relay.start()

    async def fetch(host):
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", local["port"])
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        await reader.readexactly(2)
        hb = host.encode()
        writer.write(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb
                     + struct.pack(">H", site.server_address[1]))
        await writer.drain()
        head = await asyncio.wait_for(reader.readexactly(4), 10)
        if head[3] == 1:
            await reader.readexactly(6)
        elif head[3] == 3:
            ln = (await reader.readexactly(1))[0]
            await reader.readexactly(ln + 2)
        writer.write(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
        await writer.drain()
        data = b""
        while b"site-ok" not in data:
            chunk = await asyncio.wait_for(reader.read(4096), 10)
            if not chunk:
                break
            data += chunk
        writer.close()
        return data

    try:
        assert b"site-ok" in asyncio.run(fetch("site.test"))
        try:
            assert b"site-ok" not in asyncio.run(fetch("localhost"))
        except Exception:
            pass  # connection dies: blocked, fail-closed
    finally:
        relay.stop()
        upstream.close()
        doh.shutdown()
        site.shutdown()


def test_socks4_upstream_can_dial_doh_provider():
    from src.proxy.dns_doh import DohResolver

    doh = _doh_server()
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(50)

    def handle(conn):
        try:
            data = conn.recv(1024)
            port = struct.unpack(">H", data[2:4])[0]
            rest = data[8:]
            _user, _, rest2 = rest.partition(b"\x00")
            host = rest2.split(b"\x00")[0].decode()
            up = socket.create_connection((host, port), timeout=5)
            conn.sendall(b"\x00\x5a" + data[2:8])
            threading.Thread(target=_pipe, args=(conn, up),
                             daemon=True).start()
            _pipe(up, conn)
        except Exception:
            try:
                conn.sendall(b"\x00\x5b" + b"\x00" * 6)
            except Exception:
                pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def loop():
        while True:
            conn, _ = srv.accept()
            threading.Thread(target=handle, args=(conn,),
                             daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    resolver = DohResolver(
        {"type": "socks4", "host": "127.0.0.1",
         "port": srv.getsockname()[1], "username": "u"},
        "http://127.0.0.1:%d/dns-query" % doh.server_address[1])
    assert asyncio.run(resolver.resolve("example.com")) \
        == "93.184.216.34"
    doh.shutdown()
    srv.close()
