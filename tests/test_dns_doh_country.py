#!/usr/bin/env python3
"""DNS country fix (whoer DNS Singapore on two German proxies).

Browser-native DoH cannot fix resolver country behind a SOCKS proxy
(VM CONNECT capture: Camoufox TRR prefs produce no DoH connection
through the proxy; Chromium disables Secure DNS with a proxy), so
the local relay resolves CONNECT hostnames via a country-matched
DoH provider carried through the upstream proxy, fail-closed.
"""

import base64
import os
import socket
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401


def _persona(**over):
    p = {"name": "germany", "os": "windows", "engine": "camoufox",
         "locale": "de-DE", "timezone": "Europe/Berlin",
         "proxy": {"type": "socks5", "host": "127.0.0.1", "port": 9,
                   "username": "u", "password": "p"}}
    p.update(over)
    return p


def test_dns_plan_country_providers():
    from src.proxy.dns_doh import dns_plan

    plan = dns_plan(_persona())
    assert plan["active"] is True
    assert plan["country"] == "DE"
    assert "dnsforge" in plan["doh_url"]  # Digitalcourage is DoT-only

    plan = dns_plan(_persona(timezone="America/New_York",
                             locale="en-US"))
    assert plan["country"] == "US"
    assert "quad9" in plan["doh_url"]  # anycast via proxy exit

    # proxy mode = legacy upstream resolver, no interception
    assert dns_plan(_persona(dns_mode="proxy"))["active"] is False
    # no proxy = nothing to carry DoH through, stays off
    assert dns_plan(_persona(proxy=None))["active"] is False
    # custom endpoint wins
    plan = dns_plan(_persona(dns_doh_url="https://dns.example/dns-query"))
    assert plan["doh_url"] == "https://dns.example/dns-query"
    # preference default applies when persona has no mode
    assert dns_plan(_persona(), default_mode="proxy")["active"] is False


def test_relay_needed_for_doh_without_auth():
    from src.proxy.dns_doh import dns_plan
    from src.proxy.relay import needs_relay, relay_needed

    proxy = {"type": "socks5", "host": "127.0.0.1", "port": 9}
    assert needs_relay(proxy) is False
    plan = dns_plan(_persona(proxy=proxy))
    assert relay_needed(proxy, plan) is True
    assert relay_needed(proxy, dns_plan(
        _persona(proxy=proxy, dns_mode="proxy"))) is False


def _doh_server(ip="93.184.216.34"):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            q = parse_qs(urlparse(self.path).query)
            raw = base64.urlsafe_b64decode(q["dns"][0] + "==")
            off = 12
            while raw[off]:
                off += raw[off] + 1
            question = raw[12:off + 5]
            qtype = struct.unpack(">H", raw[off + 1:off + 3])[0]
            if qtype == 1:
                answer = (b"\xc0\x0c"
                          + struct.pack(">HHIH", 1, 1, 300, 4)
                          + socket.inet_aton(ip))
                body = (raw[:2]
                        + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
                        + question + answer)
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

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _upstream_capture():
    connects = []

    def handle(conn):
        try:
            data = conn.recv(262)
            if data and 0x02 in data[2:]:
                conn.sendall(b"\x05\x02")
                conn.recv(262)
                conn.sendall(b"\x01\x00")
            else:
                conn.sendall(b"\x05\x00")
            req = conn.recv(262)
            atyp = req[3]
            if atyp == 0x03:
                ln = req[4]
                host = req[5:5 + ln].decode()
                port = int.from_bytes(req[5 + ln:7 + ln], "big")
            elif atyp == 0x01:
                host = socket.inet_ntoa(req[4:8])
                port = int.from_bytes(req[8:10], "big")
            else:
                return
            connects.append("%s:%d" % (host, port))
            try:
                up = socket.create_connection((host, port), timeout=5)
            except OSError:
                conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")

            def pipe(a, b):
                try:
                    while True:
                        d = a.recv(65536)
                        if not d:
                            break
                        b.sendall(d)
                except OSError:
                    pass

            threading.Thread(target=pipe, args=(conn, up),
                             daemon=True).start()
            pipe(up, conn)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(50)

    def accept_loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(conn,),
                             daemon=True).start()

    threading.Thread(target=accept_loop, daemon=True).start()
    return srv, connects


def test_relay_resolves_via_doh_upstream_sees_ip_only():
    from src.proxy.relay import LocalProxyRelay

    doh = _doh_server()
    upstream, connects = _upstream_capture()
    proxy = {"type": "socks5", "host": "127.0.0.1",
             "port": upstream.getsockname()[1],
             "username": "u", "password": "p"}
    plan = {"mode": "doh", "active": True, "provider": "test",
            "country": "DE",
            "doh_url": "http://127.0.0.1:%d/dns-query"
                       % doh.server_address[1]}
    relay = LocalProxyRelay(proxy, alived_interval=0, dns_plan=plan)
    local = relay.start()
    try:
        client = socket.create_connection(
            ("127.0.0.1", local["port"]), timeout=10)
        client.sendall(b"\x05\x01\x00")
        assert client.recv(2) == b"\x05\x00"
        host = b"example.com"
        client.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host
                       + struct.pack(">H", 443))
        client.recv(262)
        deadline = time.time() + 10
        while time.time() < deadline and not any(
                c.startswith("93.184.216.34") for c in connects):
            time.sleep(0.1)
        client.close()
    finally:
        relay.stop()
        upstream.close()
        doh.shutdown()
    assert not any("example.com" in c for c in connects), connects
    assert any(c.startswith("93.184.216.34") for c in connects), connects


def test_doh_failure_is_fail_closed():
    """Dead DoH endpoint: connection dies, hostname never falls
    back to the upstream resolver."""
    from src.proxy.relay import LocalProxyRelay

    upstream, connects = _upstream_capture()
    proxy = {"type": "socks5", "host": "127.0.0.1",
             "port": upstream.getsockname()[1],
             "username": "u", "password": "p"}
    plan = {"mode": "doh", "active": True, "provider": "test",
            "country": "DE",
            "doh_url": "http://127.0.0.1:9/dns-query"}
    relay = LocalProxyRelay(proxy, alived_interval=0, dns_plan=plan)
    local = relay.start()
    try:
        client = socket.create_connection(
            ("127.0.0.1", local["port"]), timeout=10)
        client.sendall(b"\x05\x01\x00")
        client.recv(2)
        host = b"example.com"
        client.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host
                       + struct.pack(">H", 443))
        client.settimeout(5)
        try:
            client.recv(262)
            # pproxy replies optimistically; the channel must then
            # die without any upstream CONNECT for the hostname.
            time.sleep(2)
        except OSError:
            pass
        client.close()
    finally:
        relay.stop()
        upstream.close()
    assert not any("example.com" in c for c in connects), connects


def test_camoufox_doh_policy_and_chromium_args(monkeypatch):
    import json
    import tempfile

    import src.browser.launcher as launcher
    from src.engines.patchright_engine import build_context_kwargs

    with tempfile.TemporaryDirectory() as tmp:
        launcher._fix_broken_search_engine(tmp)
        with open(os.path.join(tmp, "distribution",
                               "policies.json")) as fh:
            policies = json.load(fh)["policies"]
        assert policies["DNSOverHTTPS"] == {
            "Enabled": False, "Locked": True}

    kwargs = build_context_kwargs({
        "name": "germany", "os": "windows", "engine": "patchright",
        "user_agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                       "AppleWebKit/537.36 (KHTML, like Gecko) "
                       "Chrome/153.0.0.0 Safari/537.36"),
        "platform": "Win32", "locale": "de-DE",
        "timezone": "Europe/Berlin",
        "proxy": {"type": "socks5", "host": "127.0.0.1", "port": 9}})
    # Merged with the driver's list (lane 4): a bare flag would
    # clobber it and re-enable MediaRouter LAN discovery.
    flags = [a for a in kwargs["args"]
             if a.startswith("--disable-features=")]
    assert len(flags) == 1
    features = flags[0].split("=", 1)[1].split(",")
    assert {"DnsOverHttps", "AsyncDns", "MediaRouter",
            "DialMediaRouteProvider"} <= set(features)
