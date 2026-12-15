#!/usr/bin/env python3
"""DNS provider fallback + research fixes (Dec 16 2026).

Root cause on Husnain's Windows PC: single-provider fail-closed
DoH — Quad9 unreachable through his Decodo exit bricked all
browsing (NS_ERROR_NET_EMPTY_RESPONSE). Resolution now walks a
provider chain through the upstream proxy, still fail-closed if
every provider fails, visited hostname never to upstream DNS.
"""

import asyncio
import base64
import json
import logging
import os
import socket
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401

PROXY = {"type": "socks5", "host": "127.0.0.1", "port": 9,
         "username": "u", "password": "p"}
CHAIN = [("Primary", "https://primary.example/dns-query"),
         ("Fallback", "https://fallback.example/dns-query"),
         ("Google (last resort)", "https://dns.google/dns-query")]


def _persona(**over):
    p = {"name": "germany", "os": "windows", "engine": "camoufox",
         "locale": "de-DE", "timezone": "Europe/Berlin",
         "proxy": dict(PROXY)}
    p.update(over)
    return p


def _resolver(chain=CHAIN, **kw):
    from src.proxy.dns_doh import DohResolver
    return DohResolver(dict(PROXY), chain=list(chain), **kw)


# -- chain composition / research fixes ------------------------------------

def test_de_provider_is_dnsforge_not_digitalcourage():
    from src.proxy.dns_doh import dns_plan
    plan = dns_plan(_persona())
    assert "blank.dnsforge.de" in plan["doh_url"]
    urls = [u for _label, u in plan["doh_chain"]]
    assert not any("digitalcourage" in u for u in urls)
    assert any("doh.ffmuc.net" in u for u in urls)
    # Google last, Quad9/Cloudflare before the German fallbacks.
    assert "dns.google" in urls[-1]
    assert urls.index("https://dns.quad9.net/dns-query") < \
        urls.index("https://cloudflare-dns.com/dns-query")


def test_mullvad_absent_and_se_uses_default_chain():
    from src.proxy.dns_doh import dns_plan
    plan = dns_plan(_persona(timezone="Europe/Stockholm",
                             locale="sv-SE"))
    assert plan["country"] == "SE"
    urls = [u for _label, u in plan["doh_chain"]]
    assert not any("mullvad" in u for u in urls)
    assert "quad9" in plan["doh_url"]  # default, no SE pin


def test_custom_url_first_then_chain():
    from src.proxy.dns_doh import dns_plan
    plan = dns_plan(_persona(
        dns_doh_url="https://dns.example/dns-query"))
    assert plan["doh_chain"][0][1] == "https://dns.example/dns-query"
    assert "dns.google" in plan["doh_chain"][-1][1]
    assert len(plan["doh_chain"]) > 2  # dead custom cannot brick


# -- fallback behaviour ------------------------------------------------------

def test_primary_fails_fallback_succeeds_with_logs(caplog):
    resolver = _resolver()
    calls = []

    async def fake_query(host, qtype):
        label = resolver._provider()["label"]
        calls.append(label)
        if label == "Primary":
            raise ConnectionResetError("reset")
        return (["93.184.216.34"], 60) if qtype == 1 else ([], 0)

    resolver._query = fake_query
    with caplog.at_level(logging.WARNING,
                         logger="src.proxy.dns_doh"):
        ips = asyncio.run(resolver.resolve_all("visited.example.com"))
    assert ips == ["93.184.216.34"]
    assert "Primary" in calls and "Fallback" in calls
    text = "\n".join(r.getMessage() for r in caplog.records)
    assert "[DNS] provider Primary failed through proxy: " \
        "ConnectionResetError; trying fallback" in text
    assert "[DNS] using fallback provider Fallback" in text
    assert "visited.example.com" not in text


def test_failed_provider_cools_down_then_retries():
    resolver = _resolver()
    calls = []
    primary_dead = {"yes": True}

    async def fake_query(host, qtype):
        label = resolver._provider()["label"]
        calls.append(label)
        if label == "Primary" and primary_dead["yes"]:
            raise ConnectionResetError("reset")
        return (["93.184.216.34"], 60) if qtype == 1 else ([], 0)

    resolver._query = fake_query
    asyncio.run(resolver.resolve_all("one.example.com"))
    calls.clear()
    # Within cooldown: primary not retried for the next hostname.
    asyncio.run(resolver.resolve_all("two.example.com"))
    assert "Primary" not in calls
    # Cooldown expired + primary healthy again: it is retried.
    primary_dead["yes"] = False
    resolver._providers[0]["cooldown_until"] = 0.0
    resolver._last_good = None
    calls.clear()
    asyncio.run(resolver.resolve_all("three.example.com"))
    assert calls[0] == "Primary"


def test_refused_falls_back_nxdomain_does_not():
    from src.proxy.dns_doh import _NxDomainError, _parse_answers

    def response(rcode):
        question = b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
        return struct.pack(">HHHHHH", 7, 0x8180 | rcode, 1, 0, 0, 0) \
            + question

    with pytest.raises(_NxDomainError):
        _parse_answers(response(3), 1, txid=7, qname="example.com")
    with pytest.raises(OSError) as refused:
        _parse_answers(response(5), 1, txid=7, qname="example.com")
    assert not isinstance(refused.value, _NxDomainError)
    assert "REFUSED" in str(refused.value)

    # REFUSED from primary (Quad9/FR shape) -> fallback answers.
    resolver = _resolver()
    seen = []

    async def refused_query(host, qtype):
        label = resolver._provider()["label"]
        seen.append(label)
        if label == "Primary":
            raise OSError("DoH DNS REFUSED rcode=5")
        return (["93.184.216.34"], 60) if qtype == 1 else ([], 0)

    resolver._query = refused_query
    assert asyncio.run(resolver.resolve_all("example.fr")) == \
        ["93.184.216.34"]
    assert "Fallback" in seen

    # NXDOMAIN is authoritative: fallback never consulted.
    resolver = _resolver()
    seen.clear()

    async def nx_query(host, qtype):
        seen.append(resolver._provider()["label"])
        raise _NxDomainError("NXDOMAIN (no such host)")

    resolver._query = nx_query
    with pytest.raises(OSError):
        asyncio.run(resolver.resolve_all("nope.example.com"))
    assert set(seen) == {"Primary"}


def test_private_only_answers_no_fallback():
    resolver = _resolver()
    seen = []

    async def private_query(host, qtype):
        seen.append(resolver._provider()["label"])
        return (["127.0.0.1"], 60) if qtype == 1 else \
            (["::1"], 60)

    resolver._query = private_query
    with pytest.raises(OSError):
        asyncio.run(resolver.resolve_all("rebind.example.com"))
    assert set(seen) == {"Primary"}


def test_all_providers_fail_closed_with_log(caplog):
    resolver = _resolver()

    async def dead_query(host, qtype):
        raise ConnectionResetError("reset")

    resolver._query = dead_query
    with caplog.at_level(logging.WARNING,
                         logger="src.proxy.dns_doh"):
        with pytest.raises(OSError):
            asyncio.run(resolver.resolve_all("visited.example.com"))
    text = "\n".join(r.getMessage() for r in caplog.records)
    assert "[DNS] DoH query failed" in text
    assert "visited.example.com" not in text
    # Every provider was tried (Google last) and is cooling down.
    assert all(p["cooldown_until"] > time.monotonic()
               for p in resolver._providers)


def test_total_budget_bounds_chain_walk():
    resolver = _resolver(timeout=6.0, total_budget=0.6)

    async def hang_query(host, qtype):
        await asyncio.sleep(30)
        return ["93.184.216.34"], 60

    resolver._query = hang_query
    started = time.time()
    with pytest.raises(OSError):
        asyncio.run(resolver.resolve_all("slow.example.com"))
    assert time.time() - started < 3.0


# -- hostname never reaches upstream CONNECT --------------------------------

def _doh_http_server(status=200):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            if status != 200:
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            q = parse_qs(urlparse(self.path).query)
            raw = base64.urlsafe_b64decode(q["dns"][0] + "==")
            txid = struct.unpack(">H", raw[:2])[0]
            off = 12
            while raw[off]:
                off += raw[off] + 1
            question = raw[12:off + 5]
            qtype = struct.unpack(">H", raw[off + 1:off + 3])[0]
            if qtype == 1:
                answer = b"\xc0\x0c" + struct.pack(
                    ">HHIH", 1, 1, 300, 4) + socket.inet_aton(
                        "93.184.216.34")
                body = struct.pack(">HHHHHH", txid, 0x8180, 1, 1,
                                   0, 0) + question + answer
            else:
                body = struct.pack(">HHHHHH", txid, 0x8180, 1, 0,
                                   0, 0) + question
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


def test_hostname_never_in_upstream_connect():
    """Capture upstream: CONNECT targets are provider hosts only,
    even when the primary provider fails and fallback answers."""
    from src.proxy.dns_doh import DohResolver

    dead = _doh_http_server(status=500)
    good = _doh_http_server(status=200)
    connects = []
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(50)

    def handle(conn):
        try:
            greeting = conn.recv(262)
            if greeting and 0x02 in greeting[2:]:
                conn.sendall(b"\x05\x02")
                conn.recv(262)
                conn.sendall(b"\x01\x00")
            else:
                conn.sendall(b"\x05\x00")
            head = conn.recv(4)
            if len(head) < 4:
                return
            atyp = head[3]
            if atyp == 0x03:
                ln = conn.recv(1)[0]
                target = conn.recv(ln)
                port = struct.unpack(">H", conn.recv(2))[0]
            elif atyp == 0x01:
                target = socket.inet_ntoa(conn.recv(4))
                port = struct.unpack(">H", conn.recv(2))[0]
                target = target.encode()
            else:
                return
            connects.append((target, port))
            up = socket.create_connection(("127.0.0.1", port),
                                          timeout=5)
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")

            def pipe(a, b):
                try:
                    while True:
                        data = a.recv(65536)
                        if not data:
                            break
                        b.sendall(data)
                except Exception:
                    pass
                finally:
                    try:
                        b.close()
                    except Exception:
                        pass

            threading.Thread(target=pipe, args=(conn, up),
                             daemon=True).start()
            pipe(up, conn)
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
    chain = [("Dead", "http://127.0.0.1:%d/dns-query"
              % dead.server_address[1]),
             ("Good", "http://127.0.0.1:%d/dns-query"
              % good.server_address[1])]
    resolver = DohResolver(
        {"type": "socks5", "host": "127.0.0.1",
         "port": srv.getsockname()[1],
         "username": "u", "password": "p"}, chain=chain)
    ips = asyncio.run(resolver.resolve_all("visited-secret.example.com"))
    assert ips == ["93.184.216.34"]
    assert connects, "upstream saw no CONNECT at all"
    for target, _port in connects:
        assert b"visited-secret" not in target
        assert target == b"127.0.0.1"  # provider host only
    dead.shutdown()
    good.shutdown()
    srv.close()


# -- Firefox prefs / policy ---------------------------------------------------

def test_firefox_socks5_remote_dns_pref_and_policy(tmp_path):
    from src.browser.launcher import (
        _fix_broken_search_engine, build_launch_kwargs)
    kwargs = build_launch_kwargs(_persona())
    prefs = kwargs["firefox_user_prefs"]
    assert prefs["network.proxy.socks_remote_dns"] is True
    assert prefs["network.proxy.socks5_remote_dns"] is True

    _fix_broken_search_engine(str(tmp_path))
    policies = json.loads(
        (tmp_path / "distribution" / "policies.json").read_text())
    inner = policies["policies"]
    assert inner["DNSOverHTTPS"] == {"Enabled": False,
                                     "Locked": True}
    assert inner["Proxy"]["UseProxyForDNS"] is True
