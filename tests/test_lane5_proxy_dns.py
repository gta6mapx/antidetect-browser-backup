#!/usr/bin/env python3
"""Lane5 master-scan regressions: proxy/relay/DNS/geo.

Capture experiments (recording upstreams) + unit pins for the
fail-closed defaults: no local DNS leak, no silent direct, no
loopback/private target, no unauthenticated dial.
"""

import asyncio
import socket
import struct
import threading
import time

import pytest


def _persona(**over):
    p = {"name": "germany", "locale": "de-DE",
         "timezone": "Europe/Berlin",
         "proxy": {"type": "socks5", "host": "203.0.113.9",
                   "port": 1080, "username": "u", "password": "p"}}
    p.update(over)
    return p


# HIGH-1 -----------------------------------------------------------------
def test_socks4_proxy_mode_forces_doh_and_userid_only():
    from src.proxy.dns_doh import dns_plan
    from src.proxy.relay import _upstream_uri

    proxy = {"type": "socks4", "host": "203.0.113.9", "port": 1080,
             "username": "user1", "password": "secretpw"}
    plan = dns_plan(_persona(proxy=proxy, dns_mode="proxy"))
    assert plan["active"] is True
    assert plan["effective_mode"] == "doh"
    assert plan["forced_doh_reason"]
    uri = _upstream_uri(proxy)
    assert uri.endswith("#user1"), uri
    assert "secretpw" not in uri


# HIGH-3 / MED-5 ----------------------------------------------------------
def test_locale_region_bcp47_and_tz_real():
    from src.proxy.dns_doh import locale_region, persona_country

    assert locale_region("de-DE-u-co-phonebk") == "DE"
    assert locale_region("es-419") is None
    assert locale_region("zh-Hant-TW") == "TW"
    assert locale_region("en_US") == "US"
    # timezone_mode=real: stored Berlin tz must not pick DE DNS.
    assert persona_country(_persona(
        timezone_mode="real", locale="en-US")) == "US"


def test_anycast_labelled_not_guaranteed_and_doh_no_proxy_warns():
    from src.proxy.dns_doh import dns_plan

    plan = dns_plan(_persona(timezone="America/New_York",
                             locale="en-US"))
    assert plan["country"] == "US"
    assert plan["country_guaranteed"] is False
    assert any("not country-pinned" in w for w in plan["warnings"])
    plan = dns_plan(_persona(proxy=None, dns_mode="doh"))
    assert plan["active"] is False
    assert any("no proxy" in w for w in plan["warnings"])


def test_launch_dns_plan_exit_geo_and_default_mode():
    from src.proxy.dns_doh import launch_dns_plan

    # Stored DE persona, actual US exit -> US plan (HIGH-3).
    plan = launch_dns_plan(
        _persona(), exit_resolver=lambda p: {"country": "US"})
    assert plan["country"] == "US"
    assert plan["country_source"] == "exit"
    # Operator default threads through (MED-5).
    plan = launch_dns_plan(_persona(), default_mode="proxy",
                           exit_resolver=lambda p: {"country": "US"})
    assert plan["active"] is False
    # Unresolved exit: stored plan + explicit unverified warning.
    plan = launch_dns_plan(_persona(), exit_resolver=lambda p: None)
    assert plan["country"] == "DE"
    assert any("could not be verified" in w for w in plan["warnings"])


# MED-4 capture: 407 with "200" in reason is NOT a tunnel ----------------
def test_http_connect_407_with_200_in_reason_refused():
    from src.proxy.dns_doh import _dial_upstream, http_status_code

    assert http_status_code(b"HTTP/1.1 407 Auth Required 200") == 407
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)

    def handle():
        conn, _ = srv.accept()
        conn.recv(4096)
        conn.sendall(b"HTTP/1.1 407 Proxy Authentication "
                     b"Required 200\r\n\r\nECHO")
        time.sleep(0.2)
        conn.close()

    threading.Thread(target=handle, daemon=True).start()
    proxy = {"type": "http", "host": "127.0.0.1",
             "port": srv.getsockname()[1]}
    with pytest.raises(OSError):
        asyncio.run(_dial_upstream(proxy, "example.com", 443,
                                   timeout=5))
    srv.close()


# HIGH-2 / MED-9 ----------------------------------------------------------
def test_blocked_targets_and_private_answers():
    from src.proxy.dns_doh import DohResolver, is_blocked_target

    for host in ("localhost", "app.localhost", "127.0.0.1", "::1",
                 "10.0.0.5", "192.168.1.1", "169.254.1.1",
                 "printer.lan", "intranet.local", "host.internal",
                 "printer"):
        assert is_blocked_target(host), host
    for host in ("example.com", "93.184.216.34"):
        assert not is_blocked_target(host), host

    resolver = DohResolver(
        {"type": "socks5", "host": "127.0.0.1", "port": 9},
        "https://dns.example/dns-query")

    async def fake_query(host, qtype):
        if qtype == 1:
            return ["127.0.0.1"], 60  # rebinding answer
        return ["2606:4700:4700::1111"], 60

    resolver._query = fake_query
    assert asyncio.run(resolver.resolve_all("example.com")) == [
        "2606:4700:4700::1111"]
    with pytest.raises(OSError):
        asyncio.run(resolver.resolve_all("printer.lan"))


def test_relay_capture_blocked_targets_never_reach_upstream():
    """Recording SOCKS5 upstream: localhost/127/printer.lan via the
    relay produce zero upstream CONNECTs for those targets."""
    from src.proxy.relay import LocalProxyRelay

    connects = []
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(50)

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
            connects.append(req)
            conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
        except Exception:
            pass
        finally:
            conn.close()

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(conn,),
                             daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    proxy = {"type": "socks5", "host": "127.0.0.1",
             "port": srv.getsockname()[1],
             "username": "u", "password": "p"}
    relay = LocalProxyRelay(proxy, alived_interval=0)
    local = relay.start()
    try:
        for host in (b"localhost", b"127.0.0.1", b"printer.lan"):
            client = socket.create_connection(
                ("127.0.0.1", local["port"]), timeout=5)
            client.sendall(b"\x05\x01\x00")
            client.recv(2)
            client.sendall(b"\x05\x01\x00\x03" + bytes([len(host)])
                           + host + struct.pack(">H", 80))
            client.settimeout(3)
            try:
                client.recv(262)
            except OSError:
                pass
            client.close()
        time.sleep(0.5)
    finally:
        relay.stop()
        srv.close()
    blob = b"".join(connects)
    assert b"localhost" not in blob
    assert b"printer" not in blob
    assert socket.inet_aton("127.0.0.1") not in blob


# MED-10 / MED-11 / MED-13 / LOW-15 ---------------------------------------
def test_password_only_rejected_all_types():
    from src.proxy.relay import proxy_auth_string, \
        validate_proxy_credentials

    for ptype in ("http", "https", "socks5", "socks4"):
        with pytest.raises(ValueError, match="password but no username"):
            validate_proxy_credentials(
                {"type": ptype, "username": None, "password": "pw"})
        with pytest.raises(ValueError):
            proxy_auth_string({"type": ptype, "password": "pw"})


def _dns_response(qname="example.com", qtype=1, flags=0x8180,
                  owner=b"\xc0\x0c", rdlen=4, rdata=None,
                  question_name=None):
    def encode(name):
        return b"".join(bytes([len(x)]) + x.encode()
                        for x in name.split(".")) + b"\x00"
    question = encode(question_name or qname) + struct.pack(
        ">HH", qtype, 1)
    if rdata is None:
        rdata = socket.inet_aton("93.184.216.34")
    answer = owner + struct.pack(">HHIH", qtype, 1, 300, rdlen) + rdata
    return (struct.pack(">HHHHHH", 7, flags, 1, 1, 0, 0)
            + question + answer)


def test_doh_response_validation():
    from src.proxy.dns_doh import _parse_answers

    ok = _parse_answers(_dns_response(), 1, txid=7,
                        qname="example.com")
    assert ok[0] == ["93.184.216.34"]
    # QR clear / TC set
    for flags in (0x0180, 0x8380):
        with pytest.raises(OSError):
            _parse_answers(_dns_response(flags=flags), 1, txid=7,
                           qname="example.com")
    # question mismatch
    with pytest.raises(OSError):
        _parse_answers(_dns_response(question_name="other.com"), 1,
                       txid=7, qname="example.com")
    # answer owner outside CNAME chain
    evil = b"\x04evil\x03com\x00"
    with pytest.raises(OSError):
        _parse_answers(_dns_response(owner=evil), 1, txid=7,
                       qname="example.com")
    # A query with 16-byte rdata
    with pytest.raises(OSError):
        _parse_answers(_dns_response(rdlen=16, rdata=b"\x00" * 15
                                     + b"\x01"), 1, txid=7,
                       qname="example.com")


def test_udp_domain_targets_dropped():
    from src.proxy.relay import LocalProxyRelay

    relay = LocalProxyRelay(
        {"type": "socks5", "host": "127.0.0.1", "port": 9,
         "username": "u", "password": "p"}, alived_interval=0)

    class FakeRemote:
        def prepare_connection(self, *a):
            raise AssertionError

        def udp_prepare_connection(self, host, port, data):
            return b"wrapped:" + data

    remote = FakeRemote()
    relay._install_target_guard(remote)
    with pytest.raises(OSError):
        remote.udp_prepare_connection("example.com", 53, b"x")
    with pytest.raises(OSError):
        remote.udp_prepare_connection("127.0.0.1", 53, b"x")
    assert remote.udp_prepare_connection(
        "93.184.216.34", 53, b"x") == b"wrapped:x"


def test_a_aaaa_race_not_serialized():
    from src.proxy.dns_doh import DohResolver

    resolver = DohResolver(
        {"type": "socks5", "host": "127.0.0.1", "port": 9},
        "https://dns.example/dns-query", timeout=5)

    async def slow_a(host, qtype):
        await asyncio.sleep(0.6 if qtype == 1 else 0.05)
        return (["93.184.216.34"], 60) if qtype == 1 else \
            (["2606:4700:4700::1111"], 60)

    resolver._query = slow_a
    started = time.time()
    ips = asyncio.run(resolver.resolve_all("example.com"))
    elapsed = time.time() - started
    # Dec 20 detailed: A-first only (AAAA doubled upstream dials
    # and was never used when A existed); A answer wins.
    assert ips == ["93.184.216.34"]
    assert elapsed < 0.9, elapsed


# MED-6/7/8 capture: fake HTTP proxy --------------------------------------
def _fake_http_proxy(responder):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(50)
    requests = []

    def handle(conn):
        try:
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            requests.append(data)
            responder(conn, data)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(conn,),
                             daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv, requests


def _checker():
    from src.proxy.manager import ProxyManager
    return ProxyManager.__new__(ProxyManager)


def test_check_endpoint_chunked_decoded_and_origin_last():
    body = b'{"origin": "1.2.3.4, 5.6.7.8"}'
    chunked = (b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body))

    def respond(conn, data):
        conn.sendall(b"HTTP/1.1 200 OK\r\n"
                     b"Transfer-Encoding: chunked\r\n\r\n" + chunked)

    srv, _ = _fake_http_proxy(respond)
    try:
        result = _checker().check_endpoint(
            "127.0.0.1", srv.getsockname()[1], "http", timeout=5,
            auth="u:p", check_host="check.example", check_port=80)
    finally:
        srv.close()
    assert result["ok"] is True, result
    assert result["exit_ip"] == "5.6.7.8"  # last, not XFF-first
    assert result["transparent_xff"] is True


def test_check_endpoint_403_target_falls_back_not_auth():
    def respond(conn, data):
        if b"ipify" in data:
            conn.sendall(b"HTTP/1.1 403 Forbidden\r\n"
                         b"Content-Length: 0\r\n\r\n")
        else:
            body = b'{"ip": "5.6.7.8"}'
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d"
                         b"\r\n\r\n%s" % (len(body), body))

    srv, requests = _fake_http_proxy(respond)
    try:
        result = _checker().check_endpoint(
            "127.0.0.1", srv.getsockname()[1], "http", timeout=5,
            auth="u:p")
    finally:
        srv.close()
    assert result["ok"] is True, result
    assert len(requests) == 2  # 403 fell back to second target
    from src.proxy.bulk_tools import _classify_reason
    assert _classify_reason("proxy replied HTTP/1.1 403") == \
        "target_blocked"
    assert _classify_reason("proxy replied HTTP/1.1 407") == "auth"


def test_check_endpoint_slow_drip_total_deadline():
    def respond(conn, data):
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n")
        for _ in range(20):
            conn.sendall(b"x")
            time.sleep(0.4)

    srv, _ = _fake_http_proxy(respond)
    try:
        started = time.time()
        result = _checker().check_endpoint(
            "127.0.0.1", srv.getsockname()[1], "http", timeout=1,
            auth="u:p", check_host="check.example", check_port=80)
        elapsed = time.time() - started
    finally:
        srv.close()
    assert result["ok"] is False
    assert elapsed < 2.5, elapsed  # was 15.4s in the audit


# MED-12 / LOW-16 ----------------------------------------------------------
def test_update_purges_health_and_username_encrypted(tmp_path):
    import sqlite3
    from src.proxy.manager import ProxyManager

    mgr = ProxyManager(db_path=str(tmp_path / "proxies.db"))
    mgr.add("px", "203.0.113.9", 1080, username="user1",
            password="pw", ptype="socks5")
    mgr.sticky_pool.record_result("px", True)
    assert mgr.sticky_pool.health("px")["successes"] == 1
    mgr.update("px", host="203.0.113.10", port=1081,
               username="user2", password="pw2")
    health = mgr.sticky_pool.health("px")
    assert health["successes"] == 0 and health["checked"] is False
    assert mgr.get("px")["username"] == "user2"
    raw = sqlite3.connect(str(tmp_path / "proxies.db")).execute(
        "SELECT username, password FROM proxies").fetchone()
    assert raw[0].startswith("enc:") and "user2" not in raw[0]
    assert raw[1].startswith("enc:")


def test_validate_proxy_host_and_identity_hash():
    from src.proxy.bulk_tools import (identity_hash,
                                      legacy_identity_hash,
                                      public_proxy)
    from src.proxy.manager import validate_proxy_host

    assert validate_proxy_host("my_proxy.example.com") == \
        "my_proxy.example.com"
    assert validate_proxy_host("münchen.example").startswith("xn--")
    with pytest.raises(ValueError):
        validate_proxy_host("999.999.999.999")
    proxy = {"type": "http", "host": "203.0.113.9", "port": 8080,
             "username": "user1", "password": "pw"}
    assert identity_hash(proxy) != legacy_identity_hash(proxy)
    assert "username" not in public_proxy(proxy)


# MED-14 / LOW-16 geo ------------------------------------------------------
def test_geoip_registered_country_fallback(monkeypatch):
    import src.proxy.geoip as geoip

    class Country:
        def __init__(self, iso, name):
            self.iso_code, self.name = iso, name

    class Resp:
        country = Country(None, None)
        registered_country = Country("DE", "Germany")
        represented_country = Country(None, None)

        class city:
            name = "Frankfurt"

        class location:
            time_zone = "Europe/Berlin"
            latitude, longitude = 50.1, 8.6

    class Reader:
        def city(self, ip):
            return Resp()

    monkeypatch.setattr(geoip, "_reader", Reader())
    monkeypatch.setattr(geoip, "_reader_mtime",
                        __import__("os").path.getmtime(geoip._DB_PATH)
                        if __import__("os").path.exists(geoip._DB_PATH)
                        else None)
    monkeypatch.setattr(geoip, "_reader_failed_mtime", None)
    out = geoip.lookup("203.0.113.9")
    assert out["country_code"] == "DE"
    assert out["country_source"] == "registered_country"


def test_geosync_uncovered_country_and_geo_check_unverified():
    from src.proxy.geo_check import assess_geo
    from src.proxy.geosync import suggest_locale, suggest_timezone

    assert suggest_timezone("AD") == "Europe/Andorra"
    assert suggest_locale("AD") == "ca-AD"
    assert suggest_locale("ZZ") == "en-ZZ"
    result = assess_geo({}, "5.6.7.8",
                        {"country_code": "DE",
                         "timezone": "Europe/Berlin"})
    assert result["status"] == "warn"
    assert any("not verified" in w for w in result["warnings"])


def test_free_fetch_transparency_filter(monkeypatch):
    import src.proxy.free_fetcher as ff

    monkeypatch.setattr(ff, "fetch_free_proxies", lambda **kw: [
        {"host": "203.0.113.1", "port": 8080, "type": "http"},
        {"host": "203.0.113.2", "port": 8080, "type": "http"},
        {"host": "203.0.113.3", "port": 8080, "type": "http"},
    ])

    def checker(host, port, ptype, timeout):
        exits = {"203.0.113.1": ("9.9.9.9", False),
                 "203.0.113.2": ("1.2.3.4", False),   # == direct
                 "203.0.113.3": ("8.8.8.8", True)}    # XFF chain
        exit_ip, transparent = exits[host]
        return {"ok": True, "latency_ms": 10, "exit_ip": exit_ip,
                "transparent_xff": transparent}

    out = ff.fetch_and_test(checker=checker,
                            direct_ip_fn=lambda: "1.2.3.4")
    assert [p["host"] for p in out] == ["203.0.113.1"]
    assert out[0]["transparency_checked"] is True


# Dec 16 Windows empty-page: auth-method offer + loud DoH failure --------
def _socks5_capture_server(choose_no_auth_if_offered=True,
                           force_no_auth=False):
    """Mock upstream: picks no-auth when offered (Decodo-style
    IP-whitelist OR user/pass), else does user/pass auth, then
    refuses CONNECT when unauthenticated / accepts when authed."""
    seen = {}
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)

    def handle():
        conn, _ = srv.accept()
        greet = conn.recv(16)
        seen["greeting"] = greet
        methods = list(greet[2:2 + greet[1]])
        if force_no_auth or (choose_no_auth_if_offered
                             and 0x00 in methods):
            conn.sendall(b"\x05\x00")
            seen["connect"] = conn.recv(64)
            conn.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
        else:
            conn.sendall(b"\x05\x02")
            seen["auth"] = conn.recv(64)
            conn.sendall(b"\x01\x00")
            seen["connect"] = conn.recv(64)
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
            conn.sendall(b"HELLO")
        time.sleep(0.2)
        conn.close()

    threading.Thread(target=handle, daemon=True).start()
    return srv, seen


def test_dial_upstream_offers_only_userpass_when_credentials():
    from src.proxy.dns_doh import _dial_upstream

    srv, seen = _socks5_capture_server()
    proxy = {"type": "socks5", "host": "127.0.0.1",
             "port": srv.getsockname()[1],
             "username": "user1", "password": "secretpw"}

    async def main():
        reader, writer = await _dial_upstream(
            proxy, "dns.quad9.net", 443, timeout=5)
        data = await asyncio.wait_for(reader.read(5), 5)
        writer.close()
        return data

    assert asyncio.run(main()) == b"HELLO"
    # Only 0x02 offered: upstream cannot pick no-auth and then
    # refuse CONNECT with credentials never sent.
    assert seen["greeting"] == b"\x05\x01\x02"
    assert seen["auth"] == b"\x01\x05user1\x08secretpw"
    srv.close()


def test_dial_upstream_refuses_no_auth_choice_with_credentials():
    from src.proxy.dns_doh import _dial_upstream

    srv, seen = _socks5_capture_server(force_no_auth=True)
    proxy = {"type": "socks5", "host": "127.0.0.1",
             "port": srv.getsockname()[1],
             "username": "user1", "password": "secretpw"}
    with pytest.raises(OSError, match="method refused"):
        asyncio.run(_dial_upstream(proxy, "dns.quad9.net", 443,
                                   timeout=5))
    assert not seen.get("connect")  # never dialed unauthenticated
    srv.close()


def test_doh_failure_logged_once_per_kind_without_hostname(caplog):
    import logging

    from src.proxy.dns_doh import DohResolver

    resolver = DohResolver(
        {"type": "socks5", "host": "127.0.0.1", "port": 9,
         "username": "u", "password": "p"},
        "https://dns.quad9.net/dns-query")

    async def dead_query(host, qtype):
        raise ConnectionResetError(
            "[WinError 10054] forcibly closed for %s" % host)

    resolver._query = dead_query
    with caplog.at_level(logging.WARNING,
                         logger="src.proxy.dns_doh"):
        for host in ("visited-one.example", "visited-two.example"):
            with pytest.raises(OSError):
                asyncio.run(resolver.resolve_all(host))
    lines = [r.getMessage() for r in caplog.records
             if "[DNS] DoH query failed" in r.getMessage()]
    assert len(lines) == 1  # deduped, not per-host spam
    assert "provider=Quad9" in lines[0]
    assert "error=connection_reset" in lines[0]
    assert "visited-one" not in lines[0]
    assert "visited-two" not in lines[0]


def test_relay_classifies_doh_failure_not_auth_or_protocol():
    from src.proxy.relay import LocalProxyRelay

    relay = LocalProxyRelay(
        {"type": "socks5", "host": "203.0.113.9", "port": 1080,
         "username": "user", "password": "secret-pw"},
        dns_plan={"active": True,
                  "doh_url": "https://dns.quad9.net/dns-query"})

    async def dead_query(host, qtype):
        raise ConnectionResetError("reset")

    relay._doh_resolver._query = dead_query

    class _Remote:
        async def prepare_connection(self, r, w, host, port):
            return r, w

        def udp_prepare_connection(self, host, port, data):
            return host, port, data

    remote = _Remote()
    relay._install_target_guard(remote)
    with pytest.raises(OSError):
        asyncio.run(remote.prepare_connection(
            None, None, "example.com", 443))
    assert relay._last_error_kind == "dns_doh_failed"
    # pproxy's generic follow-up line must not overwrite it.
    relay._verbose("Unknown remote protocol")
    assert relay._last_error_kind == "dns_doh_failed"
    # Without a recent DoH failure it stays auth_or_protocol.
    relay._last_doh_fail_at = time.time() - 3600
    relay._verbose("Unknown remote protocol")
    assert relay._last_error_kind == "auth_or_protocol"


# Dec 16: port-80 check blocked (Decodo + IPRoyal 0x02) -> 443 fallback --
def _self_signed_tls_context(tmp_path):
    """Server TLS context with a throwaway cert (test only)."""
    import datetime
    import ssl as _ssl

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537,
                                   key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                         "api.ipify.org")])
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.now(
                datetime.timezone.utc))
            .not_valid_after(datetime.datetime.now(
                datetime.timezone.utc)
                + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName(
                [x509.DNSName("api.ipify.org"),
                 x509.DNSName("httpbin.org"),
                 x509.DNSName("icanhazip.com"),
                 x509.DNSName("checkip.amazonaws.com"),
                 x509.DNSName("ipinfo.io"),
                 x509.DNSName("example.com")]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(
        serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert_path), str(key_path))
    return ctx


def _mock_socks5_ruleset80_tls443(tls_ctx, auth_ok=True,
                                  ruleset_443_hosts=(),
                                  plain_ip_hosts=()):
    """SOCKS5 upstream: auth, CONNECT :80 -> 0x02 ruleset refusal,
    CONNECT :443 -> tunnel + TLS + exit-IP JSON, except hosts in
    ruleset_443_hosts, whose :443 CONNECT is also refused 0x02."""
    seen = {"connects": []}
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(50)

    def handle(conn):
        try:
            greet = conn.recv(16)
            if 0x02 in greet[2:2 + greet[1]]:
                conn.sendall(b"\x05\x02")
                conn.recv(64)
                conn.sendall(b"\x01\x00" if auth_ok else b"\x01\x01")
                if not auth_ok:
                    return
            else:
                conn.sendall(b"\x05\x00")
            req = conn.recv(64)
            atyp = req[3]
            if atyp == 0x03:
                ln = req[4]
                host = req[5:5 + ln].decode()
                port = struct.unpack(">H", req[5 + ln:7 + ln])[0]
            else:
                host, port = "?", 0
            seen["connects"].append((host, port))
            if port == 80 or host in ruleset_443_hosts:
                conn.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00"
                             b"\x00\x00")
                return
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
            tls = tls_ctx.wrap_socket(conn, server_side=True)
            tls.recv(4096)
            if host in plain_ip_hosts:
                body = b"5.6.7.8\n"  # icanhazip/checkip style
            elif host == "example.com":
                body = b"<html>Example Domain</html>"
            else:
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

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(conn,),
                             daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv, seen


def test_check_socks5_ruleset80_falls_back_to_https443(
        tmp_path, monkeypatch):
    import ssl as _ssl
    monkeypatch.setattr(_ssl, "create_default_context",
                        lambda *a, **k: _ssl._create_unverified_context())
    srv, seen = _mock_socks5_ruleset80_tls443(
        _self_signed_tls_context(tmp_path))
    try:
        result = _checker().check_endpoint(
            "127.0.0.1", srv.getsockname()[1], "socks5", timeout=5,
            auth="user1:secretpw")
    finally:
        srv.close()
    assert result["ok"] is True, result
    assert result["exit_ip"] == "5.6.7.8"
    # Port 80 refused by ruleset, then exactly the 443 TLS leg.
    assert seen["connects"] == [("api.ipify.org", 80),
                                ("api.ipify.org", 443)]


def test_check_socks5_auth_failure_no_tls_fallback(tmp_path):
    srv, seen = _mock_socks5_ruleset80_tls443(
        _self_signed_tls_context(tmp_path), auth_ok=False)
    try:
        result = _checker().check_endpoint(
            "127.0.0.1", srv.getsockname()[1], "socks5", timeout=5,
            auth="user1:wrongpw")
    finally:
        srv.close()
    assert result["ok"] is False, result
    assert seen["connects"] == []  # fail fast: no 443 retry


_ECHO_443_HOSTS = ("api.ipify.org", "icanhazip.com",
                   "checkip.amazonaws.com", "httpbin.org",
                   "ipinfo.io")


def test_check_ipify443_ruleset_tries_next_echo_plain_ip(
        tmp_path, monkeypatch):
    # ipify:443 ruleset must not abandon the TLS leg; next echo
    # target (icanhazip, plain-IP body) yields the exit IP.
    import ssl as _ssl
    monkeypatch.setattr(_ssl, "create_default_context",
                        lambda *a, **k: _ssl._create_unverified_context())
    srv, seen = _mock_socks5_ruleset80_tls443(
        _self_signed_tls_context(tmp_path),
        ruleset_443_hosts=("api.ipify.org",),
        plain_ip_hosts=("icanhazip.com",))
    try:
        result = _checker().check_endpoint(
            "127.0.0.1", srv.getsockname()[1], "socks5", timeout=5,
            auth="user1:secretpw")
    finally:
        srv.close()
    assert result["ok"] is True, result
    assert result["exit_ip"] == "5.6.7.8"  # plain-IP body parsed
    assert result["note"] is None
    assert seen["connects"] == [("api.ipify.org", 80),
                                ("api.ipify.org", 443),
                                ("icanhazip.com", 443)]


def test_check_echo_blocked_neutral_probe_ok(tmp_path, monkeypatch):
    # Provider blocks every IP-echo site on 443 (Decodo/IPRoyal
    # Dec 16) but tunnels normal HTTPS: neutral probe passes,
    # exit_ip stays None and geo is explicitly unverified.
    import ssl as _ssl
    monkeypatch.setattr(_ssl, "create_default_context",
                        lambda *a, **k: _ssl._create_unverified_context())
    srv, seen = _mock_socks5_ruleset80_tls443(
        _self_signed_tls_context(tmp_path),
        ruleset_443_hosts=_ECHO_443_HOSTS)
    try:
        result = _checker().check_endpoint(
            "127.0.0.1", srv.getsockname()[1], "socks5", timeout=5,
            auth="user1:secretpw")
    finally:
        srv.close()
    assert result["ok"] is True, result
    assert result["exit_ip"] is None
    assert result["error"] is None
    assert "neutral probe" in result["note"]
    assert "geo unverified" in result["note"]
    assert seen["connects"] == (
        [("api.ipify.org", 80)]
        + [(h, 443) for h in _ECHO_443_HOSTS]
        + [("example.com", 443)])


def test_check_all_legs_fail_error_mentions_legs(
        tmp_path, monkeypatch):
    # Echo targets AND neutral probe refused: final error must
    # name every leg tried, not repeat bare ruleset text.
    import ssl as _ssl
    monkeypatch.setattr(_ssl, "create_default_context",
                        lambda *a, **k: _ssl._create_unverified_context())
    srv, seen = _mock_socks5_ruleset80_tls443(
        _self_signed_tls_context(tmp_path),
        ruleset_443_hosts=_ECHO_443_HOSTS + ("example.com",))
    try:
        result = _checker().check_endpoint(
            "127.0.0.1", srv.getsockname()[1], "socks5", timeout=5,
            auth="user1:secretpw")
    finally:
        srv.close()
    assert result["ok"] is False, result
    assert seen["connects"] == (
        [("api.ipify.org", 80)]
        + [(h, 443) for h in _ECHO_443_HOSTS]
        + [("example.com", 443)])
    assert "HTTPS-443 fallback also failed" in result["error"]
    assert "neutral HTTPS probe also failed" in result["error"]
    assert "ruleset" in result["error"]
    assert "secretpw" not in result["error"]


def test_check_http_403_port80_falls_back_to_connect443(
        tmp_path, monkeypatch):
    import ssl as _ssl
    monkeypatch.setattr(_ssl, "create_default_context",
                        lambda *a, **k: _ssl._create_unverified_context())
    tls_ctx = _self_signed_tls_context(tmp_path)
    requests = []
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(50)

    def handle(conn):
        try:
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            requests.append(data.split(b"\r\n", 1)[0])
            if data.startswith(b"CONNECT"):
                conn.sendall(b"HTTP/1.1 200 Connection Established"
                             b"\r\n\r\n")
                tls = tls_ctx.wrap_socket(conn, server_side=True)
                tls.recv(4096)
                body = b'{"ip": "5.6.7.8"}'
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d"
                            b"\r\n\r\n%s" % (len(body), body))
                tls.close()
            else:
                conn.sendall(b"HTTP/1.1 403 Forbidden\r\n"
                             b"Content-Length: 0\r\n\r\n")
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(conn,),
                             daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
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
