"""Tests for the authenticated-SOCKS local relay (src/proxy/relay.py).

Playwright rejects SOCKS proxies with credentials for EVERY browser
("Browser does not support socks5 proxy authentication" — verified in
Playwright's own normalizeProxySettings and live on the user's PC,
Dec 9 2026). The relay gives the browser a credential-free loopback
SOCKS5 proxy and performs the upstream auth itself via pproxy (MIT).

The upstream used here is a fake in-test SOCKS5 server that requires
username/password auth (RFC 1929) and forwards to a local echo server:
the full path client -> relay -> auth'd upstream -> echo is exercised
for real, no mocks in the proxy path.
"""

import socket
import struct
import threading

import pytest

from src.proxy.relay import LocalProxyRelay, needs_relay, relay_for

USER, PASSWORD = "relayuser", "relaypass"


# ---------------------------------------------------------------------------
# needs_relay decision matrix
# ---------------------------------------------------------------------------

def test_needs_relay_matrix():
    assert needs_relay(None) is False
    assert needs_relay({}) is False
    # HTTP auth is fine for Playwright: no relay.
    assert needs_relay({"type": "http", "host": "h", "port": 80,
                        "username": "u", "password": "p"}) is False
    # SOCKS without credentials works directly.
    assert needs_relay({"type": "socks5", "host": "h", "port": 1080}) is False
    assert needs_relay({"type": "socks5", "host": "h", "port": 1080,
                        "username": None, "password": None}) is False
    # SOCKS with a username is the blocked combination.
    assert needs_relay({"type": "socks5", "host": "h", "port": 1080,
                        "username": "u", "password": "p"}) is True
    assert needs_relay({"type": "socks4", "host": "h", "port": 1080,
                        "username": "u"}) is True
    assert needs_relay({"type": "SOCKS5", "host": "h", "port": 1080,
                        "username": "u"}) is True


def test_relay_for_passes_other_proxies_through():
    proxy = {"type": "http", "host": "h", "port": 80,
             "username": "u", "password": "p"}
    effective, relay = relay_for(proxy)
    assert effective is proxy
    assert relay is None


def test_relay_rejects_unneeded_proxy():
    with pytest.raises(ValueError):
        LocalProxyRelay({"type": "http", "host": "h", "port": 80,
                         "username": "u", "password": "p"})


# ---------------------------------------------------------------------------
# Fake authenticated SOCKS5 upstream + echo target
# ---------------------------------------------------------------------------

def _recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("eof")
        buf += chunk
    return buf


def _pipe(a, b):
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        try:
            b.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _upstream_conn(conn):
    try:
        _, nmethods = _recv_exact(conn, 2)
        methods = _recv_exact(conn, nmethods)
        if 0x02 not in methods:
            conn.sendall(b"\x05\xff")
            return
        conn.sendall(b"\x05\x02")
        _recv_exact(conn, 1)  # auth version
        ulen = _recv_exact(conn, 1)[0]
        uname = _recv_exact(conn, ulen).decode()
        plen = _recv_exact(conn, 1)[0]
        passwd = _recv_exact(conn, plen).decode()
        if uname != USER or passwd != PASSWORD:
            conn.sendall(b"\x01\x01")
            return
        conn.sendall(b"\x01\x00")
        _, _, _, atyp = _recv_exact(conn, 4)
        if atyp == 0x01:
            host = socket.inet_ntoa(_recv_exact(conn, 4))
        elif atyp == 0x03:
            ln = _recv_exact(conn, 1)[0]
            host = _recv_exact(conn, ln).decode()
        else:
            raise ValueError("atyp %s" % atyp)
        port = struct.unpack(">H", _recv_exact(conn, 2))[0]
        # Lane5 HIGH-2: relay blocks loopback targets, so tests aim
        # at a public IP and this capture upstream maps it to the
        # local echo server.
        if host == "93.184.216.34":
            host = "127.0.0.1"
        target = socket.create_connection((host, port), timeout=10)
        conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        t1 = threading.Thread(target=_pipe, args=(conn, target), daemon=True)
        t2 = threading.Thread(target=_pipe, args=(target, conn), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def _serve(sock, handler):
    while True:
        try:
            conn, _ = sock.accept()
        except OSError:
            return
        threading.Thread(target=handler, args=(conn,), daemon=True).start()


def _echo_conn(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                break
            conn.sendall(b"ECHO:" + data)
    except OSError:
        pass
    finally:
        conn.close()


def _listen(handler):
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(50)
    threading.Thread(target=_serve, args=(sock, handler), daemon=True).start()
    return sock.getsockname()[1]


@pytest.fixture(scope="module")
def upstream_port():
    return _listen(_upstream_conn)


@pytest.fixture(scope="module")
def echo_port():
    return _listen(_echo_conn)


def _socks5_noauth_roundtrip(port, target_host, target_port, payload):
    """Speak plain no-auth SOCKS5 (like Playwright does) and return the
    echoed bytes."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    try:
        sock.sendall(b"\x05\x01\x00")
        assert _recv_exact(sock, 2) == b"\x05\x00"
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(target_host)]) +
                     target_host.encode() + struct.pack(">H", target_port))
        reply = _recv_exact(sock, 4)
        assert reply[1] == 0x00, "connect refused: %s" % reply.hex()
        if reply[3] == 0x01:
            _recv_exact(sock, 6)
        elif reply[3] == 0x03:
            _recv_exact(sock, _recv_exact(sock, 1)[0] + 2)
        sock.sendall(payload)
        return _recv_exact(sock, len(b"ECHO:" + payload))
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# End-to-end relay behaviour
# ---------------------------------------------------------------------------

def test_relay_roundtrip_with_correct_credentials(upstream_port, echo_port):
    proxy = {"type": "socks5", "host": "127.0.0.1", "port": upstream_port,
             "username": USER, "password": PASSWORD}
    local, relay = relay_for(proxy)
    try:
        # The browser-facing proxy carries NO credentials (Playwright-safe).
        assert local["host"] == "127.0.0.1"
        assert not local.get("username") and not local.get("password")
        got = _socks5_noauth_roundtrip(local["port"], "93.184.216.34",
                                       echo_port, b"hello-relay")
        assert got == b"ECHO:hello-relay"
    finally:
        relay.stop()


def test_relay_wrong_credentials_do_not_pass_data(upstream_port, echo_port):
    proxy = {"type": "socks5", "host": "127.0.0.1", "port": upstream_port,
             "username": USER, "password": "WRONG"}
    local, relay = relay_for(proxy)
    try:
        with pytest.raises(Exception):
            _socks5_noauth_roundtrip(local["port"], "93.184.216.34",
                                     echo_port, b"should-not-arrive")
    finally:
        relay.stop()


def test_relay_stop_closes_listener(upstream_port):
    proxy = {"type": "socks5", "host": "127.0.0.1", "port": upstream_port,
             "username": USER, "password": PASSWORD}
    relay = LocalProxyRelay(proxy)
    local = relay.start()
    port = local["port"]
    relay.stop()
    relay.stop()  # idempotent
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), timeout=3)


def test_launched_profile_close_stops_relay(upstream_port):
    """The Camoufox wrapper must stop its relay on close()."""
    from src.browser.launcher import LaunchedProfile

    class _Fake:
        def __exit__(self, *a):
            return False

        def close(self):
            pass

    relay = LocalProxyRelay({"type": "socks5", "host": "127.0.0.1",
                             "port": upstream_port, "username": USER,
                             "password": PASSWORD})
    local = relay.start()
    profile = LaunchedProfile(_Fake(), _Fake(), _Fake())
    profile._relay = relay
    profile.close()
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", local["port"]), timeout=3)


# ---------------------------------------------------------------------------
# Resilience regressions (Windows relay crash, Dec 12 2026)
# ---------------------------------------------------------------------------

def test_status_running_reflects_real_thread_life(upstream_port):
    proxy = {"type": "socks5", "host": "127.0.0.1", "port": upstream_port,
             "username": USER, "password": PASSWORD}
    relay = LocalProxyRelay(proxy)
    relay.start()
    try:
        assert relay.is_alive() is True
        assert relay.status()["running"] is True
        # Simulate the Dec 12 thread death: status must stop claiming
        # a live relay (it used to key on port is not None).
        relay._dead = True
        assert relay.is_alive() is False
        st = relay.status()
        assert st["running"] is False
        assert st["dead"] is True
    finally:
        relay.stop()
    assert relay.is_alive() is False
    assert relay.status()["running"] is False


def test_relay_survives_client_connection_resets(upstream_port, echo_port):
    """Abrupt client RSTs must not kill the relay loop."""
    proxy = {"type": "socks5", "host": "127.0.0.1", "port": upstream_port,
             "username": USER, "password": PASSWORD}
    local, relay = relay_for(proxy)
    try:
        for _ in range(30):
            sock = socket.create_connection(("127.0.0.1", local["port"]),
                                            timeout=3)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                            struct.pack("ii", 1, 0))  # RST on close
            sock.sendall(b"\x05\x01\x00garbage")
            sock.close()
        # Relay still serves a real roundtrip afterwards.
        got = _socks5_noauth_roundtrip(local["port"], "93.184.216.34",
                                       echo_port, b"after-resets")
        assert got == b"ECHO:after-resets"
        assert relay.is_alive() is True
    finally:
        relay.stop()


def test_relay_stop_with_active_connection_is_clean(upstream_port,
                                                    echo_port):
    proxy = {"type": "socks5", "host": "127.0.0.1", "port": upstream_port,
             "username": USER, "password": PASSWORD}
    local, relay = relay_for(proxy)
    sock = socket.create_connection(("127.0.0.1", local["port"]),
                                    timeout=3)
    try:
        sock.sendall(b"\x05\x01\x00")
        relay.stop()  # must not hang or raise with a live connection
        assert relay._thread is None
    finally:
        sock.close()
        relay.stop()


def test_loop_exception_handler_swallows_resets(upstream_port):
    import asyncio as _asyncio
    relay = LocalProxyRelay({"type": "socks5", "host": "127.0.0.1",
                             "port": upstream_port, "username": USER,
                             "password": PASSWORD})
    loop = _asyncio.new_event_loop()
    try:
        # Must not raise / not delegate to default handler.
        relay._loop_exception_handler(
            loop, {"exception": ConnectionResetError("reset")})
        relay._loop_exception_handler(
            loop, {"exception": ConnectionAbortedError("aborted")})
        assert relay._loop_errors == 2
    finally:
        loop.close()


def test_task_factory_keeps_strong_references(upstream_port):
    import asyncio as _asyncio
    import gc
    relay = LocalProxyRelay({"type": "socks5", "host": "127.0.0.1",
                             "port": upstream_port, "username": USER,
                             "password": PASSWORD})
    loop = _asyncio.new_event_loop()
    try:
        loop.set_task_factory(relay._task_factory)

        async def _sleep():
            await _asyncio.sleep(60)

        async def _spawn():
            _asyncio.ensure_future(_sleep())  # reference dropped

        loop.run_until_complete(_spawn())
        gc.collect()
        # pproxy's fire-and-forget tasks must survive GC while pending.
        assert len(relay._tasks) == 1
        for task in list(relay._tasks):
            task.cancel()
        loop.run_until_complete(
            _asyncio.gather(*relay._tasks, return_exceptions=True))
    finally:
        loop.close()


def test_supervisor_restarts_dead_loop_on_same_port(upstream_port):
    """A loop death after start triggers a same-port restart."""
    import time as _time

    class _FlakyRelay(LocalProxyRelay):
        calls = 0

        def _serve_once(self):
            type(self).calls += 1
            if type(self).calls == 1:
                self.port = 0  # placeholder; start() unblocks below
                self._started.set()
                raise RuntimeError("simulated loop death")
            # Second attempt: pretend to serve until stopped.
            self.port = 34567
            while not self._stopping.is_set():
                _time.sleep(0.05)

    relay = _FlakyRelay({"type": "socks5", "host": "127.0.0.1",
                         "port": upstream_port, "username": USER,
                         "password": PASSWORD})
    relay.start()
    try:
        deadline = _time.time() + 5
        while _time.time() < deadline and relay.port != 34567:
            _time.sleep(0.05)
        assert relay.port == 34567
        assert relay._restarts >= 1
        assert relay.is_alive() is True
    finally:
        relay.stop()
