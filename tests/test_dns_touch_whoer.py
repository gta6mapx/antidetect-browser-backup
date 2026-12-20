#!/usr/bin/env python3
"""Whoer losses Dec 14 2026: DNS Singapore, touch 5 (Camoufox, DE proxy).

Fixable: DNS must resolve at the proxy (SOCKS remote DNS + DoH off;
relay forwards hostnames unresolved), desktop touch must present 0.
Inherent: proxy-server TCP-stack OS fingerprint and proxy detection
are properties of the proxy exit, not the browser persona.
"""

import asyncio
import os
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401


def _persona(**over):
    p = {"name": "germany", "os": "windows", "engine": "camoufox",
         "locale": "de-DE", "timezone": "Europe/Berlin",
         "language_mode": "ip", "timezone_mode": "ip",
         "proxy": {"type": "socks5", "host": "127.0.0.1", "port": 9}}
    p.update(over)
    return p


def test_camoufox_dns_via_proxy_and_touch_zero(monkeypatch):
    import src.browser.launcher as launcher

    monkeypatch.setattr(launcher, "_geoip_db_ready", lambda: True)
    kwargs = launcher.build_launch_kwargs(_persona())
    prefs = kwargs["firefox_user_prefs"]
    assert prefs["network.proxy.socks_remote_dns"] is True
    assert prefs["network.trr.mode"] == 5  # DoH off: no bypass
    assert prefs["dom.w3c_touch_events.enabled"] == 0
    assert kwargs["config"] == {"navigator.maxTouchPoints": 0,
                                 "navigator.doNotTrack": "unspecified"}


def test_camoufox_touch_zero_without_proxy(monkeypatch):
    import src.browser.launcher as launcher

    monkeypatch.setattr(launcher, "_geoip_db_ready", lambda: False)
    monkeypatch.setattr(launcher, "_maxminddb_available", lambda: False)
    kwargs = launcher.build_launch_kwargs(_persona(proxy=None))
    # Dec 20: presented locale also pinned (de-DE/de only).
    assert kwargs["config"] == {
        "navigator.maxTouchPoints": 0,
        "navigator.doNotTrack": "unspecified",
        "locale:all": "de-DE,de",
        "navigator.language": "de-DE",
        "headers.Accept-Language": "de-DE,de"}
    assert kwargs["firefox_user_prefs"]["network.trr.mode"] == 5


def test_patchright_touch_disabled():
    from src.engines.patchright_engine import build_context_kwargs

    kwargs = build_context_kwargs({
        "name": "germany", "os": "windows", "engine": "patchright",
        "user_agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                       "AppleWebKit/537.36 (KHTML, like Gecko) "
                       "Chrome/153.0.0.0 Safari/537.36"),
        "platform": "Win32", "locale": "de-DE",
        "timezone": "Europe/Berlin"})
    assert kwargs["has_touch"] is False
    assert kwargs["is_mobile"] is False


def test_relay_forwards_hostname_unresolved():
    """SOCKS5 ATYP=domain reaches upstream: DNS resolves at proxy."""
    import pproxy

    captured = []

    def handle(conn):
        data = conn.recv(262)
        if data and 0x02 in data[2:]:
            conn.sendall(b"\x05\x02")
            conn.recv(262)
            conn.sendall(b"\x01\x00")
        else:
            conn.sendall(b"\x05\x00")
        req = conn.recv(262)
        if b"whoer" in req:
            captured.append(req)
        conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        time.sleep(0.5)
        conn.close()

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    uport = srv.getsockname()[1]

    def accept_loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(conn,),
                             daemon=True).start()

    threading.Thread(target=accept_loop, daemon=True).start()

    async def run():
        server = pproxy.Server("socks5://127.0.0.1:0")
        remote = pproxy.Connection(
            "socks5://127.0.0.1:%d#u:p" % uport)
        handler = await server.start_server(dict(
            rserver=[remote], ruport=False, salgorithm="fa"))
        port = handler.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", port)
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        await reader.read(2)
        host = b"whoer.example-test.invalid"
        writer.write(b"\x05\x01\x00\x03" + bytes([len(host)]) + host
                     + (443).to_bytes(2, "big"))
        await writer.drain()
        await reader.read(262)
        await asyncio.sleep(0.5)
        writer.close()
        handler.close()

    try:
        asyncio.run(run())
    finally:
        srv.close()
    assert captured, "upstream never received CONNECT"
    req = captured[0]
    assert req[3] == 0x03  # ATYP domain, not a locally-resolved IP
    assert b"whoer.example-test.invalid" in req
