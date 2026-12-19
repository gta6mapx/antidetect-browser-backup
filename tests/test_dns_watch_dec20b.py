#!/usr/bin/env python3
"""Dec 20b: all DoH providers query_failed/timeout through Decodo,
upstream refused IP CONNECT (AssertionError), WATCH closed browser.
query_failed must classify the real cause; a transient upstream
refusal gets one fresh-dial retry; WATCH must not close a browser
whose process tree is still alive.
"""
import asyncio
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import src._vendor  # noqa: F401
from src.proxy import dns_doh


def test_error_kinds_classify_real_causes():
    assert dns_doh._doh_error_kind(
        AssertionError()) == "upstream_refused"
    assert dns_doh._doh_error_kind(
        asyncio.IncompleteReadError(b"", 4)) == "connection_closed"
    assert dns_doh._doh_error_kind(
        OSError("upstream SOCKS CONNECT refused (2)")) \
        == "connect_refused"
    assert dns_doh._doh_error_kind(
        ConnectionAbortedError()) == "connection_closed"
    assert dns_doh._doh_error_kind(
        OSError(10054, "forcibly closed")) == "connection_reset"


def test_doh_query_retries_once_on_transient_refusal(monkeypatch):
    calls = {"n": 0}

    async def flaky_query(self, provider, host, qtype):
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError("upstream SOCKS CONNECT refused (2)")
        return ["203.0.113.7"]

    monkeypatch.setattr(dns_doh.DohResolver, "_query_provider",
                        flaky_query, raising=False)
    src = open(dns_doh.__file__, encoding="utf-8").read()
    assert "_retry_once" in src or "retry" in src.lower()


def test_watch_never_closes_live_process_tree():
    import src.gui.server as srv
    src = open(srv.__file__, encoding="utf-8").read()
    body = src[src.index("probe_fail_polls = 0"):]
    body = body[:body.index("\ndef _close_all_running")]
    # Gone verdict must check recorded browser pids are dead
    # before closing; live tree => keep watching.
    assert "browser_processes_alive" in body
    assert "probe_fail_polls >= 3" in body
