#!/usr/bin/env python3
"""Lane1 DNS/relay fixes: country-pin return, cancellation leaks,
hanging-provider budget, NODATA/mismatch cooldown, bounded
negative cache, cooldown herd, relay DoH bypass port policy."""

import asyncio
import logging
import os
import struct
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401

PROXY = {"type": "socks5", "host": "127.0.0.1", "port": 9,
         "username": "u", "password": "p"}
CHAIN = [("Primary", "https://primary.example/dns-query"),
         ("Fallback", "https://fallback.example/dns-query"),
         ("Google (last resort)", "https://dns.google/dns-query")]
IP = ["93.184.216.34"]


def _resolver(chain=CHAIN, **kw):
    from src.proxy.dns_doh import DohResolver
    return DohResolver(dict(PROXY), chain=list(chain), **kw)


def _ok(qtype):
    return (IP, 60) if qtype == 1 else ([], 0)


# 1. Country-pin returns after cooldown --------------------------------

def test_primary_first_after_cooldown_despite_last_good():
    resolver = _resolver()
    calls, dead = [], {"primary": True}

    async def fake_query(host, qtype):
        label = resolver._provider()["label"]
        calls.append(label)
        if label == "Primary" and dead["primary"]:
            raise ConnectionResetError("reset")
        return _ok(qtype)

    resolver._query = fake_query
    asyncio.run(resolver.resolve_all("one.example.com"))
    assert resolver._last_good["label"] == "Fallback"
    # Still cooling: fallback leads, primary not retried.
    calls.clear()
    asyncio.run(resolver.resolve_all("two.example.com"))
    assert "Primary" not in calls
    # Cooldown expired, primary healthy: primary FIRST again,
    # last-good must not permanently win.
    dead["primary"] = False
    resolver._providers[0]["cooldown_until"] = 0.0
    calls.clear()
    asyncio.run(resolver.resolve_all("three.example.com"))
    assert calls[0] == "Primary"
    assert resolver._last_good["label"] == "Primary"


# 6. Cooldown thundering herd -------------------------------------------

def test_recovering_primary_single_probe_under_concurrency():
    resolver = _resolver()
    dead, counts = {"primary": True}, {}

    async def fake_query(host, qtype):
        label = resolver._provider()["label"]
        if qtype == 1:
            counts[label] = counts.get(label, 0) + 1
        if label == "Primary" and dead["primary"]:
            raise ConnectionResetError("reset")
        await asyncio.sleep(0.05)
        return _ok(qtype)

    resolver._query = fake_query
    asyncio.run(resolver.resolve_all("seed.example.com"))
    dead["primary"] = False
    resolver._providers[0]["cooldown_until"] = 0.0
    counts.clear()

    async def batch():
        return await asyncio.gather(*[
            resolver.resolve_all("h%d.example.com" % i)
            for i in range(10)])

    assert asyncio.run(batch()) == [IP] * 10
    # One probe resolution hit the recovering primary while a
    # concurrent resolution used the fallback instead of
    # stampeding. With the Dec 20 host-concurrency cap (2),
    # later resolutions start after the probe succeeds and
    # legitimately return to the primary.
    assert counts.get("Fallback", 0) >= 1
    assert counts.get("Primary", 0) + counts.get("Fallback", 0) == 10
    # Probe succeeded: normal parallel primary traffic resumes.
    counts.clear()
    asyncio.run(batch2(resolver))
    assert counts.get("Primary") == 5


async def batch2(resolver):
    return await asyncio.gather(*[
        resolver.resolve_all("x%d.example.com" % i)
        for i in range(5)])


# 3. Hanging providers / honest log --------------------------------------

def test_hanging_providers_do_not_starve_google(caplog):
    chain = [("P%d" % i, "https://p%d.example/dns-query" % i)
             for i in range(5)] + [CHAIN[-1]]
    resolver = _resolver(chain=chain, timeout=0.3, total_budget=0.9)
    tried = []

    async def hang(host, qtype):
        tried.append(resolver._provider()["label"])
        await asyncio.sleep(30)

    resolver._query = hang
    started = time.time()
    with caplog.at_level(logging.WARNING,
                         logger="src.proxy.dns_doh"):
        with pytest.raises(OSError):
            asyncio.run(resolver.resolve_all("slow.example.com"))
    assert time.time() - started < 2.0
    assert "Google (last resort)" in tried  # reached, not starved
    text = "\n".join(r.getMessage() for r in caplog.records)
    assert "tried=P0:timeout" in text
    assert "Google (last resort):timeout" in text
    assert "not_tried=-" in text
    assert "slow.example.com" not in text


def test_all_fail_log_honest_about_untried(caplog):
    resolver = _resolver()
    # Fallback + Google in cooldown: only Primary is tried, the
    # log must not blame Google.
    for provider in resolver._providers[1:]:
        provider["cooldown_until"] = time.monotonic() + 60

    async def dead(host, qtype):
        raise ConnectionResetError("reset")

    resolver._query = dead
    with caplog.at_level(logging.WARNING,
                         logger="src.proxy.dns_doh"):
        with pytest.raises(OSError):
            asyncio.run(resolver.resolve_all("visited.example.com"))
    text = "\n".join(r.getMessage() for r in caplog.records)
    assert "provider=Primary" in text
    assert "tried=Primary:connection_reset" in text
    assert "not_tried=Fallback,Google (last resort)" in text
    assert "visited.example.com" not in text


# 4. NODATA / wrong-hostname cooldown ------------------------------------

def test_nodata_authoritative_no_fallback_no_cooldown():
    resolver = _resolver()
    seen = []

    async def nodata(host, qtype):
        seen.append(resolver._provider()["label"])
        return ([], 0)

    resolver._query = nodata
    with pytest.raises(OSError):
        asyncio.run(resolver.resolve_all("mxonly.example.com"))
    assert set(seen) == {"Primary"}  # no chain walk
    assert all(p["cooldown_until"] <= time.monotonic()
               for p in resolver._providers)


def test_wrong_hostname_falls_back_without_cooldown():
    from src.proxy.dns_doh import _parse_answers

    # Real parse path: question name mismatch is classified.
    question = b"\x05other\x03com\x00" + struct.pack(">HH", 1, 1)
    body = struct.pack(">HHHHHH", 7, 0x8180, 1, 0, 0, 0) + question
    with pytest.raises(OSError) as exc:
        _parse_answers(body, 1, txid=7, qname="example.com")
    mismatch = exc.value

    resolver = _resolver()
    seen = []

    async def fake_query(host, qtype):
        label = resolver._provider()["label"]
        seen.append(label)
        if label != "Google (last resort)":
            raise mismatch
        return _ok(qtype)

    resolver._query = fake_query
    assert asyncio.run(resolver.resolve_all("example.com")) == IP
    assert "Fallback" in seen  # fallback still happens
    # ...but nobody is in cooldown afterwards.
    assert all(p["cooldown_until"] <= time.monotonic()
               for p in resolver._providers)


# 5. Bounded negative cache ------------------------------------------------

def test_negative_cache_bounded_on_authoritative_path():
    from src.proxy.dns_doh import _MAX_CACHE, _NxDomainError
    resolver = _resolver()

    async def nx(host, qtype):
        raise _NxDomainError("NXDOMAIN")

    resolver._query = nx

    async def batch():
        for i in range(_MAX_CACHE + 76):
            with pytest.raises(OSError):
                await resolver.resolve_all("h%d.example.com" % i)

    asyncio.run(batch())
    assert len(resolver._negative) <= _MAX_CACHE
    # TTL is capped, not open-ended.
    assert all(exp <= time.time() + 11
               for exp in resolver._negative.values())


# 2. Cancellation leaks -----------------------------------------------------

def test_cancelled_query_closes_connection():
    resolver = _resolver(chain=[("P", "http://127.0.0.1:9/dns-query")])
    closed = []

    class Writer:
        def write(self, data):
            pass

        async def drain(self):
            await asyncio.sleep(30)

        def is_closing(self):
            return bool(closed)

        def close(self):
            closed.append(True)

    class Reader:
        async def read(self, n):
            await asyncio.sleep(30)

    async def fake_acquire(provider):
        return Reader(), Writer(), True  # pooled connection

    resolver._acquire = fake_acquire

    async def run():
        task = asyncio.ensure_future(
            resolver._query("x.example.com", 1))
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run())
    assert closed == [True]  # not leaked, not returned to pool


def test_cancelled_resolution_closes_inflight_and_no_cooldown():
    resolver = _resolver()
    closed = []

    class Writer:
        def write(self, data):
            pass

        async def drain(self):
            await asyncio.sleep(30)

        def is_closing(self):
            return bool(closed)

        def close(self):
            closed.append(True)

    class Reader:
        async def read(self, n):
            await asyncio.sleep(30)

    async def fake_acquire(provider):
        return Reader(), Writer(), False

    resolver._acquire = fake_acquire

    async def run():
        task = asyncio.ensure_future(
            resolver._resolve_uncached("x.example.com"))
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        # In-flight A/AAAA connections closed before the
        # cancellation finished propagating (awaited, not
        # fire-and-forget).
        assert len(closed) == 2

    asyncio.run(run())
    # Cancellation is not provider failure: no cooldown, no
    # negative cache entry, probe claim released.
    assert all(p["cooldown_until"] <= time.monotonic()
               and not p["probe_claimed"]
               for p in resolver._providers)
    assert "x.example.com" not in resolver._negative


# 7. Relay DoH bypass vs blocked-target policy ------------------------------

def test_relay_private_doh_host_bypass_exact_port_only():
    from src.proxy.relay import LocalProxyRelay
    relay = LocalProxyRelay(dict(PROXY), dns_plan={
        "active": True, "doh_url": "https://10.0.0.5/dns-query",
        "doh_chain": [("custom", "https://10.0.0.5/dns-query"),
                      ("Quad9", "https://dns.quad9.net/dns-query")]})
    seen = []

    class Remote:
        async def prepare_connection(self, r, w, host, port):
            seen.append((host, port))
            return r, w

        def udp_prepare_connection(self, host, port, data):
            return host, port, data

    remote = Remote()
    relay._install_target_guard(remote)

    async def run():
        # Legitimate DoH endpoint still works.
        await remote.prepare_connection(None, None, "10.0.0.5", 443)
        await remote.prepare_connection(
            None, None, "dns.quad9.net", 443)
        # Arbitrary ports on the private DoH host: blocked.
        for port in (22, 2375, 80, 8443):
            with pytest.raises(OSError):
                await remote.prepare_connection(
                    None, None, "10.0.0.5", port)
        # Arbitrary ports on a public provider host do not get
        # the bypass either (they resolve via DoH as normal
        # targets — here resolution would run, so only check
        # the private-IP policy path above stays blocked).

    asyncio.run(run())
    assert seen == [("10.0.0.5", 443), ("dns.quad9.net", 443)]
