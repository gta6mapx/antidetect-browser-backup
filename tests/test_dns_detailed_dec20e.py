#!/usr/bin/env python3
"""Dec 20 detailed analysis (Husnain order) of d220f5d/dd9d3d6.

Simulation evidence (20 hosts, fake DoH):
- fast 0.3s: 40 queries (20 A + 20 AAAA); AAAA result is never
  used when A exists, so half the upstream dials are waste.
- slow-but-healthy 3s: hedge 2.5s fired fallback for every host,
  80 queries, 30s wall (host cap 2 serialises 10 batches).
- all-refuse instant, 4 hosts: 48 queries, 27.2s -- every provider
  retry-once + global backoff gate stampede/starve each other.
Fixes: A first (AAAA only on NODATA/private), hedge delay adapts
to primary latency EMA, host cap 4 (query cap still 4), refusal
retry only on last provider, host-queue wait bounded by budget
with stale serving, query-semaphore wait outside attempt timeout,
disk-cache tmp unique, ttl=0 evicts stale, negative+stale serves
stale. Relay-DoH country-pin/fail-closed unchanged.
"""
import asyncio
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import src._vendor  # noqa: F401

PROXY = {"type": "socks5", "host": "127.0.0.1", "port": 9,
         "username": "u", "password": "p"}
CHAIN = [("Primary", "https://primary.example/dns-query"),
         ("Fallback", "https://fallback.example/dns-query"),
         ("Google (last resort)", "https://dns.google/dns-query")]


def _resolver(**kw):
    from src.proxy.dns_doh import DohResolver
    kw.setdefault("chain", list(CHAIN))
    return DohResolver(dict(PROXY), **kw)


def test_a_first_no_aaaa_waste():
    async def run():
        r = _resolver(timeout=5, total_budget=10)
        seen = []

        async def fake(host, qtype):
            seen.append(qtype)
            return (["93.184.216.34"], 60) if qtype == 1 else ([], 0)
        r._query = fake
        assert await r.resolve_all("a.example.com") == ["93.184.216.34"]
        assert seen == [1], seen
    asyncio.run(run())


def test_aaaa_only_when_a_nodata():
    async def run():
        r = _resolver(timeout=5, total_budget=10)
        seen = []

        async def fake(host, qtype):
            seen.append(qtype)
            return ([], 0) if qtype == 1 else (["2606:2800:220:1:248:1893:25c8:1946"], 60)
        r._query = fake
        ips = await r.resolve_all("v6.example.com")
        assert ips and ":" in ips[0]
        assert seen == [1, 28], seen
    asyncio.run(run())


def test_slow_healthy_primary_no_hedge_waste():
    async def run():
        r = _resolver(timeout=5, total_budget=20, hedge_delay=0.2)
        r._providers[0]["latency_ema"] = 1.0  # known slow primary
        queries = []

        async def fake(host, qtype):
            queries.append((host, qtype))
            await asyncio.sleep(0.5)
            return (["93.184.216.34"], 60)
        r._query = fake
        await r.resolve_all("slow.example.com")
        assert len(queries) == 1, queries
    asyncio.run(run())


def test_all_refuse_bounded_queries_and_time():
    async def run():
        r = _resolver(timeout=2, total_budget=10, hedge_delay=0.05)
        queries = []

        async def fake(host, qtype):
            queries.append(qtype)
            raise AssertionError()
        r._query = fake
        t = time.monotonic()
        try:
            await r.resolve_all("dead.example.com")
            assert False, "must fail closed"
        except OSError:
            pass
        # 3 providers, retry only on last: <=4 queries, not 6+.
        assert len(queries) <= 4, queries
        assert time.monotonic() - t < 8
    asyncio.run(run())


def test_host_queue_bounded_and_stale_served():
    async def run():
        r = _resolver(timeout=5, total_budget=0.6, hedge_delay=0.05)
        # Stale entry for queued host.
        now = time.time()
        r._cache["queued.example.com"] = (
            ["93.184.216.34"], now - 10, now + 600)
        release = asyncio.Event()

        async def fake(host, qtype):
            await release.wait()
            return (["93.184.216.34"], 60)
        r._query = fake
        blockers = [asyncio.ensure_future(
            r.resolve_all(f"b{i}.example.com")) for i in range(8)]
        await asyncio.sleep(0.1)
        t = time.monotonic()
        ips = await r.resolve_all("queued.example.com")
        assert ips == ["93.184.216.34"]  # stale, not queue forever
        assert time.monotonic() - t < 3
        release.set()
        await asyncio.gather(*blockers, return_exceptions=True)
    asyncio.run(run())


def test_ttl0_evicts_stale_and_negative_serves_stale():
    async def run():
        r = _resolver(timeout=5, total_budget=10)
        now = time.time()
        r._cache["h.example.com"] = (["1.2.3.4"], now - 5, now + 600)
        r._store("h.example.com", ["5.6.7.8"], 0)
        assert "h.example.com" not in r._cache
        r._cache["h.example.com"] = (["1.2.3.4"], now - 5, now + 600)
        r._negative["h.example.com"] = now + 60
        # Negative cache must not brick a host with stale answer:
        # it should try resolve (and stale-serve on failure) --
        # here query succeeds fresh.
        async def fake(host, qtype):
            raise AssertionError()
        r._query = fake
        assert await r.resolve_all("h.example.com") == ["1.2.3.4"]
    asyncio.run(run())
