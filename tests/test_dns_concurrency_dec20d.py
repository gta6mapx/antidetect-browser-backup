#!/usr/bin/env python3
"""Dec 20 d220f5d log: whoer de/DNS Deutschland 80, but DoH all
providers OSError/timeout, upstream refused CONNECT to resolved
IP, identity drift language/languages remained.

Hypothesis: 16 parallel host resolutions x hedged providers x
A/AAAA race = up to ~160 concurrent SOCKS dials through one
Decodo session -> refusals/timeouts. Cap concurrency, coalesce,
back off on refusal, persist cache across launches (hashed
hostnames), and treat language representation (de vs de-DE) as
the same presented identity while foreign languages still drift.
"""
import asyncio
import os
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


def _resolver(**kw):
    from src.proxy.dns_doh import DohResolver
    kw.setdefault("chain", list(CHAIN))
    return DohResolver(dict(PROXY), **kw)


def test_concurrent_doh_queries_capped_under_page_load():
    resolver = _resolver(timeout=5.0, total_budget=20.0,
                         hedge_delay=0.05)
    state = {"now": 0, "peak": 0}

    async def fake_query(host, qtype):
        state["now"] += 1
        state["peak"] = max(state["peak"], state["now"])
        try:
            await asyncio.sleep(0.2)
            return ([ "93.184.216.34"], 60) if qtype == 1 \
                else ([], 0)
        finally:
            state["now"] -= 1

    resolver._query = fake_query

    async def run():
        return await asyncio.gather(*[
            resolver.resolve_all("host%d.example.com" % i)
            for i in range(10)])

    assert asyncio.run(run()) == [["93.184.216.34"]] * 10
    assert state["peak"] <= 4, state


def test_same_host_single_flight_coalesced():
    resolver = _resolver(timeout=5.0, hedge_delay=0.5)
    calls = []

    async def fake_query(host, qtype):
        calls.append((host, qtype))
        await asyncio.sleep(0.1)
        return (["93.184.216.34"], 60) if qtype == 1 else ([], 0)

    resolver._query = fake_query

    async def run():
        return await asyncio.gather(*[
            resolver.resolve_all("same.example.com")
            for _ in range(8)])

    assert asyncio.run(run()) == [["93.184.216.34"]] * 8
    assert len([c for c in calls if c[1] == 1]) == 1


def test_disk_cache_persists_across_launches_hashed(tmp_path):
    cache = str(tmp_path / "dns-cache.json")
    first = _resolver(cache_path=cache)

    async def ok_query(host, qtype):
        return (["93.184.216.34"], 60) if qtype == 1 else ([], 0)

    first._query = ok_query
    assert asyncio.run(first.resolve_all(
        "secret-host.example.com")) == ["93.184.216.34"]
    raw = open(cache, encoding="utf-8").read()
    assert "secret-host" not in raw  # hostname never on disk

    second = _resolver(cache_path=cache)
    calls = []

    async def dead_query(host, qtype):
        calls.append(host)
        raise asyncio.TimeoutError()

    second._query = dead_query
    # Fresh persisted answer: no DoH query at all on relaunch.
    assert asyncio.run(second.resolve_all(
        "secret-host.example.com")) == ["93.184.216.34"]
    assert calls == []


def test_disk_cache_stale_served_after_relaunch_when_dead(tmp_path):
    cache = str(tmp_path / "dns-cache.json")
    first = _resolver(cache_path=cache)

    async def ok_query(host, qtype):
        return (["93.184.216.34"], 60) if qtype == 1 else ([], 0)

    first._query = ok_query
    asyncio.run(first.resolve_all("known.example.com"))
    # Expire fresh TTL, keep stale window, persist again.
    ips, expiry, stale_until = first._cache["known.example.com"]
    first._cache["known.example.com"] = (
        ips, time.time() - 1, stale_until)
    first._save_disk_cache()

    second = _resolver(cache_path=cache, timeout=0.1,
                       total_budget=0.5, hedge_delay=0.02)

    async def dead_query(host, qtype):
        raise asyncio.TimeoutError()

    second._query = dead_query
    assert asyncio.run(second.resolve_all(
        "known.example.com")) == ["93.184.216.34"]


def test_upstream_refused_retry_backs_off_not_stampede():
    resolver = _resolver(timeout=5.0, total_budget=20.0,
                         hedge_delay=0.05)
    state = {"n": 0}

    async def refused_then_ok(host, qtype):
        if resolver._provider()["label"] == "Primary" \
                and state["n"] == 0:
            state["n"] += 1
            raise AssertionError("ruleset refused")
        return (["93.184.216.34"], 60) if qtype == 1 else ([], 0)

    resolver._query = refused_then_ok
    started = time.time()
    assert asyncio.run(resolver.resolve_all(
        "refused.example.com")) == ["93.184.216.34"]
    # Fresh-dial retry waits a backoff instead of hammering the
    # upstream session that just refused CONNECT.
    assert time.time() - started >= 0.4


def test_language_representation_not_drift_foreign_is(tmp_path):
    from src.browser.launcher import _identity_health
    from src.fingerprints.pinned import (
        ensure_pinned_identity, pin_health_expected)
    persona = {"name": "dedo proxy test", "os": "windows",
               "locale": "en-IE", "timezone": "Europe/Dublin",
               "_presented_locale": "de-DE",
               "_presented_languages": ["de-DE", "de"],
               "_presented_timezone": "Europe/Berlin"}
    ensure_pinned_identity(str(tmp_path), "windows",
                           persona=persona)
    expected = pin_health_expected(persona, str(tmp_path))
    observed = {k: v for k, v in expected.items() if v is not None}
    # Camoufox may present the base language only.
    observed.update({"language": "de", "languages": ["de"],
                     "timezone": "Europe/Berlin",
                     "maxTouchPoints": 0, "webdriver": False})

    class Page:
        def __init__(self, obs):
            self.obs = obs

        def evaluate(self, _js):
            return dict(self.obs)

    health = _identity_health(Page(observed), persona,
                              str(tmp_path))
    assert "language" not in health["drift"], health
    assert "languages" not in health["drift"], health

    foreign = dict(observed, language="fr",
                   languages=["fr", "en-US"])
    health = _identity_health(Page(foreign), persona,
                              str(tmp_path))
    assert "language" in health["drift"], health
    assert "languages" in health["drift"], health
