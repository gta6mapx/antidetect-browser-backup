#!/usr/bin/env python3
"""Dec 20 log 379a505: DNS chain all-timeout + identity drift noise.

Log: single launch, de-DE/Berlin via last-known, whoer 80 de —
but every DoH provider timed out sequentially (fail-closed,
scamalytics startup timeout) and IDENTITY drift listed
hardwareConcurrency/innerWidth/innerHeight/language/languages/
timezone although de/Berlin was the intentional presentation.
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


def test_slow_primary_hedges_to_fallback_not_sequential():
    """Primary hangs (slow Decodo): fallback must start after a
    short hedge delay, not after primary's full attempt timeout."""
    resolver = _resolver(timeout=5.0, total_budget=20.0,
                         hedge_delay=0.2)
    calls = []

    async def fake_query(host, qtype):
        label = resolver._provider()["label"]
        calls.append(label)
        if label == "Primary":
            await asyncio.sleep(10)
        return (["93.184.216.34"], 60) if qtype == 1 else ([], 0)

    resolver._query = fake_query
    started = time.time()
    ips = asyncio.run(resolver.resolve_all("slow.example.com"))
    elapsed = time.time() - started
    assert ips == ["93.184.216.34"]
    assert elapsed < 2.0, elapsed  # not 5s sequential timeout
    assert "Fallback" in calls
    assert "Google (last resort)" not in calls  # Google stays last


def test_fast_primary_never_queries_fallback():
    """Country-pin preference: a healthy primary answers alone."""
    resolver = _resolver(timeout=5.0, hedge_delay=0.5)
    calls = []

    async def fake_query(host, qtype):
        calls.append(resolver._provider()["label"])
        return (["93.184.216.34"], 60) if qtype == 1 else ([], 0)

    resolver._query = fake_query
    assert asyncio.run(
        resolver.resolve_all("fast.example.com")) == ["93.184.216.34"]
    assert set(calls) == {"Primary"}


def test_stale_cache_served_when_chain_fails():
    """Expired positive answer is stale-if-error, not deleted:
    all-provider timeout must not brick a known host."""
    resolver = _resolver(timeout=0.2, total_budget=1.0,
                         hedge_delay=0.05)
    state = {"dead": False}

    async def fake_query(host, qtype):
        if state["dead"]:
            raise asyncio.TimeoutError()
        return (["93.184.216.34"], 60) if qtype == 1 else ([], 0)

    resolver._query = fake_query
    assert asyncio.run(
        resolver.resolve_all("known.example.com")) == ["93.184.216.34"]
    # Expire the entry (still inside stale window).
    ips, expiry, *rest = resolver._cache["known.example.com"]
    resolver._cache["known.example.com"] = tuple(
        [ips, time.time() - 1] + list(rest))
    state["dead"] = True
    assert asyncio.run(
        resolver.resolve_all("known.example.com")) == ["93.184.216.34"]


def test_authoritative_nxdomain_evicts_stale():
    """NXDOMAIN is authoritative: stale must NOT be served."""
    from src.proxy.dns_doh import _NxDomainError
    resolver = _resolver(timeout=0.2, total_budget=1.0,
                         hedge_delay=0.05)
    state = {"nx": False}

    async def fake_query(host, qtype):
        if state["nx"]:
            raise _NxDomainError("NXDOMAIN")
        return (["93.184.216.34"], 60) if qtype == 1 else ([], 0)

    resolver._query = fake_query
    asyncio.run(resolver.resolve_all("gone.example.com"))
    ips, expiry, *rest = resolver._cache["gone.example.com"]
    resolver._cache["gone.example.com"] = tuple(
        [ips, time.time() - 1] + list(rest))
    state["nx"] = True
    with pytest.raises(OSError):
        asyncio.run(resolver.resolve_all("gone.example.com"))


def test_timeout_cooldown_shorter_than_hard_failure():
    """All-timeout through a slow proxy must not cool the whole
    chain down for the full 30s (log: repeated fail-closed)."""
    resolver = _resolver(timeout=0.1, total_budget=0.5,
                         hedge_delay=0.02, cooldown=30.0)

    async def fake_query(host, qtype):
        raise asyncio.TimeoutError()

    resolver._query = fake_query
    with pytest.raises(OSError):
        asyncio.run(resolver.resolve_all("dead.example.com"))
    now = time.monotonic()
    for provider in resolver._providers:
        assert provider["cooldown_until"] - now <= 11.0


def test_presented_geo_is_health_baseline_not_drift(tmp_path):
    """Intentional presented de-DE/Berlin (last-known exit) must
    re-baseline health; stored en-IE/Dublin is not drift."""
    from src.fingerprints.pinned import pin_health_expected
    persona = {"name": "dedo proxy test", "os": "windows",
               "locale": "en-IE", "timezone": "Europe/Dublin",
               "language_mode": "ip", "timezone_mode": "ip",
               "_presented_locale": "de-DE",
               "_presented_languages": ["de-DE", "de"],
               "_presented_timezone": "Europe/Berlin"}
    expected = pin_health_expected(persona, str(tmp_path))
    assert expected["language"] == "de-DE"
    assert expected["languages"] == ["de-DE", "de"]
    assert expected["timezone"] == "Europe/Berlin"
    # Window-size noise is not identity drift.
    assert "innerWidth" not in expected
    assert "innerHeight" not in expected


def test_finalize_records_presented_geo_on_persona():
    """_finalize_geoip_kwargs records what will actually present
    so _identity_health compares against it."""
    from src.browser.launcher import _finalize_geoip_kwargs
    persona = {"name": "dedo proxy test", "os": "windows",
               "locale": "en-IE", "timezone": "Europe/Dublin",
               "language_mode": "ip", "timezone_mode": "ip",
               "proxy": {"type": "socks5", "host": "127.0.0.1",
                         "port": 9, "country": "DE"}}
    kwargs = {"geoip": True, "proxy": {"server": "socks5://127.0.0.1:9"}}

    def boom(_proxy_str):
        raise TimeoutError("public_ip lookup exceeded 15s")

    out = _finalize_geoip_kwargs(persona, kwargs, lookup=boom)
    assert out["locale"] == "de-DE"
    assert persona["_presented_locale"] == "de-DE"
    assert persona["_presented_languages"] == ["de-DE", "de"]
    assert persona["_presented_timezone"] == "Europe/Berlin"


def test_plausible_cpu_count_not_drift(tmp_path):
    from src.browser.launcher import _identity_health
    from src.fingerprints.pinned import (
        ensure_pinned_identity, pin_health_expected)
    persona = {"name": "dedo proxy test", "os": "windows",
               "locale": "en-IE", "timezone": "Europe/Dublin",
               "_presented_locale": "de-DE",
               "_presented_languages": ["de-DE", "de"],
               "_presented_timezone": "Europe/Berlin"}
    ensure_pinned_identity(str(tmp_path), "windows", persona=persona)
    expected = pin_health_expected(persona, str(tmp_path))
    observed = {k: v for k, v in expected.items() if v is not None}
    observed.update({"hardwareConcurrency": 12,
                     "innerWidth": 1920, "innerHeight": 1040,
                     "language": "de-DE",
                     "languages": ["de-DE", "de"],
                     "timezone": "Europe/Berlin",
                     "maxTouchPoints": 0, "webdriver": False})

    class Page:
        def evaluate(self, _js):
            return dict(observed)

    health = _identity_health(Page(), persona, str(tmp_path))
    assert health["drift"] == {}, health
    assert health["status"] == "ok"
