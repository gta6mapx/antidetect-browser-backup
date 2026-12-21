"""Lane B (Dec 21): DNS probe claim / disk-cache scope / hedge EMA /
malformed-host cooldown + ip-mode language list.

Reproduce-first for five findings:
H2 half-open probe claimed EVERY recovering provider, so a
   concurrent host found all claimed and fell through to Google.
H3 disk-cache scope ignored the proxy username: same endpoint,
   different sticky session/country shared cached answers.
H1 slow primary cancelled as hedge loser never recorded latency,
   so its EMA stayed empty and hedging fired for every host.
M1 malformed hostname failed inside the provider query and put
   healthy providers in cooldown.
L  Patchright derive_languages appended an en-US tail in ip mode
   and returned an explicit foreign list verbatim when its head
   matched the locale (DE exit must present de-DE,de only).
"""
import asyncio
import time

import pytest

from src.fingerprint.client_hints import (
    accept_language_header, derive_languages)
from src.proxy.dns_doh import DohResolver

PROXY = {"type": "socks5", "host": "127.0.0.1", "port": 1080,
         "username": "userA-session-de", "password": "secretA"}
CHAIN = [("dnsforge (DE)", "https://blank.dnsforge.de/dns-query"),
         ("Quad9", "https://dns.quad9.net/dns-query"),
         ("Cloudflare", "https://cloudflare-dns.com/dns-query"),
         ("Google (last resort)", "https://dns.google/dns-query")]


def _resolver(**kw):
    kw.setdefault("chain", CHAIN)
    return DohResolver(dict(PROXY), **kw)


# -- H2: half-open probe claim -------------------------------------------

def test_probe_claims_only_first_provider():
    resolver = _resolver()
    for provider in resolver._providers:
        provider["needs_probe"] = True
    order, claimed = resolver._provider_order()
    assert claimed == [resolver._providers[0]]
    # Fallbacks stay in this resolution's order: if the probe
    # fails, the same host can still walk the chain.
    assert len(order) == len(CHAIN)
    # Concurrent host while the first probe is in flight: it must
    # claim the NEXT provider, not find everything claimed and
    # land on Google (last resort).
    order2, claimed2 = resolver._provider_order()
    assert claimed2 == [resolver._providers[1]]
    assert order2[0] is resolver._providers[1]
    assert order2[0] is not resolver._providers[-1]


# -- H3: disk cache scope includes username hash --------------------------

def test_disk_cache_scoped_by_username(tmp_path):
    cache = str(tmp_path / "dns-cache.json")
    first = _resolver(cache_path=cache)
    first._store("example.com", ["93.184.216.34"], 300)
    raw = open(cache, encoding="utf-8").read()
    assert "userA-session-de" not in raw  # no raw credential on disk
    assert "secretA" not in raw
    # Same endpoint, different username = different sticky exit:
    # must NOT inherit the first session's cached answers.
    other = DohResolver(dict(PROXY, username="userB-session-fr",
                             password="secretB"),
                        chain=CHAIN, cache_path=cache)
    assert other._disk_cache == {}
    assert other._cache_scope != first._cache_scope
    # Same username reloads its own cache.
    again = _resolver(cache_path=cache)
    assert asyncio.run(again.resolve_all("example.com")) == \
        ["93.184.216.34"]


# -- H1: cancelled hedge loser records lower-bound EMA --------------------

def test_cancelled_loser_records_latency_ema():
    resolver = _resolver(hedge_delay=0.05, total_budget=5.0)

    async def fake_via(provider, host, budget):
        if provider is resolver._providers[0]:
            await asyncio.sleep(30)  # slow primary, cancelled loser
        return ["93.184.216.34"], 300

    resolver._resolve_via = fake_via
    ips = asyncio.run(resolver._resolve_uncached("example.com"))
    assert ips == ["93.184.216.34"]
    ema = resolver._providers[0]["latency_ema"]
    # Elapsed-at-cancel is a lower bound on the primary's latency:
    # recorded (so the next hedge waits ~1.5x it), not inflated.
    assert ema is not None and 0.04 <= ema < 1.0
    # A cancelled loser is not a failure: no cooldown.
    assert resolver._providers[0]["cooldown_until"] <= time.monotonic()


def test_cancelled_loser_does_not_shrink_known_ema():
    resolver = _resolver(hedge_delay=0.05, total_budget=2.0)
    resolver._providers[0]["latency_ema"] = 5.0

    async def fake_via(provider, host, budget):
        if provider is resolver._providers[0]:
            await asyncio.sleep(30)
        return ["93.184.216.34"], 300

    resolver._resolve_via = fake_via
    asyncio.run(resolver._resolve_uncached("example.com"))
    # Elapsed (~hedge delay) is only a lower bound; blending it in
    # would shrink a known-slow EMA toward the hedge delay.
    assert resolver._providers[0]["latency_ema"] == 5.0


# -- M1: malformed hostname is a local error, no cooldown -----------------

@pytest.mark.parametrize("host", [
    "a" * 64 + ".example.com",   # label > 63 bytes: idna raises
    "a..example.com",            # empty label
    "exa mple.com",              # space
    "example.com:443",           # port smuggled into hostname
    "exam/ple.com",              # path separator
    ".".join(["a" * 63] * 5) + ".com",  # total > 253 chars
])
def test_malformed_hostname_no_provider_cooldown(host):
    resolver = _resolver(hedge_delay=0.01, total_budget=2.0)
    dials = []

    async def fake_acquire(provider):
        dials.append(provider["label"])
        raise ConnectionRefusedError("must not be reached")

    resolver._acquire = fake_acquire
    with pytest.raises(OSError):
        asyncio.run(resolver.resolve_all(host))
    assert dials == []  # validated before any provider is touched
    assert all(p["cooldown_until"] <= time.monotonic()
               and not p["needs_probe"]
               for p in resolver._providers)
    assert host.lower() not in resolver._negative


def test_valid_idn_and_underscore_hosts_still_resolve():
    resolver = _resolver()
    seen = []

    async def fake_via(provider, host, budget):
        seen.append(host)
        return ["93.184.216.34"], 300

    resolver._resolve_via = fake_via
    assert asyncio.run(resolver.resolve_all("münchen.de")) == \
        ["93.184.216.34"]
    assert asyncio.run(
        resolver.resolve_all("_dmarc.example.com")) == \
        ["93.184.216.34"]
    assert seen == ["münchen.de", "_dmarc.example.com"]


# -- L: ip-mode languages are exit-country only ---------------------------

def test_ip_mode_languages_de_only_no_en_tail():
    persona = {"language_mode": "ip", "locale": "de-DE",
               "timezone": "Europe/Berlin"}
    assert derive_languages(persona) == ["de-DE", "de"]
    assert accept_language_header(persona) == "de-DE,de;q=0.9"


def test_ip_mode_explicit_foreign_list_not_verbatim():
    # Head matches the locale but the tail is foreign: ip mode
    # must not present it verbatim.
    persona = {"language_mode": "ip", "locale": "de-DE",
               "timezone": "Europe/Berlin",
               "languages": ["de-DE", "fr-FR", "en-US", "en"]}
    assert derive_languages(persona) == ["de-DE", "de"]
    persona["languages"] = ["fr-FR", "en-US"]
    assert derive_languages(persona) == ["de-DE", "de"]


def test_ip_mode_en_exit_keeps_en_pair():
    persona = {"language_mode": "ip", "locale": "de-DE",
               "timezone": "Europe/Berlin",
               "_effective_country": "US"}
    assert derive_languages(persona) == ["en-US", "en"]


def test_custom_mode_languages_verbatim():
    persona = {"language_mode": "custom", "locale": "de-DE",
               "timezone": "Europe/Berlin",
               "languages": ["de-DE", "fr-FR", "en-US", "en"]}
    assert derive_languages(persona) == \
        ["de-DE", "fr-FR", "en-US", "en"]
    # Custom without an explicit list keeps the old expansion.
    del persona["languages"]
    assert derive_languages(persona) == ["de-DE", "de", "en-US", "en"]
