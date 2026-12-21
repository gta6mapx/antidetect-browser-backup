"""Country-matched DNS-over-HTTPS resolution inside the local relay.

Why this exists (whoer DNS Singapore, Dec 14 2026): with a SOCKS5
proxy the browser hands hostnames to the proxy and the *proxy
provider's* resolver answers — Decodo's resolver egresses via Google
in Singapore, so whoer showed DNS=Singapore for a Frankfurt exit.
Browser-native DoH cannot fix that: verified on the VM with CONNECT
capture that (a) Camoufox/Firefox TRR prefs never produce a DoH
connection through the proxy (hostname still goes to SOCKS), and
(b) Chromium disables Secure DNS when a proxy is configured
(hostname goes to SOCKS). The resolver choice therefore has to be
made by our own relay: it intercepts the CONNECT hostname, resolves
it via a chosen DoH provider *through the upstream proxy* (so the
provider sees the proxy exit, and a country-pinned provider answers
from that country), then CONNECTs upstream to the resulting IP.

Fail-closed: if DoH resolution fails the connection fails — the
hostname is never handed to the upstream resolver as a fallback
(that fallback is exactly the Singapore leak). The one hostname the
upstream resolver still sees is the DoH provider's own, which reveals
nothing about visited sites.

Provider fallback (Dec 16 2026, Husnain's PC): the single-provider
version bricked browsing when Quad9 was unreachable through his
Decodo exit — every resolution failed fail-closed and every page
died NS_ERROR_NET_EMPTY_RESPONSE. Resolution now walks a chain
(country-pinned -> Quad9 -> Cloudflare -> dnsforge -> ffmuc ->
Google LAST, the old Singapore-leak resolver: browsing alive and
logged beats a dead profile), all still through the upstream
proxy, still fail-closed if EVERY provider fails. A failed
provider cools down 30s; per-attempt ~6s capped by an equal
share of the remaining ~15s total budget (hanging providers
cannot starve Google last), primary retried first after
cooldown via a single half-open probe (lane1).
NXDOMAIN and private-only answers are authoritative (no
fallback); REFUSED (Quad9 refuses French exits, court order)
falls back like any provider failure.

Adversarial re-test (Dec 15 2026) hardened this module:
* resolutions run in parallel (per-host in-flight dedupe + a
  concurrency cap) with a keep-alive connection pool to the DoH
  provider — the first version serialized every hostname behind one
  lock and one fresh TCP+TLS dial, so a page with 20 hosts on a slow
  net took 20x the DoH latency;
* a total time budget per query (slow-drip responses cannot hold a
  slot forever);
* custom endpoints are validated (https only, http only for
  loopback dev) — an invalid stored URL falls back to the
  country provider with a loud log instead of bricking the profile;
* loopback / private / intranet targets are BLOCKED in the relay
  (fail-closed, one policy for ``localhost``, ``127.0.0.1`` and
  ``::1`` alike — a proxied profile must never reach this machine's
  or the proxy provider's local services, and intranet names never
  leak to the DoH provider);
* all A/AAAA answers are returned so the relay can fall through to
  the next IP when the first refuses;
* negative caching + a bounded cache.

Persona contract (flat persona):
  dns_mode: "auto" (default) | "doh" | "proxy"
    auto  -> doh when the profile has a proxy, untouched otherwise
    doh   -> always DoH-through-proxy (needs a proxy; without one
             there is no tunnel to carry it, so it stays off and
             the launch log says so)
    proxy -> legacy behaviour: upstream resolver answers
  dns_doh_url: optional custom https DoH endpoint override.

SOCKS4 exception (lane5 HIGH-1): base SOCKS4 has no hostname field,
so ``proxy`` mode would resolve every hostname LOCALLY (the exact
leak DoH exists to prevent) and pproxy would send ``user:pass`` as
the SOCKS4 userid. For socks4 upstreams DoH interception is therefore
forced regardless of mode (``forced_doh_reason`` in the plan), and
the relay sends the username only as userid. There is no silent
local-DNS path.
"""

import asyncio
import base64
import contextvars
import hashlib
import ipaddress
import json
import logging
import os
import random
import secrets
import ssl
import struct
import time
from urllib.parse import urlsplit

_log = logging.getLogger(__name__)

#: Country-pinned DoH providers (free, no account, reputable).
#: DE/AT: dnsforge (German, DE-only unicast). Digitalcourage was
#: the old DE pin but has NO DoH service (DoT only, research
#: Dec 16 2026) — the DE-pinned DNS could never have worked.
#: dnsforge rate-limits heavy use (caveat); doh.ffmuc.net (Munich
#: Freifunk, DE) is the next German fallback in the chain.
#: Mullvad public DNS shut down 2026-11-02, so SE has no pin and
#: uses the default chain.
_COUNTRY_PROVIDERS = {
    "DE": ("dnsforge (DE)", "https://blank.dnsforge.de/dns-query"),
    "AT": ("dnsforge (DE)", "https://blank.dnsforge.de/dns-query"),
    "CH": ("Quad9 (CH)", "https://dns.quad9.net/dns-query"),
}
#: Default: Quad9 anycast — queried through the proxy exit, so the
#: answering node is USUALLY near the exit country, but anycast is
#: not country-pinned: the answering node may egress in a neighbour
#: country (lane5 HIGH-3). Plans label this honestly
#: (``country_guaranteed=False``) instead of claiming a match.
_DEFAULT_PROVIDER = ("Quad9 (anycast via proxy exit, "
                     "NOT country-guaranteed)",
                     "https://dns.quad9.net/dns-query")
#: Fallback chain after the primary (country-pinned or custom).
#: Google is LAST on purpose: it is the resolver whose Singapore
#: egress caused the original whoer mismatch — used only when
#: every better provider failed through this proxy exit, with a
#: loud log line, because a live profile beats a dead one.
_FALLBACK_CHAIN = (
    ("Quad9", "https://dns.quad9.net/dns-query"),
    ("Cloudflare", "https://cloudflare-dns.com/dns-query"),
    ("dnsforge (DE)", "https://blank.dnsforge.de/dns-query"),
    ("ffmuc (DE)", "https://doh.ffmuc.net/dns-query"),
    ("Google (last resort)", "https://dns.google/dns-query"),
)


def _provider_chain(primary):
    """[primary] + fallback chain, deduped by URL, order kept."""
    chain, seen = [], set()
    for label, url in [primary] + list(_FALLBACK_CHAIN):
        if url not in seen:
            seen.add(url)
            chain.append((label, url))
    return chain

DNS_MODES = ("auto", "doh", "proxy")

_MAX_CACHE = 1024
_NEGATIVE_TTL_S = 10.0
_TRANSIENT_NEGATIVE_TTL_S = 3.0
_STALE_IF_ERROR_S = 3600.0
_HEDGE_DELAY_S = 2.5
_TIMEOUT_COOLDOWN_S = 10.0
_MAX_ATTEMPT_TIMEOUT_S = 12.0
# Dec 20 d220f5d: 16 hosts x hedged providers x A/AAAA race was
# up to ~160 concurrent SOCKS dials through one Decodo session;
# upstream refused CONNECTs and every provider timed out. Cap
# host resolutions, hedged providers per host, and total DoH
# queries in flight -- pooled keep-alive makes 2 hosts plenty.
_MAX_PARALLEL = 4  # A-first: 4 hosts x 1 query = query cap
_MAX_DOH_QUERIES = 4
_MAX_HEDGED_PROVIDERS = 2
_REFUSAL_BACKOFF_BASE_S = 0.5
_REFUSAL_BACKOFF_CAP_S = 4.0
_MAX_POOL = 8
#: Same provider+error-kind failure is logged at most this often:
#: a dead DoH path fails every hostname, and the console/log must
#: show the cause once, not once per page asset.
_FAIL_LOG_INTERVAL_S = 60.0
#: Provider fallback timing (Dec 16): a failed provider is skipped
#: for this long, each attempt is bounded, and the whole chain
#: walk has a total budget so launch/page loads cannot stall.
_PROVIDER_COOLDOWN_S = 30.0
_ATTEMPT_TIMEOUT_S = 6.0
# Dec 17: 15s total gave each of 6 providers only ~2.5s; on a
# slow residential proxy every provider timed out and browsing
# died until the upstream recovered. 30s total = ~5s share each,
# Google still reachable, worst case bounded + negative-cached.
_TOTAL_BUDGET_S = 30.0


class _AuthoritativeDnsError(OSError):
    """Authoritative answer (NXDOMAIN / private-only): trying
    another provider cannot change it, so NO fallback."""


class _NxDomainError(_AuthoritativeDnsError):
    pass


class _NoDataError(_AuthoritativeDnsError):
    """NOERROR with no A and no AAAA answer (lane1 #4): the name
    exists but has no address records. Authoritative like
    NXDOMAIN — walking the chain only cools down every healthy
    provider for one address-less hostname."""


class _ResponseMismatchError(OSError):
    """Response does not match the query (wrong question name /
    txid / answer owner outside the CNAME chain, lane1 #4).
    Another provider may answer correctly, so fall back — but
    this is a per-response fault, not provider ill-health, so
    it must NOT put providers in cooldown (one bad hostname
    would otherwise brick the next 30s for every host)."""


def _provider_label(host):
    """Short provider name for log lines (never a visited host)."""
    h = str(host or "").lower()
    if "quad9" in h:
        return "Quad9"
    if "cloudflare" in h:
        return "Cloudflare"
    if "dnsforge" in h:
        return "dnsforge"
    if "ffmuc" in h:
        return "ffmuc"
    if "dns.google" in h:
        return "Google"
    return h or "unknown"


def _doh_error_kind(exc):
    """Coarse failure kind for logs/status; no hostnames, no raw
    exception text (it can embed the visited hostname)."""
    if exc is None:
        return "no_answer"
    if isinstance(exc, _ResponseMismatchError):
        return "response_mismatch"
    if isinstance(exc, _NoDataError):
        return "no_answer"
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return "timeout"
    if isinstance(exc, AssertionError):
        # pproxy raises bare AssertionError when the upstream
        # refuses the SOCKS CONNECT (Decodo ruleset, Dec 20).
        return "upstream_refused"
    if isinstance(exc, asyncio.IncompleteReadError):
        return "connection_closed"
    if isinstance(exc, (ConnectionResetError, ConnectionAbortedError)):
        return "connection_reset" if isinstance(
            exc, ConnectionResetError) else "connection_closed"
    if isinstance(exc, ConnectionRefusedError):
        return "connection_refused"
    if isinstance(exc, ssl.SSLError):
        return "tls_error"
    if getattr(exc, "errno", None) in (10054, 104):
        return "connection_reset"
    text = str(exc).lower()
    if "10054" in text or "forcibly closed" in text \
            or "connection reset" in text:
        return "connection_reset"
    if "auth refused" in text or "method refused" in text:
        return "auth_refused"
    if "refused rcode" in text:
        return "dns_refused"
    if "connect refused" in text:
        return "connect_refused"
    if "timeout" in text or "timed out" in text:
        return "timeout"
    if "ssl" in text or "certificate" in text or "tls" in text:
        return "tls_error"
    if "http error" in text:
        return "http_error"
    if "closed" in text or "eof" in text:
        return "connection_closed"
    if "no a/aaaa" in text or "no answer" in text:
        return "no_answer"
    return "query_failed"


def validate_doh_url(url):
    """Return an error string, or None when ``url`` is a usable DoH
    endpoint. https only (http would send DNS in plaintext through
    the proxy), except http on loopback for local dev/test servers.
    No credentials in the URL (they would end up in logs)."""
    if not isinstance(url, str) or not url.strip():
        return "dns_doh_url must be a non-empty https URL"
    parts = urlsplit(url.strip())
    if parts.scheme.lower() not in ("https", "http"):
        return "dns_doh_url must start with https://"
    if not parts.hostname:
        return "dns_doh_url has no host"
    if parts.username or parts.password:
        return "dns_doh_url must not contain credentials"
    try:
        port = parts.port
    except ValueError:
        return "dns_doh_url has an invalid port"
    if port is not None and not (1 <= port <= 65535):
        return "dns_doh_url has an invalid port"
    if parts.scheme.lower() == "http":
        host = parts.hostname.lower()
        loopback = host in ("localhost",) or host.endswith(".localhost")
        if not loopback:
            try:
                loopback = ipaddress.ip_address(host).is_loopback
            except ValueError:
                loopback = False
        if not loopback:
            return ("dns_doh_url must use https:// "
                    "(http would send DNS in plaintext)")
    return None


def is_local_host(host):
    """True for localhost and *.localhost names."""
    h = str(host or "").strip().lower().rstrip(".")
    return h == "localhost" or h.endswith(".localhost")


#: Intranet suffixes that must never leak to a DoH provider or the
#: upstream resolver, and must never be dialed through the proxy
#: into the provider's LAN (lane5 MED-9).
_INTRANET_SUFFIXES = (".local", ".lan", ".internal", ".home",
                      ".corp", ".intranet", ".localdomain")


def is_blocked_target(host):
    """True when a relay target must be refused fail-closed.

    One policy for every loopback spelling (lane5 HIGH-2):
    ``localhost``/``*.localhost``, loopback/private/reserved/
    link-local/multicast IP literals, intranet suffixes and
    single-label names (``printer``) are all blocked — never dialed
    directly (local-service reachability from profile content),
    never sent to DoH/upstream DNS (intranet-name leak), never
    CONNECTed into the proxy provider's LAN. Public hostnames and
    global IP literals pass.
    """
    h = str(host or "").strip().lower().rstrip(".")
    if not h:
        return True
    if is_local_host(h) or h.endswith(_INTRANET_SUFFIXES):
        return True
    try:
        return not ipaddress.ip_address(h).is_global
    except ValueError:
        pass
    return "." not in h  # single-label intranet name


def validate_hostname(host):
    """Error string for a malformed hostname, or None (laneB M1).

    Checked LOCALLY before any provider is touched: a label over
    63 bytes made ``_build_query`` raise inside the provider
    attempt, and empty labels / spaces / a smuggled ``:port``
    produced a garbage wire query — every healthy provider then
    took a 30s cooldown for one bad hostname. IDN labels and
    underscore service names (``_dmarc``) stay valid.
    """
    h = str(host or "").strip().rstrip(".")
    if not h or len(h) > 253:
        return "malformed hostname (empty or over 253 chars)"
    for label in h.split("."):
        if not label:
            return "malformed hostname (empty label)"
        if not all(ch.isalnum() or ch in "-_" for ch in label):
            return "malformed hostname (bad character)"
        try:
            encoded = label.encode("idna")
        except (UnicodeError, ValueError):
            return "malformed hostname (bad IDNA label)"
        if not 1 <= len(encoded) <= 63:
            return "malformed hostname (label over 63 bytes)"
    return None


def _is_global_ip(ip):
    try:
        return ipaddress.ip_address(str(ip)).is_global
    except ValueError:
        return False


def http_status_code(status_line):
    """Parse the numeric status from an HTTP status line, or None.

    Lane5 MED-4: substring checks (``b" 200" in status``) accepted
    ``407 Proxy Authentication Required 200`` as an open tunnel.
    Only the status-code token counts.
    """
    if isinstance(status_line, bytes):
        status_line = status_line.decode("latin1", "replace")
    parts = str(status_line or "").strip().split()
    if len(parts) < 2 or not parts[0].upper().startswith("HTTP/"):
        return None
    try:
        return int(parts[1])
    except ValueError:
        return None


def locale_region(locale):
    """ISO-2 region from a BCP47 locale, or None (lane5 HIGH-3).

    ``de-DE-u-co-phonebk`` -> DE (extension subtags after the ``u``
    singleton are not the region); ``es-419`` -> None (419 is a
    UN M.49 area, not a country); ``zh-Hant-TW`` -> TW (script
    skipped). The old rsplit("-") parse missed all three shapes.
    """
    parts = str(locale or "").strip().replace("_", "-").split("-")
    if len(parts) < 2 or not parts[0].isalpha():
        return None
    for sub in parts[1:]:
        if len(sub) == 1:
            break  # extension/private-use singleton: region is past
        if len(sub) == 4 and sub.isalpha():
            continue  # script subtag
        if len(sub) == 2 and sub.isalpha():
            return sub.upper()
        if len(sub) == 3 and sub.isdigit():
            return None  # area code, not a country
        # variant subtags: keep scanning
    return None


def persona_country(persona):
    """Best-known persona/proxy country (ISO-2) or None.

    Order: effective exit country (set by launch persona
    resolution), timezone country, locale region. ``timezone_mode=
    real`` presents the HOST zone, so the stored timezone must not
    pick the DNS country (lane5 HIGH-3).
    """
    return persona_country_source(persona)[0]


def persona_country_source(persona):
    """(country, source) where source is exit|timezone|locale|None."""
    if not isinstance(persona, dict):
        return None, None
    country = str(persona.get("_effective_country") or "").strip().upper()
    if len(country) == 2 and country.isalpha():
        return country, "exit"
    tz_mode = str(persona.get("timezone_mode") or "ip").strip().lower()
    if tz_mode != "real":
        try:
            from src.proxy.geosync import country_from_timezone
            country = country_from_timezone(persona.get("timezone"))
            if country:
                return country, "timezone"
        except Exception:
            pass
    region = locale_region(persona.get("locale"))
    if region:
        return region, "locale"
    return None, None


def dns_plan(persona, default_mode=None):
    """Resolve the DNS plan for a persona launch.

    Returns dict {mode, effective_mode, doh_url, provider, country,
    country_source, country_guaranteed, active, warnings, ...}
    where ``active`` means relay DoH interception should run. Pure.
    An invalid custom endpoint never bricks the profile: it falls
    back to the country provider and ``custom_invalid`` carries the
    reason for the launch log. SOCKS4 forces DoH (HIGH-1: proxy
    mode would resolve locally). Anycast/custom providers are
    labelled ``country_guaranteed=False`` (HIGH-3).
    """
    persona = persona if isinstance(persona, dict) else {}
    mode = str(persona.get("dns_mode") or default_mode or "auto").lower()
    if mode not in DNS_MODES:
        mode = "auto"
    country, country_source = persona_country_source(persona)
    custom = str(persona.get("dns_doh_url") or "").strip()
    custom_invalid = None
    pinned = country in _COUNTRY_PROVIDERS
    if custom:
        custom_invalid = validate_doh_url(custom)
        if custom_invalid:
            provider, url = _COUNTRY_PROVIDERS.get(
                country, _DEFAULT_PROVIDER)
            provider = provider + " (custom dns_doh_url invalid: %s)" \
                % custom_invalid
            guaranteed = pinned
        else:
            provider, url = "custom (country not guaranteed)", custom
            guaranteed = False
    else:
        provider, url = _COUNTRY_PROVIDERS.get(country, _DEFAULT_PROVIDER)
        guaranteed = pinned
    proxy = persona.get("proxy") if isinstance(
        persona.get("proxy"), dict) else {}
    has_proxy = bool(proxy)
    ptype = str(proxy.get("type") or "").strip().lower()
    warnings = []
    forced = None
    effective_mode = mode
    if has_proxy and ptype.startswith("socks4") and mode == "proxy":
        # HIGH-1 fail-closed: SOCKS4 cannot carry a hostname, so
        # proxy mode = local resolution of every visited name.
        effective_mode = "doh"
        forced = ("socks4 + dns_mode=proxy would resolve hostnames "
                  "locally (SOCKS4 has no hostname field); DoH "
                  "interception forced")
        warnings.append(forced)
    active = has_proxy and effective_mode in ("auto", "doh")
    if mode == "doh" and not has_proxy:
        warnings.append(
            "dns_mode=doh but profile has no proxy: DoH inactive, "
            "system DNS applies (no tunnel to carry DoH)")
    if active and not guaranteed:
        warnings.append(
            "DNS provider is not country-pinned for %s; answering "
            "node country is not guaranteed" % (country or "unknown"))
    if active and country_source != "exit":
        warnings.append(
            "DNS country from %s, not verified against the actual "
            "proxy exit" % (country_source or "no source"))
    # Custom endpoint stays FIRST (operator choice wins), but a
    # dead custom endpoint now falls back to the standard chain
    # with a loud log instead of bricking the profile (Dec 16).
    chain = _provider_chain((provider, url))
    return {"mode": mode, "effective_mode": effective_mode,
            "doh_url": url, "provider": provider,
            "doh_chain": chain,
            "country": country, "country_source": country_source,
            "country_guaranteed": guaranteed, "active": active,
            "has_proxy": has_proxy, "custom_invalid": custom_invalid,
            "forced_doh_reason": forced, "warnings": warnings}


def _stored_default_dns_mode():
    """Operator ``default_dns_mode`` preference, or None (MED-5).

    Read-only sqlite peek at the profiles DB settings table; never
    creates the DB/file as a launch side effect.
    """
    try:
        import os
        import sqlite3
        from src import paths as _paths
        db = _paths.profiles_db()
        if not os.path.exists(db):
            return None
        conn = sqlite3.connect("file:%s?mode=ro" % db, uri=True)
        try:
            row = conn.execute(
                "SELECT value FROM settings WHERE key = ?",
                ("default_dns_mode",)).fetchone()
        finally:
            conn.close()
        value = str(row[0]).strip().lower() if row and row[0] else None
        return value if value in DNS_MODES else None
    except Exception:
        return None


def launch_dns_plan(persona, default_mode=None, exit_resolver=None):
    """DNS plan for a real launch (lane5 HIGH-3 + MED-5).

    Threads the operator ``default_dns_mode`` setting (previously
    dead: saved but never passed to any launch site) and, when ip
    modes are in play and no effective country is set yet, resolves
    the ACTUAL exit geo first (cached ``resolve_exit_geo``, same as
    Patchright) so Camoufox no longer picks the DNS provider from a
    stale stored timezone while its geoip presents the exit's
    timezone/locale. Resolution failure keeps the stored-persona
    plan with an explicit unverified warning — never silent.
    """
    persona = persona if isinstance(persona, dict) else {}
    if default_mode is None and not persona.get("dns_mode"):
        default_mode = _stored_default_dns_mode()
    plan = dns_plan(persona, default_mode=default_mode)
    if not plan["active"] or persona.get("_effective_country"):
        return plan
    tz_mode = str(persona.get("timezone_mode") or "ip").lower()
    lang_mode = str(persona.get("language_mode") or "ip").lower()
    if tz_mode != "ip" and lang_mode != "ip":
        return plan  # custom/real identity: stored values present
    try:
        if exit_resolver is not None:
            geo = exit_resolver(persona)
        else:
            from src.fingerprint.effective import resolve_exit_geo
            geo = resolve_exit_geo(persona)
    except Exception:
        geo = None
    country = str((geo or {}).get("country") or "").strip().upper()
    if len(country) == 2 and country.isalpha():
        resolved = dict(persona, _effective_country=country)
        return dns_plan(resolved, default_mode=default_mode)
    plan = dict(plan)
    plan["warnings"] = list(plan["warnings"]) + [
        "proxy exit country could not be verified before launch; "
        "DNS provider chosen from stored persona"]
    return plan


def _build_query(host, qtype):
    txid = secrets.randbelow(0x10000)
    header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(part)]) + part.encode("idna")
                     for part in host.rstrip(".").split(".")) + b"\x00"
    return txid, header + qname + struct.pack(">HH", qtype, 1)


def _decode_name(data, offset):
    """Decode a (possibly compressed) DNS name -> (name, next_off).

    Loop/bounds-safe: compression pointers must point backwards
    into the message and are followed at most 16 times.
    """
    labels, next_off, jumps = [], None, 0
    while True:
        if offset >= len(data):
            raise OSError("DoH response name out of bounds")
        length = data[offset]
        if length == 0:
            if next_off is None:
                next_off = offset + 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 2 > len(data):
                raise OSError("DoH response name out of bounds")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if next_off is None:
                next_off = offset + 2
            jumps += 1
            if jumps > 16 or pointer >= len(data):
                raise OSError("DoH response name pointer loop")
            offset = pointer
            continue
        if length & 0xC0:
            raise OSError("DoH response bad name label")
        offset += 1
        if offset + length > len(data):
            raise OSError("DoH response name out of bounds")
        raw_label = data[offset:offset + length]
        try:
            labels.append(raw_label.decode("idna"))
        except (UnicodeError, ValueError):
            labels.append(raw_label.decode("ascii", "replace"))
        offset += length
    return ".".join(labels).lower().rstrip("."), next_off


def _parse_answers(data, qtype, txid=None, qname=None):
    """Extract A/AAAA answers + min TTL from a DNS wire response.

    Lane5 MED-11 validation: QR must be set, TC clear (truncated
    answers are an error, never partial truth), opcode 0, the
    question must echo qname/qtype/qclass, answer owners must be
    the qname or in its CNAME chain, and rdlen must match the
    qtype exactly (an A answer with 16-byte rdata is refused, not
    reinterpreted as IPv6). SERVFAIL/REFUSED are provider errors
    (fallback: Quad9 REFUSEDs French exits by court order, that
    is not an authoritative answer); NXDOMAIN raises
    _NxDomainError (authoritative, no fallback).
    """
    if len(data) < 12:
        raise OSError("DoH response too short")
    rtxid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    if txid is not None and rtxid != txid:
        raise _ResponseMismatchError("DoH response txid mismatch")
    if not flags & 0x8000:
        raise OSError("DoH response QR bit clear (not a response)")
    if flags & 0x0200:
        raise OSError("DoH response truncated (TC set)")
    if (flags >> 11) & 0xF:
        raise OSError("DoH response opcode not QUERY")
    rcode = flags & 0x000F
    if rcode == 3:
        raise _NxDomainError("NXDOMAIN (no such host)")
    if rcode == 5:
        raise OSError("DoH DNS REFUSED rcode=5")
    if rcode != 0:
        raise OSError("DoH DNS error rcode=%d" % rcode)
    if qd < 1:
        raise OSError("DoH response has no question")
    offset = 12
    question_name = None
    for i in range(qd):
        name, offset = _decode_name(data, offset)
        if offset + 4 > len(data):
            raise OSError("DoH response question truncated")
        qqtype, qqclass = struct.unpack(">HH", data[offset:offset + 4])
        offset += 4
        if i == 0:
            question_name = name
            if qqtype != qtype or qqclass != 1:
                raise _ResponseMismatchError("DoH response question mismatch")
    expected = str(qname or question_name or "").lower().rstrip(".")
    if qname and question_name != expected:
        raise _ResponseMismatchError(
                "DoH response question name mismatch")
    # Owners allowed: qname plus every CNAME target chained from it.
    allowed = {expected}
    records = []
    for _ in range(an):
        owner, offset = _decode_name(data, offset)
        if offset + 10 > len(data):
            raise OSError("DoH response answer truncated")
        rtype, rclass, ttl, rdlen = struct.unpack(
            ">HHIH", data[offset:offset + 10])
        offset += 10
        if offset + rdlen > len(data):
            raise OSError("DoH response rdata truncated")
        rdata_off = offset
        rdata = data[offset:offset + rdlen]
        offset += rdlen
        records.append((owner, rtype, rclass, ttl, rdlen, rdata,
                        rdata_off))
        if rtype == 5 and owner in allowed:  # CNAME
            target, _ = _decode_name(data, rdata_off)
            if target:
                allowed.add(target)
    ips, min_ttl = [], None
    want_rdlen = 4 if qtype == 1 else 16 if qtype == 28 else None
    for owner, rtype, rclass, ttl, rdlen, rdata, _off in records:
        if rtype != qtype:
            continue
        if owner not in allowed:
            raise _ResponseMismatchError(
                    "DoH answer owner outside CNAME chain")
        if rclass != 1 or rdlen != want_rdlen:
            raise OSError("DoH answer class/rdlen mismatch")
        ips.append(str(ipaddress.ip_address(rdata)))
        min_ttl = ttl if min_ttl is None else min(min_ttl, ttl)
    seen, out = set(), []
    for ip in ips:
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out, (min_ttl or 0)


async def _dial_upstream(proxy, host, port, timeout=10.0):
    """Open a TCP stream to host:port THROUGH the upstream proxy.

    Supports socks5/socks5h/socks4/socks4a (with auth) and
    http/https CONNECT (https = TLS to the proxy itself first).
    Returns (reader, writer). The hostname is sent unresolved —
    used only for the DoH provider's own hostname.
    """
    ptype = str(proxy.get("type") or "http").lower()
    if proxy.get("password") and not proxy.get("username"):
        # MED-10: never silently dial unauthenticated.
        raise OSError("proxy has a password but no username; "
                      "refusing to dial unauthenticated")
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(str(proxy["host"]), int(proxy["port"])),
        timeout)
    try:
        if ptype in ("socks5", "socks5h"):
            user = proxy.get("username") or ""
            password = proxy.get("password") or ""
            if user:
                # Offer ONLY user/pass when credentials exist (like
                # pproxy/PySocks): offering no-auth too lets an
                # upstream that supports IP-whitelist OR user/pass
                # pick 0x00, then refuse CONNECT unauthenticated —
                # credentials never sent, DoH dead, pages empty
                # (Windows NS_ERROR_NET_EMPTY_RESPONSE, Dec 16).
                writer.write(b"\x05\x01\x02")
            else:
                writer.write(b"\x05\x01\x00")
            await writer.drain()
            resp = await asyncio.wait_for(reader.readexactly(2), timeout)
            if resp[0] != 0x05:
                raise OSError("upstream SOCKS greeting version %d"
                              % resp[0])
            if resp[1] == 0x02:
                u, p = user.encode(), password.encode()
                if len(u) > 255 or len(p) > 255:
                    raise OSError("upstream SOCKS credential too long")
                writer.write(b"\x01" + bytes([len(u)]) + u
                             + bytes([len(p)]) + p)
                await writer.drain()
                resp = await asyncio.wait_for(
                    reader.readexactly(2), timeout)
                if resp[0] != 0x01 or resp[1] != 0x00:
                    raise OSError("upstream SOCKS auth refused")
            elif user or resp[1] != 0x00:
                # Credentials configured but upstream chose no-auth
                # (or refused): never dial unauthenticated.
                raise OSError("upstream SOCKS method refused")
            host_b = host.encode("idna")
            if len(host_b) > 255:
                raise OSError("DoH hostname too long")
            writer.write(b"\x05\x01\x00\x03" + bytes([len(host_b)])
                         + host_b + struct.pack(">H", port))
            await writer.drain()
            head = await asyncio.wait_for(reader.readexactly(4), timeout)
            if head[0] != 0x05 or head[1] != 0x00:
                raise OSError("upstream SOCKS CONNECT refused (%d)"
                              % head[1])
            atyp = head[3]
            if atyp == 0x01:
                await reader.readexactly(6)
            elif atyp == 0x03:
                ln = (await reader.readexactly(1))[0]
                await reader.readexactly(ln + 2)
            elif atyp == 0x04:
                await reader.readexactly(18)
            else:
                raise OSError("upstream SOCKS bad address type %d" % atyp)
        elif ptype in ("socks4", "socks4a"):
            # SOCKS4a: 0.0.0.x sentinel + hostname after userid, so
            # the upstream resolves the DoH provider name itself.
            user = (proxy.get("username") or "").encode()
            host_b = host.encode("idna")
            writer.write(b"\x04\x01" + struct.pack(">H", port)
                         + b"\x00\x00\x00\x01" + user + b"\x00"
                         + host_b + b"\x00")
            await writer.drain()
            resp = await asyncio.wait_for(reader.readexactly(8), timeout)
            if resp[0] != 0x00 or resp[1] != 0x5A:
                raise OSError("upstream SOCKS4 CONNECT refused (%d)"
                              % resp[1])
        elif ptype in ("http", "https"):
            if ptype == "https":
                loop = asyncio.get_running_loop()
                context = ssl.create_default_context()
                new_transport = await asyncio.wait_for(
                    loop.start_tls(writer.transport,
                                   writer.transport.get_protocol(),
                                   context,
                                   server_hostname=str(proxy["host"])),
                    timeout)
                writer._transport = new_transport
                reader._transport = new_transport
            lines = ["CONNECT %s:%d HTTP/1.1" % (host, port),
                     "Host: %s:%d" % (host, port)]
            if proxy.get("username"):
                token = base64.b64encode(("%s:%s" % (
                    proxy["username"],
                    proxy.get("password") or "")).encode()).decode()
                lines.append("Proxy-Authorization: Basic %s" % token)
            writer.write(("\r\n".join(lines) + "\r\n\r\n").encode())
            await writer.drain()
            status = await asyncio.wait_for(reader.readline(), timeout)
            code = http_status_code(status)
            if code is None or not 200 <= code < 300:
                raise OSError("upstream HTTP CONNECT refused: %r"
                              % status[:80])
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout)
                if line in (b"\r\n", b"\n", b""):
                    break
        else:
            raise OSError("unsupported upstream proxy type %r" % ptype)
    except BaseException:
        # BaseException: a cancelled dial (attempt budget /
        # caller cancel) must close the half-open upstream
        # connection too, not leak it (lane1 #2).
        try:
            writer.close()
        except Exception:
            pass
        raise
    return reader, writer


#: Provider currently being tried by this resolution task.
#: ContextVar (not an instance attr) so parallel resolutions on
#: different providers never cross wires, and _query(host, qtype)
#: keeps its old two-arg shape.
_current_provider = contextvars.ContextVar(
    "doh_current_provider", default=None)
#: Attempt budget for this resolution task: dial/TLS timeouts
#: follow the adaptive attempt cap, not a fixed 6s that a slow
#: proxy connect can exceed before the query even starts.
_attempt_budget = contextvars.ContextVar(
    "doh_attempt_budget", default=None)


def _provider_state(label, url):
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    return {"label": label, "url": url, "scheme": scheme,
            "host": parts.hostname,
            "port": parts.port or (443 if scheme == "https" else 80),
            "path": parts.path or "/dns-query",
            "query": parts.query, "pool": [],
            "cooldown_until": 0.0,
            # lane1 #6 half-open probe: after a failure the
            # provider needs one probe resolution before normal
            # parallel traffic resumes; probe_claimed marks that
            # probe in flight so concurrent resolutions use the
            # fallback instead of stampeding the recovery.
            "needs_probe": False, "probe_claimed": False,
            "latency_ema": None}


class DohResolver:
    """Resolve hostnames via DoH carried through the upstream proxy.

    Parallel-safe: distinct hosts resolve concurrently (capped),
    identical in-flight hosts share one query, and provider
    connections are pooled keep-alive so a page full of new hosts
    costs ~one proxy RTT, not one TCP+TLS dial per host serialized.

    Provider fallback (Dec 16): ``chain`` is [(label, url), ...]
    walked in order when a provider fails through this proxy exit
    (30s cooldown per failed provider, ~6s per attempt, ~15s
    total). Without ``chain`` the single ``doh_url`` is the whole
    chain (old behaviour, dev/test endpoints). The last provider
    that worked is tried first ONLY while the primary cools
    down; after cooldown the primary leads again (one probe
    resolution first), so a dead primary costs one failure,
    not one per hostname, and a recovered country pin is
    never permanently displaced by a fallback.
    """

    def __init__(self, proxy, doh_url=None, timeout=_ATTEMPT_TIMEOUT_S,
                 chain=None, total_budget=_TOTAL_BUDGET_S,
                 cooldown=_PROVIDER_COOLDOWN_S,
                 hedge_delay=_HEDGE_DELAY_S, cache_path=None):
        self._proxy = dict(proxy)
        if chain:
            entries = [(str(label), str(url)) for label, url in chain]
        elif doh_url:
            entries = [(_provider_label(urlsplit(doh_url).hostname),
                        doh_url)]
        else:
            raise ValueError("DohResolver needs doh_url or chain")
        self._providers = [_provider_state(label, url)
                           for label, url in entries]
        primary = self._providers[0]
        self._url = primary["url"]
        self._scheme = primary["scheme"]
        self._host = primary["host"]
        self._port = primary["port"]
        self._path = primary["path"]
        self._url_query = primary["query"]
        self._timeout = timeout
        self._total_budget = total_budget
        self._cooldown = cooldown
        self._hedge_delay = hedge_delay
        self._last_good = None  # provider dict that last answered
        self._cache = {}       # host -> ([ips], expiry)
        self._negative = {}    # host -> expiry
        self._inflight = {}    # host -> asyncio.Task
        # Loop-bound primitives are created lazily per loop:
        # a contended semaphore binds to its first loop, and a
        # resolver reused on a new loop (tests, relay restart)
        # must not die with "bound to a different event loop".
        self._sem = None
        self._sem_loop = None
        self._query_sem = None
        self._query_sem_loop = None
        self._refusal_streak = 0
        self._refused_until = 0.0
        # Persistent cache (Dec 20): a relaunch must not brick
        # known hosts while DoH through the proxy is failing.
        # Hostnames are stored ONLY as salted-by-scope hashes,
        # scope = proxy endpoint + username hash + provider chain
        # (laneB H3: the username carries the sticky session /
        # exit country on providers like Decodo, so the same
        # endpoint under a different username is a different exit
        # and must not share cached answers; only its SHA-256
        # enters the scope, never the raw credential on disk).
        self._cache_path = cache_path
        username_hash = hashlib.sha256(
            str(self._proxy.get("username") or "").encode()
        ).hexdigest()
        scope_src = json.dumps(
            [str(self._proxy.get("type") or ""),
             str(self._proxy.get("host") or ""),
             int(self._proxy.get("port") or 0),
             username_hash,
             [p["url"] for p in self._providers]],
            separators=(",", ":"))
        self._cache_scope = hashlib.sha256(
            scope_src.encode()).hexdigest()
        self._disk_cache = {}
        self._load_disk_cache()
        self._pool_lock = None
        self._pool_lock_loop = None
        self._fail_logged = {}  # error kind -> last log time
        self._fallback_logged = {}  # (from,to) -> last log time

    def _log_failure(self, exc, provider=None, tried=None,
                     not_tried=None):
        """One clear console/log line per provider+error-kind,
        deduped. Fail-closed used to be silent: pages died with
        NS_ERROR_NET_EMPTY_RESPONSE and the console showed nothing
        (Dec 16). Lane1 #3: the line names only providers that
        were ACTUALLY tried (with error class) and lists the
        rest as not_tried — the old line blamed order[-1]
        (Google) even when the budget died before reaching it.
        Never logs the visited hostname."""
        kind = _doh_error_kind(exc)
        label = (provider or {}).get("label") \
            or _provider_label(self._host)
        tried_str = ",".join("%s:%s" % (lbl, k)
                              for lbl, k in (tried or [])) \
            or "%s:%s" % (label, kind)
        not_tried_str = ",".join(not_tried or []) or "-"
        key = (label, kind, tried_str)
        now = time.time()
        if now - self._fail_logged.get(key, 0) \
                < _FAIL_LOG_INTERVAL_S:
            return
        self._fail_logged[key] = now
        _log.warning("[DNS] DoH query failed provider=%s error=%s "
                     "tried=%s not_tried=%s "
                     "(fail-closed: page connections will fail "
                     "until the proxy/DoH path recovers)",
                     label, kind, tried_str, not_tried_str)

    def _log_fallback(self, failed, exc, nxt):
        """Provider-switch lines (Dec 16 spec), deduped per
        (failed, next) pair. Provider + error class only — never
        the visited hostname."""
        now = time.time()
        key = (failed["url"], nxt["url"] if nxt else "")
        if now - self._fallback_logged.get(key, 0) \
                < _FAIL_LOG_INTERVAL_S:
            return
        self._fallback_logged[key] = now
        _log.warning("[DNS] provider %s failed through proxy: %s; "
                     "trying fallback…",
                     failed["label"], type(exc).__name__)
        if nxt is not None:
            _log.warning("[DNS] using fallback provider %s…",
                         nxt["label"])

    def _host_sem(self):
        loop = asyncio.get_running_loop()
        if self._sem is None or self._sem_loop is not loop:
            self._sem = asyncio.Semaphore(_MAX_PARALLEL)
            self._sem_loop = loop
        return self._sem

    def _query_semaphore(self):
        loop = asyncio.get_running_loop()
        if self._query_sem is None \
                or self._query_sem_loop is not loop:
            self._query_sem = asyncio.Semaphore(_MAX_DOH_QUERIES)
            self._query_sem_loop = loop
        return self._query_sem

    def _pool_lock_for(self):
        loop = asyncio.get_running_loop()
        if self._pool_lock is None \
                or self._pool_lock_loop is not loop:
            self._pool_lock = asyncio.Lock()
            self._pool_lock_loop = loop
        return self._pool_lock

    def _host_hash(self, host):
        return hashlib.sha256(
            (self._cache_scope + ":" + host).encode()).hexdigest()

    def _load_disk_cache(self):
        if not self._cache_path:
            return
        try:
            with open(self._cache_path, encoding="utf-8") as fh:
                data = json.load(fh)
            entries = (data.get(self._cache_scope) or {}) \
                if isinstance(data, dict) else {}
            now = time.time()
            for key, value in entries.items():
                try:
                    ips, expiry, stale_until = value
                    ips = [str(ip) for ip in ips
                           if _is_global_ip(str(ip))]
                    if ips and float(stale_until) > now:
                        self._disk_cache[str(key)] = (
                            ips, float(expiry), float(stale_until))
                except Exception:
                    continue
        except Exception:
            self._disk_cache = {}

    def _save_disk_cache(self):
        if not self._cache_path:
            return
        try:
            data = {}
            try:
                with open(self._cache_path,
                          encoding="utf-8") as fh:
                    loaded = json.load(fh)
                if isinstance(loaded, dict):
                    data = loaded
            except Exception:
                pass
            entries = dict(self._disk_cache)
            while len(entries) > 512:
                entries.pop(min(entries,
                                key=lambda k: entries[k][2]))
            data[self._cache_scope] = {
                k: [list(v[0]), v[1], v[2]]
                for k, v in entries.items()}
            parent = os.path.dirname(
                os.path.abspath(self._cache_path))
            os.makedirs(parent, exist_ok=True)
            tmp = self._cache_path + ".tmp-%d-%s" % (os.getpid(), secrets.token_hex(4))
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(data, fh)
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, self._cache_path)
        except Exception:
            pass  # cache is an optimisation, never a failure

    @property
    def doh_host(self):
        return self._host

    @property
    def doh_hosts(self):
        """Every chain provider hostname (relay bypass check)."""
        return {p["host"] for p in self._providers if p["host"]}

    @property
    def doh_endpoints(self):
        """Exact (host, port) DoH endpoints (relay bypass check,
        lane1 #7: bypass is per-endpoint, never per-host on
        arbitrary ports)."""
        return {(str(p["host"]).lower().rstrip("."), int(p["port"]))
                for p in self._providers if p["host"]}

    @property
    def dns_providers(self):
        """Chain status for relay-status/Advanced display."""
        now = time.monotonic()
        return [{"label": p["label"], "host": p["host"],
                 "cooldown": p["cooldown_until"] > now,
                 "last_good": p is self._last_good}
                for p in self._providers]

    async def resolve(self, host):
        """Return one IP for host (first answer). Raises OSError on
        failure (fail-closed: no fallback to upstream DNS)."""
        return (await self.resolve_all(host))[0]

    async def resolve_all(self, host):
        """Return all A (else AAAA) answers for host, provider
        order. Raises OSError on failure."""
        host = str(host or "").strip().rstrip(".")
        if is_blocked_target(host):
            # HIGH-2/MED-9 fail-closed: loopback/private/intranet
            # targets are refused, never resolved or dialed.
            raise OSError("blocked local/private target %s" % host)
        try:
            ipaddress.ip_address(host)
            return [host]
        except ValueError:
            pass
        malformed = validate_hostname(host)
        if malformed:
            # LaneB M1: local error — no provider attempt, no
            # cooldown, no negative-cache entry.
            raise OSError("%s: %s" % (malformed, host))
        key = host.lower()
        now = time.time()
        cached = self._cache.get(key)
        if cached and cached[1] > now:
            return list(cached[0])
        if not cached:
            disk = self._disk_cache.get(self._host_hash(key))
            if disk and disk[2] > now:
                self._cache[key] = disk
                cached = disk
                if disk[1] > now:
                    return list(disk[0])
        if cached and len(cached) > 2 and cached[2] <= now:
            self._cache.pop(key, None)  # beyond stale window
        # Expired-but-stale entry kept for stale-if-error (Dec 20:
        # deleting it bricked known hosts when every provider
        # timed out through the slow proxy).
        if self._negative.get(key, 0) <= now:
            self._negative.pop(key, None)
        if self._negative.get(key, 0) > now:
            if cached and len(cached) > 2 and cached[2] > now:
                return list(cached[0])  # stale beats negative brick
            raise OSError("DoH resolution failed for %s "
                          "(recent failure, negative cache)" % host)
        task = self._inflight.get(key)
        if task is None:
            task = asyncio.ensure_future(self._resolve_uncached(key))
            self._inflight[key] = task

            def _done(_t, k=key):
                self._inflight.pop(k, None)
            task.add_done_callback(_done)
        # Shield: one caller cancelling must not kill the shared
        # query for the others.
        return list(await asyncio.shield(task))

    def _provider_order(self):
        """(providers to try now, probe claims held by caller).

        Lane1 #1: the primary (country pin) returns to FIRST
        place once its cooldown expires — last-good only leads
        while the primary is still cooling down, it must not
        permanently win over a recovered primary. Lane1 #6:
        a provider recovering from cooldown is half-open — the
        first resolution claims the probe and concurrent
        resolutions skip it while alternatives are ready, so
        recovery is tested by one query, not a stampede. If
        ALL are cooling down, try only the one whose cooldown
        expires soonest — one bounded attempt beats bricking
        browsing for 30s (sole option: no probe claim, there
        is no alternative to divert to)."""
        now = time.monotonic()
        primary = self._providers[0]
        if self._last_good is not None \
                and self._last_good is not primary \
                and primary["cooldown_until"] > now:
            ordered = [self._last_good] + [
                p for p in self._providers
                if p is not self._last_good]
        else:
            ordered = list(self._providers)
        ready = [p for p in ordered if p["cooldown_until"] <= now]
        if not ready:
            return [min(ordered,
                        key=lambda p: p["cooldown_until"])], []
        order, claimed = [], []
        for provider in ready:
            if provider["needs_probe"] \
                    and provider["probe_claimed"] \
                    and len(ready) > 1:
                continue  # probe in flight; use alternatives
            if provider["needs_probe"] \
                    and not provider["probe_claimed"] \
                    and not claimed:
                # LaneB H2: claim ONLY the first recovering
                # provider. Claiming every one made a concurrent
                # host find all providers claimed and fall
                # through to Google (last resort); now it claims
                # the next provider instead. Later recovering
                # providers stay in this order unclaimed, so this
                # host can still fall back to them if the probe
                # fails.
                provider["probe_claimed"] = True
                claimed.append(provider)
            order.append(provider)
        if not order:
            # Every ready provider is being probed by someone
            # else; one bounded attempt on the last ready
            # provider beats failing this host outright.
            order = [ready[-1]]
        return order, claimed

    def _store_negative(self, host, ttl=_NEGATIVE_TTL_S):
        """Bounded negative cache (lane1 #5): fixed TTL, expired
        entries purged, size hard-capped at _MAX_CACHE with
        oldest-first eviction on EVERY insert path (the
        authoritative path used to insert uncapped)."""
        now = time.time()
        for key in [k for k, exp in self._negative.items()
                    if exp <= now]:
            self._negative.pop(key, None)
        self._negative.pop(host, None)
        while len(self._negative) >= _MAX_CACHE:
            self._negative.pop(next(iter(self._negative)))
        self._negative[host] = now + ttl

    async def _resolve_via_retry_once(self, provider, host,
                                      budget, deadline,
                                      allow_retry=True):
        """One fresh-dial retry on transient upstream refusal.

        Dec 20: every provider failed query_failed/timeout through
        Decodo and the upstream refused IP CONNECTs — a single
        ruleset/reset refusal must not cool down the whole chain
        and brick browsing when a fresh connection would pass.
        Authoritative/mismatch answers are never retried."""
        # Global refusal gate: after an upstream refusal, EVERY
        # new provider attempt waits out the backoff, not just
        # the retry -- hedged fallbacks otherwise stampede the
        # same limited session immediately.
        wait = self._refused_until - time.monotonic()
        if wait > 0:
            remaining = deadline - time.monotonic()
            if remaining <= 0.5:
                raise asyncio.TimeoutError(
                    "DoH refusal backoff exceeds budget")
            await asyncio.sleep(min(wait, 1.0, remaining - 0.1))
        try:
            return await self._resolve_via(provider, host, budget)
        except (_AuthoritativeDnsError, _ResponseMismatchError):
            raise
        except Exception as exc:
            if _doh_error_kind(exc) not in (
                    "connect_refused", "upstream_refused",
                    "connection_closed", "connection_reset"):
                raise
            if not allow_retry:
                # Fallback provider is already a fresh dial;
                # retrying every provider doubles refusal load.
                self._refusal_streak += 1
                self._refused_until = time.monotonic() + min(
                    _REFUSAL_BACKOFF_CAP_S,
                    _REFUSAL_BACKOFF_BASE_S
                    * (2 ** min(self._refusal_streak, 3)))
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0.5:
                raise
            # Backoff+jitter: an upstream that just refused
            # CONNECT (session/concurrency limit) must not be
            # hammered by every hedged provider/host at once.
            backoff = min(
                _REFUSAL_BACKOFF_CAP_S,
                _REFUSAL_BACKOFF_BASE_S
                * (2 ** min(self._refusal_streak, 3)))
            self._refusal_streak += 1
            self._refused_until = time.monotonic() + backoff
            await asyncio.sleep(min(
                remaining - 0.1,
                backoff + random.uniform(0, 0.25)))
            remaining = deadline - time.monotonic()
            if remaining <= 0.5:
                raise
            # Fresh connection: drop pooled streams for provider.
            for _reader, writer in provider.get("pool") or []:
                try:
                    writer.close()
                except Exception:
                    pass
            provider["pool"] = []
            return await self._resolve_via(
                provider, host, min(budget, remaining))

    async def _resolve_uncached(self, host):
        """Hedged provider race (Dec 20 log 379a505).

        Sequential chain cost 6s x 5 providers through Husnain's
        slow Decodo exit: every provider timed out, fail-closed,
        pages stalled. Now the primary (country pin) starts
        first and alone; only if it has not answered within the
        hedge delay does the next provider start in parallel,
        Google still last. First success wins, losers are
        cancelled (no cooldown for a cancelled loser). A fast
        primary is still the ONLY provider queried, so the
        country pin is preserved whenever it is healthy.
        Authoritative NXDOMAIN/NODATA from the earliest provider
        still stops everything and evicts any stale entry; a
        later provider's authoritative answer only counts once
        every earlier provider has failed. On total failure a
        stale positive entry (expired <=1h ago) is served
        instead of bricking a known host; fail-closed otherwise,
        hostname never handed to the upstream resolver.
        """
        malformed = validate_hostname(host)
        if malformed:
            raise OSError("%s: %s" % (malformed, host))
        sem = self._host_sem()
        try:
            await asyncio.wait_for(sem.acquire(),
                                   self._total_budget)
        except (asyncio.TimeoutError, TimeoutError):
            cached = self._cache.get(host)
            if cached and len(cached) > 2 \
                    and cached[2] > time.time():
                return list(cached[0])
            raise OSError(
                "DoH resolution queued too long for %s" % host)
        try:
            deadline = time.monotonic() + self._total_budget
            order, claimed = self._provider_order()
            hedge = min(self._hedge_delay,
                        self._total_budget / (len(order) + 1)) \
                if len(order) > 1 else self._hedge_delay
            _ema = order[0].get("latency_ema") if order else None
            if _ema:
                # Slow-but-healthy primary: hedging at 2.5s fired
                # fallback for every host (80 queries/20 hosts in
                # simulation). Wait ~1.5x known latency first.
                hedge = max(hedge, min(1.5 * _ema,
                                       self._total_budget / 2))
            tried = []
            last_exc = None
            last_provider = None
            authoritative = None  # (index, provider, exc)
            tasks = {}  # task -> (index, provider, started)
            next_index = 0
            hedge_at = 0.0

            async def _cancel_pending(record_ema=False):
                if record_ema:
                    # LaneB H1: a hedge loser cancelled because
                    # another provider won was still running at
                    # cancel time, so its elapsed time is a LOWER
                    # bound on its latency. Without recording it a
                    # slow-but-healthy primary's EMA stayed empty
                    # forever and hedging fired for every host.
                    # Only ever raise the EMA toward that bound:
                    # blending a lower bound into a higher known
                    # EMA would shrink it toward the hedge delay.
                    now = time.monotonic()
                    for _task, (_idx, provider, started) \
                            in tasks.items():
                        elapsed = now - started
                        ema = provider.get("latency_ema")
                        if not ema:
                            provider["latency_ema"] = elapsed
                        elif elapsed > ema:
                            provider["latency_ema"] = \
                                0.5 * ema + 0.5 * elapsed
                for task in tasks:
                    task.cancel()
                if tasks:
                    await asyncio.gather(*tasks,
                                         return_exceptions=True)
                tasks.clear()

            try:
                while True:
                    now = time.monotonic()
                    while next_index < len(order) \
                            and len(tasks) < _MAX_HEDGED_PROVIDERS \
                            and deadline - now > 0 \
                            and (not tasks or now >= hedge_at):
                        provider = order[next_index]
                        task = asyncio.ensure_future(
                            self._resolve_via_retry_once(
                                provider, host,
                                deadline - now, deadline,
                                allow_retry=(
                                    next_index == len(order) - 1)))
                        tasks[task] = (next_index, provider, now)
                        next_index += 1
                        hedge_at = now + hedge
                    if not tasks:
                        break
                    wait_for = deadline - time.monotonic()
                    if next_index < len(order) \
                            and len(tasks) < _MAX_HEDGED_PROVIDERS:
                        wait_for = min(wait_for,
                                       hedge_at - time.monotonic())
                    done, _pending = await asyncio.wait(
                        set(tasks), timeout=max(0.0, wait_for),
                        return_when=asyncio.FIRST_COMPLETED)
                    if not done:
                        if time.monotonic() >= deadline:
                            for task, (index, provider, _st) \
                                    in list(tasks.items()):
                                tried.append((provider, "timeout"))
                                provider["cooldown_until"] = \
                                    time.monotonic() + min(
                                        self._cooldown,
                                        _TIMEOUT_COOLDOWN_S)
                                provider["needs_probe"] = True
                                last_provider = provider
                                last_exc = asyncio.TimeoutError()
                            await _cancel_pending()
                            break
                        continue  # hedge: start next provider
                    for task in done:
                        index, provider, started = tasks.pop(task)
                        if task.cancelled():
                            continue
                        exc = task.exception()
                        if exc is None:
                            ips, ttl = task.result()
                            latency = time.monotonic() - started
                            ema = provider.get("latency_ema")
                            provider["latency_ema"] = latency \
                                if not ema else \
                                0.5 * ema + 0.5 * latency
                            self._last_good = provider
                            self._refusal_streak = 0
                            self._refused_until = 0.0
                            provider["needs_probe"] = False
                            provider["cooldown_until"] = 0.0
                            await _cancel_pending(record_ema=True)
                            self._store(host, ips, ttl)
                            return ips
                        if isinstance(exc, _AuthoritativeDnsError):
                            self._last_good = provider
                            provider["needs_probe"] = False
                            provider["cooldown_until"] = 0.0
                            if authoritative is None \
                                    or index < authoritative[0]:
                                authoritative = (index, provider, exc)
                            continue
                        tried.append((provider,
                                      _doh_error_kind(exc)))
                        last_exc, last_provider = exc, provider
                        if isinstance(exc, _ResponseMismatchError):
                            pass  # fallback, no cooldown (lane1 #4)
                        else:
                            cooldown = self._cooldown
                            if _doh_error_kind(exc) == "timeout":
                                cooldown = min(
                                    cooldown, _TIMEOUT_COOLDOWN_S)
                            provider["cooldown_until"] = \
                                time.monotonic() + cooldown
                            provider["needs_probe"] = True
                        nxt = order[index + 1] \
                            if index + 1 < len(order) else None
                        if nxt is not None:
                            self._log_fallback(provider, exc, nxt)
                    if authoritative is not None:
                        a_index, a_provider, a_exc = authoritative
                        earlier_pending = any(
                            idx < a_index
                            for idx, _p, _s in tasks.values())
                        if not earlier_pending:
                            await _cancel_pending(record_ema=True)
                            self._cache.pop(host, None)
                            self._disk_cache.pop(
                                self._host_hash(host), None)
                            self._save_disk_cache()
                            self._store_negative(host)
                            raise OSError(
                                "DoH resolution failed for %s: %s"
                                % (host, a_exc)) from a_exc
                    if not tasks and next_index >= len(order):
                        break
                    if not tasks:
                        hedge_at = 0.0  # all failed: next at once
                # Total failure: stale-if-error before fail-closed.
                cached = self._cache.get(host)
                if cached and len(cached) > 2 \
                        and cached[2] > time.time():
                    _log.warning(
                        "[DNS] all providers failed; serving "
                        "stale cached answer (fail-closed "
                        "preserved, no upstream DNS)")
                    return list(cached[0])
                self._store_negative(
                    host, ttl=_TRANSIENT_NEGATIVE_TTL_S)
                tried_ids = {id(p) for p, _k in tried}
                self._log_failure(
                    last_exc, last_provider,
                    tried=[(p["label"], k) for p, k in tried],
                    not_tried=[p["label"]
                               for p in self._providers
                               if id(p) not in tried_ids])
                raise OSError("DoH resolution failed for %s: %s"
                              % (host, last_exc
                                 or "no A/AAAA answer"))
            except asyncio.CancelledError:
                await _cancel_pending()
                raise
            finally:
                for provider in claimed:
                    provider["probe_claimed"] = False
        finally:
            sem.release()

    async def _resolve_via(self, provider, host, budget):
        """One provider attempt: race A/AAAA (LOW-15), A preferred.
        Returns (ips, ttl). Raises _AuthoritativeDnsError for
        NXDOMAIN/private-only, other exceptions for provider
        failure (caller falls back)."""
        token = _current_provider.set(provider)
        budget_token = None
        try:
            ema = provider.get("latency_ema")
            cap = self._timeout if not ema else min(
                _MAX_ATTEMPT_TIMEOUT_S,
                max(self._timeout, 2.5 * ema))
            attempt = min(cap, budget)
            budget_token = _attempt_budget.set(attempt)
            if attempt <= 0:
                raise asyncio.TimeoutError(
                    "DoH attempt budget exhausted")
            async def _bounded(qtype):
                # Semaphore wait is queueing, not attempt time:
                # it must not eat the attempt timeout.
                async with self._query_semaphore():
                    return await asyncio.wait_for(
                        self._query(host, qtype), attempt)
            # A first only: AAAA result was never used when A
            # existed, yet doubled every upstream dial (detailed
            # simulation: 40 queries/20 hosts fast, 80 slow).
            # AAAA only when A is NODATA/private-only (v6-only).
            a_error = None
            try:
                raw_ips, ttl = await _bounded(1)
                ips = [ip for ip in raw_ips if _is_global_ip(ip)]
                if ips:
                    return ips, ttl
                a_error = _AuthoritativeDnsError(
                    "only private/reserved answers "
                    "(rebinding blocked)") if raw_ips else None
            except _AuthoritativeDnsError:
                raise
            except Exception as exc:
                raise exc
            # A empty/private: try AAAA before giving up.
            try:
                raw_ips, ttl = await _bounded(28)
            except _AuthoritativeDnsError:
                raise
            ips = [ip for ip in raw_ips if _is_global_ip(ip)]
            if ips:
                return ips, ttl
            if raw_ips or a_error is not None:
                raise _AuthoritativeDnsError(
                    "only private/reserved answers "
                    "(rebinding blocked)")
            raise _NoDataError("no A/AAAA answer (NODATA)")
        finally:
            if budget_token is not None:
                _attempt_budget.reset(budget_token)
            _current_provider.reset(token)

    def _store(self, host, ips, ttl):
        # LOW-15: honour short TTLs instead of flooring at 30s
        # (stale IPs after a fast rotation); ttl 0 = do not cache.
        if not ttl:
            self._cache.pop(host, None)
            self._disk_cache.pop(self._host_hash(host), None)
            return
        expiry = time.time() + min(ttl, 3600)
        entry = (list(ips), expiry, expiry + _STALE_IF_ERROR_S)
        self._cache[host] = entry
        if self._cache_path:
            self._disk_cache[self._host_hash(host)] = entry
            self._save_disk_cache()
        while len(self._cache) > _MAX_CACHE:
            self._cache.pop(next(iter(self._cache)))

    def _provider(self):
        return _current_provider.get() or self._providers[0]

    async def _acquire(self, provider):
        async with self._pool_lock_for():
            while provider["pool"]:
                reader, writer = provider["pool"].pop()
                if not writer.is_closing():
                    return reader, writer, True
        dial_timeout = _attempt_budget.get() or self._timeout
        reader, writer = await _dial_upstream(
            self._proxy, provider["host"], provider["port"],
            dial_timeout)
        try:
            if provider["scheme"] == "https":
                loop = asyncio.get_running_loop()
                context = ssl.create_default_context()
                new_transport = await asyncio.wait_for(
                    loop.start_tls(writer.transport,
                                   writer.transport.get_protocol(),
                                   context,
                                   server_hostname=provider["host"]),
                    dial_timeout)
                writer._transport = new_transport
                reader._transport = new_transport
        except BaseException:
            # Cancelled TLS handshake must not leak the dialed
            # upstream connection (lane1 #2).
            try:
                writer.close()
            except Exception:
                pass
            raise
        return reader, writer, False

    async def _release(self, provider, reader, writer, reusable):
        if reusable and not writer.is_closing():
            try:
                async with self._pool_lock_for():
                    if len(provider["pool"]) < _MAX_POOL:
                        provider["pool"].append((reader, writer))
                        return
            except BaseException:
                # Cancelled while waiting for the pool lock:
                # close rather than leak a connection that is
                # neither pooled nor closed (lane1 #2).
                try:
                    writer.close()
                except Exception:
                    pass
                raise
        try:
            writer.close()
        except Exception:
            pass

    async def _query(self, host, qtype):
        provider = self._provider()
        txid, query = _build_query(host, qtype)
        encoded = base64.urlsafe_b64encode(query).rstrip(b"=").decode()
        sep = "&" if provider["query"] else ""
        path = "%s?%s%sdns=%s" % (provider["path"],
                                  provider["query"], sep, encoded)
        last_exc = None
        # One retry on a fresh connection when a pooled one turns
        # out dead (provider closed idle keep-alive).
        for attempt in (0, 1):
            reader, writer, pooled = await self._acquire(provider)
            reusable = False
            try:
                request = (
                    "GET %s HTTP/1.1\r\nHost: %s\r\n"
                    "Accept: application/dns-message\r\n"
                    "Connection: keep-alive\r\n\r\n"
                    % (path, provider["host"])).encode()
                writer.write(request)
                await writer.drain()
                body, reusable = await self._read_response(reader)
                # Parse BEFORE pooling: a mismatched/malformed
                # body means this connection's byte stream can
                # no longer be trusted for the next query.
                result = _parse_answers(body, qtype, txid=txid,
                                        qname=host)
            except _AuthoritativeDnsError:
                # NXDOMAIN/NODATA body was fully read; the
                # keep-alive connection stays usable.
                await self._release(provider, reader, writer,
                                    reusable)
                raise
            except BaseException as exc:
                # Lane1 #2: CancelledError is BaseException —
                # the old `except Exception` leaked the pooled/
                # in-flight connection on every cancellation.
                # Close synchronously; awaiting a release here
                # could itself be cancelled and re-leak.
                try:
                    writer.close()
                except Exception:
                    pass
                if isinstance(exc, asyncio.CancelledError):
                    raise
                last_exc = exc
                if pooled and attempt == 0 and not isinstance(
                        exc, _ResponseMismatchError):
                    continue
                raise
            await self._release(provider, reader, writer, reusable)
            return result
        raise OSError("DoH query failed: %s" % last_exc)

    async def _read_response(self, reader):
        """Read one HTTP response; return (body, reusable).

        Bounded: header cap, body cap, and the caller's total
        wait_for budget — a slow-drip provider cannot hold a slot.
        """
        raw = b""
        while b"\r\n\r\n" not in raw:
            chunk = await reader.read(65536)
            if not chunk:
                raise OSError("DoH connection closed before headers")
            raw += chunk
            if len(raw) > 65536:
                raise OSError("DoH response headers too large")
        head, _, body = raw.partition(b"\r\n\r\n")
        status = head.split(b"\r\n", 1)[0]
        if http_status_code(status) != 200:
            raise OSError("DoH HTTP error: %r" % status[:80])
        lower = head.lower()
        reusable = b"connection: close" not in lower
        if b"transfer-encoding: chunked" in lower:
            body, leftover = await self._read_chunked(reader, body)
            # Extra buffered bytes = desync; never pool (LOW-16).
            return body, reusable and not leftover
        length = None
        for line in head.split(b"\r\n")[1:]:
            if line.lower().startswith(b"content-length:"):
                try:
                    length = int(line.split(b":", 1)[1].strip())
                except ValueError:
                    length = None
        if length is None:
            # No length, no chunking: body runs to EOF, connection
            # cannot be reused.
            while True:
                chunk = await reader.read(65536)
                if not chunk:
                    break
                body += chunk
                if len(body) > 262144:
                    raise OSError("DoH response too large")
            return body, False
        if length > 262144:
            raise OSError("DoH response too large")
        while len(body) < length:
            chunk = await reader.read(65536)
            if not chunk:
                raise OSError("DoH connection closed mid-body")
            body += chunk
        # LOW-16: bytes beyond Content-Length used to be discarded
        # while the connection returned to the pool (desync on a
        # buggy provider). Keep the body, drop the connection.
        return body[:length], reusable and len(body) == length

    @staticmethod
    async def _read_chunked(reader, buf):
        out = b""
        while True:
            while b"\r\n" not in buf:
                chunk = await reader.read(65536)
                if not chunk:
                    raise OSError("DoH chunked body truncated")
                buf += chunk
            line, _, buf = buf.partition(b"\r\n")
            try:
                size = int(line.strip().split(b";")[0] or b"0", 16)
            except ValueError:
                raise OSError("DoH chunked body malformed")
            if size == 0:
                # Trailer part ends with an empty line; consume it
                # when already buffered, else leave the connection
                # non-reusable by closing via exception path is
                # overkill — read until blank line with the total
                # budget as backstop.
                while not buf.startswith(b"\r\n") and b"\r\n\r\n" not in buf:
                    chunk = await reader.read(65536)
                    if not chunk:
                        break
                    buf += chunk
                if buf.startswith(b"\r\n"):
                    buf = buf[2:]
                elif b"\r\n\r\n" in buf:
                    buf = buf.split(b"\r\n\r\n", 1)[1]
                return out, buf
            while len(buf) < size + 2:
                chunk = await reader.read(65536)
                if not chunk:
                    raise OSError("DoH chunked body truncated")
                buf += chunk
                if len(out) + len(buf) > 262144:
                    raise OSError("DoH response too large")
            out += buf[:size]
            buf = buf[size + 2:]
