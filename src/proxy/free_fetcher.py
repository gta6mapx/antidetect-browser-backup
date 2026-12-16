"""Free proxy fetcher for TESTING only.

Fetches free proxies from public lists and protocol-verifies them
(Phase 3 / B6: TCP-only "working" verdicts are gone). NOT for
production use — free proxies are unreliable and often flagged.

Sources: public free proxy lists (no auth required).
"""

import re
import urllib.request


# Free proxy list sources (plain text host:port per line).
SOURCES = [
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
]


def _fetch_url(url, timeout=15):
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="ignore")
    except Exception:
        return ""


def _parse_proxies(text, ptype):
    out = []
    for line in text.splitlines():
        line = line.strip()
        m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$", line)
        if m:
            host, port = m.group(1), int(m.group(2))
            if 1 <= port <= 65535:
                out.append({"host": host, "port": port, "type": ptype})
    return out


def fetch_free_proxies(max_per_source=50):
    """Fetch free proxies from public lists.

    Returns list of {"host", "port", "type"}. Untested — call
    test_proxy() to verify before use.
    """
    proxies = []
    for url in SOURCES:
        ptype = "socks5" if "socks5" in url else "http"
        text = _fetch_url(url)
        parsed = _parse_proxies(text, ptype)[:max_per_source]
        proxies.extend(parsed)
    # Deduplicate by endpoint AND type (M12: the socks5 twin of an
    # http entry used to be dropped).
    seen = set()
    unique = []
    for p in proxies:
        key = (p["host"], p["port"], p["type"])
        if key not in seen:
            seen.add(key)
            unique.append(p)
    return unique


def test_proxy(host, port, timeout=5, ptype="http"):
    """Protocol-verified proxy test. Returns (ok, latency_ms).

    M12: this used to be a bare TCP connect exported as a "test" —
    a garbage non-proxy server passed. It now runs the real
    ``ProxyManager.check_endpoint`` probe (handshake + exit IP).
    """
    from src.proxy.manager import ProxyManager
    checker = ProxyManager.__new__(ProxyManager)
    result = checker.check_endpoint(host, port, ptype,
                                    timeout=timeout)
    return bool(result.get("ok")), result.get("latency_ms")


#: Hard cap on candidates protocol-checked per fetch (bounded work).
MAX_CANDIDATES = 200


def _direct_ip(timeout=5):
    """This machine's direct exit IP (no proxy env), or None."""
    try:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}))
        req = urllib.request.Request(
            "https://api.ipify.org",
            headers={"User-Agent": "antidetect-browser/1.0"})
        with opener.open(req, timeout=timeout) as resp:
            return resp.read().decode().strip() or None
    except Exception:
        return None


def fetch_and_test(max_proxies=20, workers=10, timeout=5, checker=None,
                   direct_ip_fn=None):
    """Fetch free proxies and return only PROTOCOL-VERIFIED ones.

    Phase 3 / B6: candidates used to be bare-TCP-tested and handed
    out as "working" (then added to the store). Each candidate now
    goes through ``ProxyManager.check_endpoint`` (real proxy
    protocol + exit IP); only ``ok`` results return, labelled
    ``verified: True`` with ``exit_ip``. Concurrency is a bounded
    thread pool; candidate count is capped. ``checker`` is
    injectable for tests: ``(host, port, type, timeout) -> dict``.
    """
    import concurrent.futures
    candidates = fetch_free_proxies(max_per_source=100)[:MAX_CANDIDATES]
    # Capture BEFORE defaulting: the transparency branch below
    # used to test `checker is None` after this assignment, so
    # on the real path it was dead code and the direct-IP leak
    # filter never ran.
    injected_checker = checker is not None
    if checker is None:
        from src.proxy.manager import ProxyManager
        manager = ProxyManager()

        def checker(host, port, ptype, timeout):
            return manager.check_endpoint(host, port, ptype,
                                          timeout=timeout)
    workers = max(1, min(int(workers or 10), 20))

    def check(p):
        try:
            result = checker(p["host"], p["port"], p["type"],
                             timeout) or {}
        except Exception:
            return None
        if not result.get("ok"):
            return None
        if not result.get("exit_ip"):
            # Neutral-probe ok (tunnel proven, echo sites blocked)
            # is not exit-IP verification: free proxies are only
            # handed out as verified WITH an exit IP (Dec 16).
            return None
        if result.get("transparent_xff"):
            return None  # forwards the real IP in XFF
        if direct and result.get("exit_ip") == direct:
            return None  # bypassed / transparent: exit == direct
        return {**p, "latency_ms": result.get("latency_ms"),
                "exit_ip": result.get("exit_ip"),
                "verified": True,
                "transparency_checked": transparency_checked,
                "verification": "proxy protocol + exit IP"
                + (" + transparency" if transparency_checked
                   else " (transparency NOT checked)")}

    # Lane5 LOW-16 transparency: on the real path, compare the
    # exit IP against this machine's direct IP and drop XFF-
    # transparent proxies before they can be stored/assigned.
    # Injected-checker tests skip the direct lookup and are
    # labelled transparency_checked=False honestly.
    direct = None
    transparency_checked = False
    if direct_ip_fn is not None:
        try:
            direct = direct_ip_fn()
            transparency_checked = direct is not None
        except Exception:
            direct = None
    elif not injected_checker:
        # Real path: actually resolve the direct IP so a
        # transparent/bypassed proxy (exit == direct) is dropped
        # in check() above, not handed out as verified.
        direct = _direct_ip()
        transparency_checked = direct is not None
    verified = []
    # M12: max_proxies must bound RUNTIME. The old break inside a
    # ``with ThreadPoolExecutor`` still waited for every queued
    # candidate check on exit. Now: as_completed + cancel queued
    # futures + shutdown(wait=False) — running checks finish in
    # the background, the caller returns promptly.
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
    try:
        futures = [pool.submit(check, cand) for cand in candidates]
        for future in concurrent.futures.as_completed(futures):
            row = future.result()
            if row is not None:
                verified.append(row)
                if len(verified) >= max_proxies * 2:
                    break
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    verified.sort(key=lambda x: x["latency_ms"]
                  if x["latency_ms"] is not None else 10 ** 9)
    return verified[:max_proxies]
