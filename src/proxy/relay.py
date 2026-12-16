"""Local relay for authenticated SOCKS proxies (via pproxy, MIT).

Why this exists: Playwright refuses to launch ANY browser with a SOCKS4
or SOCKS5 proxy that carries a username/password — its
``normalizeProxySettings`` throws "Browser does not support socks5 proxy
authentication" for Chromium and Firefox alike. Real antidetect
browsers solve this with a local relay, and so do we:

* the browser gets a plain ``socks5://127.0.0.1:<port>`` proxy with no
  credentials (which Playwright accepts), while
* a `pproxy <https://github.com/qwj/python-proxy>`_ server running in a
  thread inside this process forwards every connection to the real
  upstream proxy, performing the username/password handshake itself.

The relay binds loopback only, lives exactly as long as the launched
browser (callers attach it to the launched-profile object and stop it
from ``close()``), and never logs credentials.

Honest limit (Phase 3 / B11): the loopback listener itself is
unauthenticated — any local process (any user/session on the
machine) can browse through the profile's proxy exit while it runs.
pproxy's hooks expose only the peer IP, so per-process owner checks
(CloutFox's Windows SID verification) cannot be enforced at this
layer; ``status()`` labels this (``listener_auth``) instead of
implying protection that does not exist.

Only SOCKS proxies WITH credentials need the relay: HTTP(S) proxy auth
is supported by Playwright directly, and credential-free SOCKS proxies
work as-is. A password with NO username also counts as credentialed
(M11 — it used to bypass the relay and break launch); SOCKS auth
cannot carry a password alone, so validation refuses that shape
loudly instead of letting Playwright reject it mysteriously.

Upstream health (deep10 F5 H2) is probed for real: a periodic
through-proxy check (SOCKS handshake + auth + HTTP to a check
target), not pproxy's TCP-only ``check_server_alive`` — an upstream
whose endpoint is up but whose auth/exit is dead is declared dead.
Verdict counters decay: consecutive failures since the last success
eventually read "proxy dead", never "site failing" forever.

Windows note: the selector loop caps at ~512 sockets (FD_SETSIZE);
a very busy browser through the relay could hit that ceiling. The
Proactor loop is not an option (it dies on aborted overlapped I/O),
so this is a documented ceiling, not a silent one.

Observability (improvement #6): pproxy's three hooks are wired in —
``verbose`` (per-connection / error lines), ``modstat`` (per-host
byte + connection counters) and ``check_server_alive``/``alived``
(upstream ONLINE/OFFLINE transitions). :meth:`LocalProxyRelay.status`
folds them into one secret-free dict with a one-line ``verdict``
distinguishing "proxy dead" / "site failing" / "proxy OK", so the
dashboard can answer "net nahi chal raha" with a diagnosis instead of
a guessing loop. Raw verbose lines are never stored (they can carry
hostnames and, on auth errors, credential material) — only counts,
the last target host, and a classified last-event kind.

Target policy (lane5 HIGH-2/MED-9/MED-13): loopback, private,
reserved and intranet targets are BLOCKED in the relay for every
spelling (localhost == 127.0.0.1 == ::1), whether or not DoH
interception is active — profile content can never reach this
machine's or the proxy provider's local services through the
relay, and intranet names never leak to a resolver. UDP
domain-form targets are dropped (no upstream-resolver DNS for
UDP); only global IP-literal UDP targets pass.

UDP (improvement #29): a pproxy UDP listener is started on the SAME
loopback port as the TCP listener (``udp_start_server`` with
``urserver=[upstream]``), so SOCKS5 UDP datagrams sent to the relay
are forwarded through the upstream. Honest limit: pproxy's SOCKS5
accept path only implements TCP CONNECT (it asserts command 0x01),
so a browser's UDP-ASSOCIATE handshake is still refused — WebRTC/QUIC
from the browser do not traverse this relay yet; direct SOCKS5-UDP
clients do. UDP start failure is non-fatal (recorded in ``status()``)
because TCP browsing must not break over it.
"""

import asyncio
import sys
import threading
import time

#: Proxy types Playwright cannot authenticate at launch time.
_AUTH_BLOCKED_TYPES = ("socks5", "socks4")

#: How often check_server_alive probes the upstream (seconds).
ALIVED_INTERVAL_S = 30

#: Cap on per-host counters kept in memory (oldest evicted).
_MAX_HOSTS = 200


def needs_relay(proxy) -> bool:
    """True when ``proxy`` is a SOCKS proxy carrying credentials.

    ``proxy`` is a ProxyManager-style dict (``type``/``host``/``port``/
    ``username``/``password``) or None.
    """
    if not proxy:
        return False
    ptype = str(proxy.get("type") or "").strip().lower()
    return ptype in _AUTH_BLOCKED_TYPES and bool(
        proxy.get("username") or proxy.get("password"))


def validate_proxy_credentials(proxy) -> None:
    """Reject credentials pproxy's URI-fragment auth would mangle.

    pproxy takes the ``#user:pass`` fragment VERBATIM (no
    percent-decoding): it splits users on newlines, ``rstrip``\\ s each,
    treats a fragment starting with ``#`` as a FILE PATH to read auth
    from, and splits user/password on the first ``:`` when speaking
    SOCKS5 (each field length-prefixed with one byte). So for SOCKS
    proxies we reject, at proxy-add time (never echoing the value):

    * ``:`` in the username (would truncate it / shift the password),
    * a username starting with ``#`` (file-read trigger),
    * newlines / control characters anywhere (user-list split),
    * leading/trailing whitespace (silently stripped by pproxy),
    * either field over 255 UTF-8 bytes (SOCKS5 length prefix).

    For non-SOCKS types only control characters are rejected (the
    fragment path is never used). Raises ``ValueError``.
    """
    if not proxy:
        return
    if proxy.get("_password_unreadable"):
        raise ValueError(
            "stored proxy password cannot be decrypted (master key "
            "changed?); re-enter the proxy credentials")
    ptype = str(proxy.get("type") or "").strip().lower()
    username = proxy.get("username") or ""
    password = proxy.get("password") or ""
    for label, value in (("username", username), ("password", password)):
        if not isinstance(value, str):
            raise ValueError("proxy %s must be a string" % label)
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
            raise ValueError(
                "proxy %s contains control characters (newline/tab), "
                "which proxy authentication cannot carry" % label)
    if password and not username:
        # M11 + lane5 MED-10: password-only was refused for SOCKS
        # but silently dialed UNAUTHENTICATED for http/https in
        # relay/DoH/probe paths. Refuse for every type at
        # add/launch, fail-closed.
        raise ValueError(
            "proxy has a password but no username; proxy "
            "authentication cannot carry a password alone — add "
            "the username or clear the password")
    if ptype not in _AUTH_BLOCKED_TYPES:
        return
    if not username:
        return
    # Note: '#', '@' and '/' INSIDE a username/password were verified
    # against a local authenticated pproxy upstream (deep10 F5):
    # the fragment is verbatim and they authenticate fine. Only a
    # LEADING '#' (file-path trigger) and ':' in the username split
    # are mangling hazards.
    if ":" in username:
        raise ValueError(
            "proxy username must not contain ':' for SOCKS proxies "
            "(the relay passes credentials verbatim; ':' would split "
            "username from password in the wrong place)")
    if username.startswith("#"):
        raise ValueError(
            "proxy username must not start with '#' for SOCKS proxies")
    for label, value in (("username", username), ("password", password)):
        if value != value.strip():
            raise ValueError(
                "proxy %s must not have leading/trailing whitespace "
                "for SOCKS proxies (it would be silently stripped)"
                % label)
        if len(value.encode("utf-8")) > 255:
            raise ValueError(
                "proxy %s is too long for SOCKS authentication "
                "(max 255 bytes)" % label)


def proxy_auth_string(proxy) -> str:
    """``user:pass`` auth string, "" when credential-free.

    Raises ValueError on password-only (MED-10) so no probe/check
    path can silently send no auth. Never log the return value.
    """
    proxy = proxy or {}
    if proxy.get("password") and not proxy.get("username"):
        raise ValueError(
            "proxy has a password but no username; refusing to "
            "probe unauthenticated")
    if proxy.get("username"):
        return "%s:%s" % (proxy["username"],
                          proxy.get("password") or "")
    return ""


def _upstream_uri(proxy) -> str:
    """pproxy URI for the real proxy, credentials in the ``#user:pass``
    fragment (pproxy's documented auth slot)."""
    ptype = str(proxy.get("type") or "socks5").strip().lower()
    user = proxy.get("username") or ""
    password = proxy.get("password") or ""
    from src.proxy.manager import validate_proxy_host
    host = validate_proxy_host(proxy["host"])
    if ":" in host:  # IPv6 literal needs brackets in a URI
        host = "[%s]" % host
    if ptype.startswith("socks4"):
        # HIGH-1: SOCKS4 userid is username ONLY; pproxy used to
        # send "user:pass" as the userid (auth rejects + password
        # disclosed to a userid-only endpoint).
        return "%s://%s:%s#%s" % (ptype, host, int(proxy["port"]), user)
    return "%s://%s:%s#%s:%s" % (
        ptype, host, int(proxy["port"]), user, password)


#: Consecutive connection failures (no success between) after which
#: the verdict decays from "site failing" to "proxy dead" (H2). One
#: historical success must not mask a since-rotated password forever.
FAIL_STREAK_DEAD = 3

#: Evidence older than this (with no fresh probe) no longer proves
#: "proxy OK" — the verdict decays to "proxy unverified".
EVIDENCE_TTL_S = 300.0


def _probe_upstream_proxy(proxy, check_host=None, check_port=None,
                          timeout=5.0):
    """Real through-proxy probe: handshake + auth + HTTP (H2).

    Returns True only when traffic actually flowed through the
    upstream with its stored credentials. TCP reachability of the
    endpoint proves nothing about auth/exit and is never used here.
    Never raises; never logs credentials.
    """
    try:
        from src.proxy.manager import ProxyManager
        # check_endpoint does not use instance state; avoid creating
        # a store (DB file) just to probe.
        checker = ProxyManager.__new__(ProxyManager)
        auth = proxy_auth_string(proxy)
        result = checker.check_endpoint(
            proxy["host"], int(proxy["port"]),
            str(proxy.get("type") or "socks5").lower(),
            timeout=timeout, auth=auth,
            check_host=check_host, check_port=check_port)
        return bool(result.get("ok"))
    except Exception:
        return False


def relay_verdict(status) -> str:
    """One-line diagnosis from a :meth:`LocalProxyRelay.status` dict.

    Exactly one of: ``"proxy dead"`` (real probe failed, or every /
    the last ``FAIL_STREAK_DEAD`` connection attempts failed with no
    success between — verdicts decay, H2), ``"site failing"``
    (proxy proven working recently, but the latest target
    connection failed), ``"proxy OK"`` (fresh traffic or fresh
    probe success), ``"proxy unverified"`` (only stale evidence),
    ``"relay restarting"`` / ``"relay stopped"`` / ``"no traffic
    yet"``.
    """
    if not status.get("running"):
        return "relay restarting" if status.get("restarting") \
            else "relay stopped"
    if status.get("upstream_alive") is False:
        return "proxy dead"
    ok = status.get("connections_ok") or 0
    failed = status.get("connections_failed") or 0
    fail_streak = status.get("fail_streak")
    if fail_streak is None:
        fail_streak = failed if ok == 0 else 0
    last_fail = status.get("last_fail_at") or 0
    last_probe_ok = status.get("last_probe_ok_at") or 0
    if fail_streak >= FAIL_STREAK_DEAD \
            and last_probe_ok <= last_fail:
        return "proxy dead"
    if ok == 0 and failed > 0:
        return "proxy dead"
    now = time.time()
    fresh_probe = bool(last_probe_ok
                       and now - last_probe_ok <= EVIDENCE_TTL_S)
    last_ok = status.get("last_ok_at") or 0
    fresh_traffic = bool(last_ok and now - last_ok <= EVIDENCE_TTL_S)
    alive_at = status.get("last_alive_at") or 0
    probe_interval = status.get("probe_interval_s") or 0
    fresh_alive = bool(status.get("upstream_alive") and alive_at
                       and now - alive_at
                       <= max(90.0, 3.0 * float(probe_interval or 0)))
    if failed > 0 and status.get("last_event") == "error" and ok > 0:
        # A fresh probe success after the failures means the proxy
        # works and the SITE is failing; without it, repeated
        # failures already decayed to "proxy dead" above.
        return "site failing"
    if fresh_traffic or fresh_probe or fresh_alive:
        return "proxy OK"
    if ok > 0 or status.get("upstream_alive"):
        return "proxy unverified"
    return "no traffic yet"


class LocalProxyRelay:
    """One loopback relay listener forwarding to one upstream proxy.

    Start it BEFORE building the browser launch (the returned
    :meth:`local_proxy` dict is what the browser must use), and stop it
    when the browser closes. Thread-safe: the pproxy server runs on its
    own event loop in a daemon thread.
    """

    def __init__(self, proxy, alived_interval=ALIVED_INTERVAL_S,
                 udp=True, check_host=None, check_port=None,
                 dns_plan=None):
        # Relay is also forced for DoH DNS interception (dns_doh):
        # any proxied profile whose plan is active needs the relay
        # in-path even when Playwright could use the proxy directly,
        # because the relay is where hostnames get resolved.
        self._dns_plan = dns_plan if (
            isinstance(dns_plan, dict) and dns_plan.get("active")) else None
        if not needs_relay(proxy) and not self._dns_plan:
            raise ValueError(
                "proxy does not need a relay (only authenticated "
                "SOCKS4/SOCKS5 proxies do)")
        validate_proxy_credentials(proxy)
        self._proxy = dict(proxy)
        self._doh_resolver = None
        if self._dns_plan:
            from src.proxy.dns_doh import DohResolver
            self._doh_resolver = DohResolver(
                self._proxy, self._dns_plan["doh_url"],
                chain=self._dns_plan.get("doh_chain"))
        self._alived_interval = alived_interval
        self._check_host = check_host
        self._check_port = check_port
        self._udp_enabled = bool(udp)
        self._loop = None
        self._server = None
        self._handler = None
        self._udp_transport = None
        self._thread = None
        self.port = None
        self.udp_port = None
        self._started = threading.Event()
        self._start_error = None
        # M10 lifecycle: single-use object. Double-start used to
        # spawn a competing supervisor fighting for the same port;
        # start-after-stop raised a misleading "not started".
        self._ever_started = False
        self._stopped = False
        # Serving = listener actually bound right now. Distinct
        # from is_alive() (thread/supervisor alive), which the
        # watchdog uses so a restart never looks like death; status
        # reports both honestly ("running" vs "restarting").
        self._serving = True
        # -- resilience state (Windows crash fix, Dec 12 2026) -------
        self._stopping = threading.Event()
        self._dead = False
        self._death_error = None
        self._loop_errors = 0
        self._restarts = 0
        self._tasks = set()  # strong refs: pproxy fire-and-forgets
        # -- observability state (secret-free by construction) -------
        self._stats_lock = threading.Lock()
        self._started_at = None
        self._upstream_alive = None  # None = not probed yet
        self._last_alive_at = None
        self._connections_ok = 0
        self._connections_failed = 0
        self._active_connections = 0
        self._bytes_up = 0
        self._bytes_down = 0
        self._hosts = {}  # host -> {connections, bytes_up, bytes_down, last_at}
        self._last_host = None
        self._last_event = None  # "connect" | "error" | "online" | "offline"
        self._last_event_at = None
        self._last_error_kind = None
        self._last_doh_fail_at = None
        self._ip_connect_refused_logged = False
        self._udp_error = None
        # H2 verdict decay evidence.
        self._fail_streak = 0
        self._last_ok_at = None
        self._last_fail_at = None
        self._last_probe_at = None
        self._last_probe_ok_at = None

    def _install_target_guard(self, remote):
        """Target guard + optional DoH interception (always on).

        Wraps pproxy's ``prepare_connection``/``udp_prepare_
        connection`` on the upstream connection object:

        * loopback/private/reserved/intranet TCP targets are
          refused (HIGH-2/MED-9) with or without DoH — the old
          localhost-direct path let profile content reach local
          services and masked relay death, while 127.0.0.1 went to
          the proxy's loopback (split-brain);
        * with DoH active, a domain target is resolved through the
          chosen provider (carried through the upstream proxy) and
          the upstream CONNECT carries the IP, fail-closed;
        * UDP domain-form targets are dropped (MED-13: they used
          to bypass DoH and hand the hostname to the upstream
          resolver); only global IP-literal UDP passes.
        """
        resolver = self._doh_resolver
        original = remote.prepare_connection
        original_udp = remote.udp_prepare_connection
        from src.proxy.dns_doh import is_blocked_target

        def udp_prepare_connection(host, port, data):
            if not host or is_blocked_target(host):
                raise OSError("blocked UDP target")
            try:
                import ipaddress
                ipaddress.ip_address(str(host))
            except ValueError:
                raise OSError(
                    "UDP domain target dropped (no upstream DNS)")
            return original_udp(host, port, data)

        remote.udp_prepare_connection = udp_prepare_connection

        async def prepare_connection(reader_remote, writer_remote,
                                     host, port):
            if not host:
                return await original(reader_remote, writer_remote,
                                      host, port)
            if resolver is not None and (
                    str(host).lower().rstrip("."), int(port)) in \
                    resolver.doh_endpoints:
                # The provider's own endpoint: upstream resolver
                # seeing it reveals nothing about visited sites,
                # and resolving it via itself would recurse. (A
                # loopback/private custom DoH endpoint is the
                # operator's explicit dev choice, still carried
                # through the proxy.) Lane1 #7: bypass is the
                # exact (host, port) endpoint ONLY — the old
                # host-only bypass let profile content CONNECT
                # to a private-IP custom DoH host on ANY port
                # (SSH, Docker, admin panels) past the blocked-
                # target policy below.
                return await original(reader_remote, writer_remote,
                                      host, port)
            if is_blocked_target(host):
                try:
                    writer_remote.close()
                except Exception:
                    pass
                raise OSError(
                    "blocked local/private target %s" % host)
            if resolver is None:
                return await original(reader_remote, writer_remote,
                                      host, port)
            try:
                ips = await resolver.resolve_all(host)
            except Exception:
                # Honest status: pproxy turns this into a generic
                # "Unknown remote protocol", which used to read as
                # auth_or_protocol. Remember it was DNS/DoH so
                # _verbose classifies it as such (Dec 16).
                with self._stats_lock:
                    self._last_error_kind = "dns_doh_failed"
                    self._last_doh_fail_at = time.time()
                raise
            # No per-host log line: visited hostnames do not belong
            # in the on-disk log (adversarial re-test, Dec 15).
            ptype = str(self._proxy.get("type") or "").lower()
            last_exc = None
            for index, ip in enumerate(ips):
                try:
                    if ptype in ("http", "https"):
                        # pproxy's HTTP connect never checks the
                        # CONNECT status (a 502 reads as success and
                        # the channel dies silently) — and forcing
                        # the relay in-path for HTTP proxies is new
                        # with DoH interception, so do the CONNECT
                        # ourselves with a status check, which also
                        # makes next-IP fallback possible.
                        return await self._http_connect(
                            reader_remote, writer_remote, ip, port)
                    return await original(reader_remote, writer_remote,
                                          ip, port)
                except Exception as exc:
                    last_exc = exc
                    if index + 1 >= len(ips):
                        # Bright Data SOCKS5 accepts only hostname
                        # targets and blocks IP CONNECTs, which
                        # makes relay-DoH impossible there (research
                        # Dec 16). Name that possibility once
                        # instead of dying silently; dns_mode=proxy
                        # is the only working mode on such upstreams.
                        if not self._ip_connect_refused_logged:
                            self._ip_connect_refused_logged = True
                            print("[DNS] upstream refused CONNECT "
                                  "to a resolved IP (%s); some "
                                  "providers (e.g. Bright Data "
                                  "SOCKS5) accept hostname targets "
                                  "only and cannot use relay DoH "
                                  "— set this profile's DNS mode "
                                  "to 'proxy' if pages keep "
                                  "failing" % type(exc).__name__)
                        raise
                    # First answer refused/unreachable: fresh
                    # upstream connection, next answer. Still
                    # fail-closed — hostname never goes upstream.
                    try:
                        writer_remote.close()
                    except Exception:
                        pass
                    reader_remote, writer_remote = \
                        await remote.open_connection(
                            host, port, None, None)
            raise last_exc  # unreachable; ips is non-empty

        remote.prepare_connection = prepare_connection

    # Back-compat alias (older tests/callers).
    _install_doh_interception = _install_target_guard

    async def _http_connect(self, reader_remote, writer_remote,
                            ip, port):
        """HTTP(S) upstream CONNECT with status validation.

        ``reader_remote``/``writer_remote`` are pproxy's already-open
        stream to the upstream proxy (TLS-wrapped by pproxy itself
        for https upstreams). Raises on non-200 so the caller can
        fall through to the next DNS answer.
        """
        import base64 as _b64
        authority = "[%s]:%d" % (ip, port) if ":" in ip \
            else "%s:%d" % (ip, port)
        lines = ["CONNECT %s HTTP/1.1" % authority,
                 "Host: %s" % authority]
        auth = proxy_auth_string(self._proxy)
        if auth:
            token = _b64.b64encode(auth.encode()).decode()
            lines.append("Proxy-Authorization: Basic %s" % token)
        writer_remote.write(
            ("\r\n".join(lines) + "\r\n\r\n").encode())
        await writer_remote.drain()
        head = await asyncio.wait_for(
            reader_remote.readuntil(b"\r\n\r\n"), 15)
        status = head.split(b"\r\n", 1)[0]
        from src.proxy.dns_doh import http_status_code
        code = http_status_code(status)
        if code is None or not 200 <= code < 300:
            raise OSError("upstream HTTP CONNECT refused: %r"
                          % status[:80])
        return reader_remote, writer_remote

    # -- pproxy hooks (called on the relay event-loop thread) --------
    def _verbose(self, message):
        """pproxy ``verbose`` callback: classify, never store raw."""
        text = str(message)
        now = time.time()
        with self._stats_lock:
            self._last_event_at = now
            if text.endswith("-> OFFLINE"):
                self._upstream_alive = False
                self._last_event = "offline"
            elif text.endswith("-> ONLINE"):
                self._upstream_alive = True
                self._last_alive_at = now
                self._last_probe_ok_at = now
                self._last_event = "online"
            elif " -> " in text:
                # "<proto> <peer> -> <upstream> ..." connection line.
                self._last_event = "connect"
            else:
                self._connections_failed += 1
                self._fail_streak += 1
                self._last_fail_at = now
                self._last_event = "error"
                # Keep only a coarse kind; the raw line may embed
                # hostnames/credentials and is never retained.
                low = text.lower()
                if "timeout" in low:
                    self._last_error_kind = "timeout"
                elif "unknown remote protocol" in low and \
                        self._last_doh_fail_at is not None and \
                        now - self._last_doh_fail_at < 10:
                    # prepare_connection just failed in DoH
                    # resolution; pproxy's generic line is that
                    # failure, not an auth/protocol problem.
                    self._last_error_kind = "dns_doh_failed"
                elif "unknown remote protocol" in low or "auth" in low:
                    self._last_error_kind = "auth_or_protocol"
                elif "unsupported protocol" in low:
                    self._last_error_kind = "unsupported_protocol"
                else:
                    self._last_error_kind = "connection_failed"

    def _modstat(self, user, remote_ip, host_name):
        """pproxy ``modstat`` factory: per-host byte/conn counters.

        pproxy calls ``modstat(user, remote_ip, host)`` once per
        established connection and passes ``m(0)``/``m(2)``/``m(4)``
        (bytes up / bytes down / connection delta, for a remote
        upstream where ``direct`` == 0) as the channel stat callbacks.
        ``user`` is deliberately ignored.
        """
        host = str(host_name or "?")[:255]
        now = time.time()
        with self._stats_lock:
            self._connections_ok += 1
            self._fail_streak = 0
            self._last_ok_at = now
            self._last_host = host
            self._last_event = "connect"
            self._last_event_at = now
            if self._upstream_alive is None:
                self._upstream_alive = True
                self._last_alive_at = now
            entry = self._hosts.get(host)
            if entry is None:
                if len(self._hosts) >= _MAX_HOSTS:
                    oldest = min(self._hosts,
                                 key=lambda h: self._hosts[h]["last_at"])
                    del self._hosts[oldest]
                entry = {"connections": 0, "bytes_up": 0,
                         "bytes_down": 0, "last_at": now}
                self._hosts[host] = entry
            entry["connections"] += 1
            entry["last_at"] = now

        def _bytes_up(n):
            with self._stats_lock:
                self._bytes_up += int(n)
                e = self._hosts.get(host)
                if e is not None:
                    e["bytes_up"] += int(n)
                    e["last_at"] = time.time()

        def _bytes_down(n):
            with self._stats_lock:
                self._bytes_down += int(n)
                e = self._hosts.get(host)
                if e is not None:
                    e["bytes_down"] += int(n)
                    e["last_at"] = time.time()

        def _conn(delta):
            with self._stats_lock:
                self._active_connections = max(
                    0, self._active_connections + int(delta))

        table = {0: _bytes_up, 2: _bytes_down, 4: _conn}
        return lambda i: table.get(i, lambda _n: None)

    # -- lifecycle ------------------------------------------------------
    def start(self, timeout=15.0):
        """Start the relay thread; returns the local proxy dict.

        Raises RuntimeError when pproxy is missing or the listener
        cannot be created — launching without the proxy instead would
        silently leak the real IP, so failure must stay loud.
        """
        if self._thread is not None and self._thread.is_alive():
            if self._started.is_set() and self.port is not None \
                    and not self._dead:
                return self.local_proxy()  # already started: no-op
            raise RuntimeError("local proxy relay is already starting")
        if self._ever_started or self._stopped:
            raise RuntimeError(
                "local proxy relay is single-use and was already "
                "stopped/dead; create a new relay")
        self._ever_started = True
        try:
            import pproxy  # noqa: F401  (lazy: clear error when missing)
        except ImportError as exc:
            raise RuntimeError(
                "pproxy is not installed; run pc\\setup.bat (or pip "
                "install pproxy) so authenticated SOCKS proxies can be "
                "relayed locally") from exc
        self._thread = threading.Thread(
            target=self._run, name="proxy-relay", daemon=True)
        self._thread.start()
        if not self._started.wait(timeout):
            # Phase 3 / B11: do not orphan a wedged relay thread —
            # signal stop and join briefly before raising.
            self._stopping.set()
            self._thread.join(timeout=2.0)
            if not self._thread.is_alive():
                self._thread = None
                self.port = None
            raise RuntimeError("local proxy relay did not start in time")
        if self._start_error is not None:
            raise RuntimeError(
                "local proxy relay failed to start: %s" % self._start_error)
        return self.local_proxy()

    # -- resilience helpers -------------------------------------------
    def _task_factory(self, loop, coro, **kwargs):
        """Keep strong refs to pproxy's fire-and-forget tasks.

        pproxy ``ensure_future``\\ s every channel task and drops the
        reference; the loop only weak-refs tasks, so under churn they
        get GC'd while pending ("Task was destroyed but it is
        pending" storm on Husnain's Windows PC, Dec 12 2026).
        """
        task = asyncio.Task(coro, loop=loop, **kwargs)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    def _loop_exception_handler(self, loop, context):
        """Count connection-reset noise instead of spamming the log.

        On Windows/Proactor, resets surface as callback exceptions
        (WinError 10054/995); they are per-connection weather, not
        relay death, and must never take the loop down.
        """
        exc = context.get("exception")
        if isinstance(exc, (ConnectionResetError,
                            ConnectionAbortedError, BrokenPipeError)):
            with self._stats_lock:
                self._loop_errors += 1
            return
        if isinstance(exc, OSError) and getattr(exc, "winerror", None) \
                in (995, 10054, 10053):
            with self._stats_lock:
                self._loop_errors += 1
            return
        # Never forward to the default handler: its traceback print
        # can embed the upstream URI (credential fragment) in logs.
        with self._stats_lock:
            self._loop_errors += 1
        print("[RELAY] loop exception (%s); counted, not fatal"
              % type(exc).__name__, flush=True)

    def _new_loop(self):
        # Windows: the default ProactorEventLoop dies on aborted
        # overlapped I/O (WinError 995 -> _poll set_exception on a
        # done future -> InvalidStateError escaping run_forever,
        # relay thread death, Dec 12 2026). The selector loop has
        # no overlapped I/O and survives resets; pproxy streams work
        # on it. UDP failure there stays non-fatal (recorded).
        if sys.platform == "win32":
            return asyncio.SelectorEventLoop()
        return asyncio.new_event_loop()

    def is_alive(self) -> bool:
        """True only while the relay thread is really serving.

        ``status()["running"]`` used to key on ``port is not None``,
        which stayed True after the thread died — the dashboard
        claimed a live relay while the browser had no proxy path.

        Note: during a supervisor restart the thread stays alive and
        the port stays bound, so this stays True — a restarting relay
        must never look dead to the watchdog.
        """
        return (not self._dead
                and self.port is not None
                and self._thread is not None
                and self._thread.is_alive())

    def is_serving(self) -> bool:
        """True only while the listener is actually bound (M10).

        During supervisor backoff this is False while
        :meth:`is_alive` stays True — status consumers see
        ``running=False, restarting=True`` instead of a false
        "running", and the watchdog still does not kill a browser
        over a legitimate restart.
        """
        return bool(self._serving and self.is_alive())

    @property
    def declared_dead(self) -> bool:
        """True once the supervisor gave up (restarts exhausted, or
        the very first start failed). This — not a single
        ``is_alive()`` reading — is what the fail-closed watchdog
        ultimately acts on."""
        return self._dead

    def death_state(self) -> dict:
        """Secret-free snapshot for watchdog log lines."""
        return {
            "declared_dead": self._dead,
            "death_error": self._death_error,
            "restarts": self._restarts,
            "thread_alive": bool(self._thread
                                 and self._thread.is_alive()),
            "port": self.port,
        }

    #: A serve that survived at least this long proves the relay can
    #: work; its death resets the restart budget instead of counting
    #: toward permanent death (Phase 1 / B1: four deaths spread over a
    #: profile's whole life must not kill it). Rapid repeat deaths
    #: still exhaust the budget and declare death for the watchdog.
    _RESTART_RESET_UPTIME_S = 30.0

    def _run(self):
        # Supervisor: if the loop ever dies unexpectedly, rebuild the
        # listener on the SAME port (the browser's proxy config must
        # keep working) up to a few times; only then declare death,
        # which the session-owner watchdog turns into a browser
        # close (fail-closed, never silent direct browsing).
        attempts = 0
        while not self._stopping.is_set():
            serve_started = time.monotonic()
            try:
                self._serve_once()
                if self._stopping.is_set():
                    return  # clean stop requested via stop()
                # Loop stopped without stop() being called: that is a
                # death, not a clean exit — restart on the same port
                # instead of leaving a dead relay under a live browser.
                raise RuntimeError("relay loop stopped unexpectedly")
            except Exception as exc:
                if self._stopping.is_set():
                    return
                if (time.monotonic() - serve_started
                        >= self._RESTART_RESET_UPTIME_S):
                    attempts = 0  # proven-healthy serve: fresh budget
                attempts += 1
                self._serving = False
                self._death_error = type(exc).__name__
                print("[RELAY] relay loop died (%s); restart %d"
                      % (type(exc).__name__, attempts), flush=True)
                if not self._started.is_set():
                    self._start_error = exc
                    self._started.set()
                    self._dead = True
                    return
                if attempts > 3:
                    self._dead = True
                    # attempts counts deaths; restarts performed is
                    # attempts-1 (M10 message used to overstate).
                    print("[RELAY] relay dead after %d restarts; "
                          "browser will be closed (fail-closed)"
                          % self._restarts, flush=True)
                    return
                self._restarts += 1  # cumulative, never overwritten
                time.sleep(min(0.5 * (2 ** (attempts - 1)), 4.0))

    def _serve_once(self):
        import pproxy

        loop = self._new_loop()
        self._loop = loop
        asyncio.set_event_loop(loop)
        loop.set_task_factory(self._task_factory)
        loop.set_exception_handler(self._loop_exception_handler)
        try:
            bind_port = self.port or 0  # restarts keep the same port
            server = pproxy.Server("socks5://127.0.0.1:%d" % bind_port)
            remote = pproxy.Connection(_upstream_uri(self._proxy))
            # Guard always (HIGH-2), DoH interception when planned.
            self._install_target_guard(remote)
            args = dict(rserver=[remote], ruport=False,
                        salgorithm="fa", debug=0,
                        verbose=self._verbose, modstat=self._modstat)
            self._handler = loop.run_until_complete(
                server.start_server(args))
            self.port = self._handler.sockets[0].getsockname()[1]
            if self._stopping.is_set():
                # M10: start() timed out and gave up while this
                # thread was still binding — never serve as an
                # orphan unauthenticated listener.
                raise RuntimeError("relay stop requested during start")
            self._serving = True
            self._started_at = time.time()
            # UDP listener on the same port (#29). Best-effort: a UDP
            # bind failure must not kill TCP browsing.
            if self._udp_enabled:
                try:
                    udp_server = pproxy.Server(
                        "socks5://127.0.0.1:%d" % self.port)
                    udp_args = dict(urserver=[remote], block=None,
                                    cipher=None, salgorithm="fa",
                                    verbose=self._verbose)
                    transport, _protocol = loop.run_until_complete(
                        udp_server.udp_start_server(udp_args))
                    self._udp_transport = transport
                    self.udp_port = self.port
                except Exception as exc:
                    self._udp_error = type(exc).__name__
                    self._udp_transport = None
                    self.udp_port = None
            # Upstream liveness probe (H2): REAL through-proxy
            # check (handshake + auth + HTTP), replacing pproxy's
            # TCP-only check_server_alive, which never authenticated
            # and only fired on transitions — an auth-dead upstream
            # stayed "no traffic yet"/green forever.
            if self._alived_interval:
                asyncio.ensure_future(self._probe_loop())
        except Exception:
            # Setup died after (maybe) binding: release the listener
            # before the supervisor retries, or the same-port rebind
            # fails against our own socket (Phase 1 / B1).
            self._close_listeners(loop)
            try:
                loop.close()
            except Exception:
                pass
            raise
        self._started.set()
        try:
            loop.run_forever()
        finally:
            self._serving = False
            # Phase 1 / B1: close the listening handler + UDP
            # transport FIRST. The old finally cancelled tasks and
            # closed the loop but left self._handler referenced with
            # its socket still bound, so the supervisor's same-port
            # restart always died with "Address already in use",
            # burned its budget in ~2s, declared death, and the
            # watchdog closed the browser. Closing here frees the
            # port before _run retries _serve_once on it.
            self._close_listeners(loop)
            # Drain/cancel whatever is left so loop.close() does not
            # strand pending tasks (the destroyed-task storm).
            try:
                pending = [t for t in asyncio.all_tasks(loop)
                           if not t.done()]
                for task in pending:
                    task.cancel()
                if pending:
                    loop.run_until_complete(asyncio.wait_for(
                        asyncio.gather(*pending,
                                       return_exceptions=True),
                        timeout=3))
            except Exception:
                pass
            try:
                loop.close()
            except Exception:
                pass
            # Phase 3 / B11: strong-ref set is per-serve; done
            # callbacks from a dead loop may never fire.
            self._tasks = {t for t in self._tasks if not t.done()}

    async def _probe_loop(self):
        """Periodic real upstream probe on the relay loop (H2).

        First probe runs promptly (idle relays must reach an honest
        ONLINE/OFFLINE verdict without waiting for traffic), then
        every ``alived_interval`` seconds. The blocking probe runs
        in an executor so relay traffic is never stalled by it.
        """
        interval = float(self._alived_interval or 0)
        if interval <= 0:
            return
        loop = asyncio.get_running_loop()
        delay = min(1.0, interval)
        while not self._stopping.is_set():
            await asyncio.sleep(delay)
            if self._stopping.is_set():
                return
            ok = await loop.run_in_executor(
                None, _probe_upstream_proxy, dict(self._proxy),
                self._check_host, self._check_port,
                max(1.0, min(5.0, interval)))
            now = time.time()
            with self._stats_lock:
                self._last_probe_at = now
                if ok:
                    self._upstream_alive = True
                    self._last_alive_at = now
                    self._last_probe_ok_at = now
                    if self._last_event in (None, "offline"):
                        self._last_event = "online"
                        self._last_event_at = now
                else:
                    self._upstream_alive = False
                    self._last_event = "offline"
                    self._last_event_at = now
                    self._last_error_kind = "auth_or_protocol"
            delay = interval

    def _close_listeners(self, loop):
        """Close TCP handler + UDP transport and clear the refs.

        Runs on the relay thread with the loop stopped (run_forever
        returned/raised, or setup failed), so awaiting
        ``handler.wait_closed()`` via run_until_complete is safe and
        guarantees the port is actually released before a same-port
        rebind. Every step is best-effort: a close failure must not
        mask the original loop death.
        """
        handler, self._handler = self._handler, None
        udp, self._udp_transport = self._udp_transport, None
        self.udp_port = None
        if udp is not None:
            try:
                udp.close()
            except Exception:
                pass
        if handler is not None:
            try:
                handler.close()
            except Exception:
                pass
            try:
                if loop is not None and not loop.is_closed() \
                        and not loop.is_running():
                    loop.run_until_complete(asyncio.wait_for(
                        handler.wait_closed(), timeout=3))
            except Exception:
                pass

    def local_proxy(self):
        """ProxyManager-style dict for the loopback relay (no auth)."""
        if self.port is None:
            raise RuntimeError("relay is not started")
        return {"type": "socks5", "host": "127.0.0.1", "port": self.port,
                "username": None, "password": None}

    def status(self) -> dict:
        """Secret-free observability snapshot + one-line verdict.

        Never contains the upstream username/password or raw pproxy
        log lines. ``upstream`` is host:port only (the same label the
        GUI already shows for a proxy).
        """
        with self._stats_lock:
            hosts = [
                {"host": h, "connections": e["connections"],
                 "bytes_up": e["bytes_up"], "bytes_down": e["bytes_down"],
                 "last_at": e["last_at"]}
                for h, e in sorted(
                    self._hosts.items(),
                    key=lambda kv: -kv[1]["last_at"])[:20]
            ]
            data = {
                # M10: "running" = listener bound now; a supervisor
                # in restart backoff reports restarting, not running.
                "running": self.is_serving(),
                "restarting": bool(self.is_alive()
                                   and not self.is_serving()),
                "fail_streak": self._fail_streak,
                "last_ok_at": self._last_ok_at,
                "last_fail_at": self._last_fail_at,
                "last_probe_at": self._last_probe_at,
                "last_probe_ok_at": self._last_probe_ok_at,
                "probe_interval_s": self._alived_interval,
                "dead": self._dead,
                "death_error": self._death_error,
                "restarts": self._restarts,
                "loop_errors": self._loop_errors,
                "port": self.port,
                "udp_port": self.udp_port,
                "udp_error": self._udp_error,
                "upstream": "%s:%s" % (self._proxy.get("host"),
                                       self._proxy.get("port")),
                "upstream_type": self._proxy.get("type"),
                "upstream_alive": self._upstream_alive,
                "started_at": self._started_at,
                "last_alive_at": self._last_alive_at,
                "connections_ok": self._connections_ok,
                "connections_failed": self._connections_failed,
                "active_connections": self._active_connections,
                "bytes_up": self._bytes_up,
                "bytes_down": self._bytes_down,
                "last_host": self._last_host,
                "last_event": self._last_event,
                "last_event_at": self._last_event_at,
                "last_error_kind": self._last_error_kind,
                "dns_providers": (self._doh_resolver.dns_providers
                                  if self._doh_resolver else []),
                "hosts": hosts,
                # Phase 3 / B11 honesty labels: listener is
                # unauthenticated loopback; connection counts include
                # upstream alived probes + browser preconnects, so
                # they are diagnostics, not proof of page traffic.
                "listener_auth": "none (loopback only)",
                "target_policy": ("loopback/private/intranet "
                                  "targets blocked; UDP domain "
                                  "targets dropped"),
                "hosts_note": ("top visited hostnames are a "
                               "browsing-history diagnostic; "
                               "member/admin visibility only"),
                "connections_note": ("includes upstream probes and "
                                     "browser preconnects"),
                "stop_timed_out": bool(
                    getattr(self, "_stop_timed_out", False)),
            }
        data["verdict"] = relay_verdict(data)
        data["verdict_basis"] = (
            "real through-proxy probe"
            if data["last_probe_at"] is not None
            else "traffic counters" if data["connections_ok"]
            or data["connections_failed"] else "no evidence yet")
        return data

    def stop(self):
        """Stop the listener and the relay thread. Idempotent.

        Relay-stop is try/finally-shaped (#15): every resource is
        released even when an earlier close step raises.
        """
        self._stopping.set()
        self._stopped = True
        self._serving = False
        loop, handler = self._loop, self._handler
        stopped = True
        try:
            if loop is not None and not loop.is_closed():
                async def _shutdown():
                    try:
                        if handler is not None:
                            handler.close()
                    except Exception:
                        pass
                    try:
                        if self._udp_transport is not None:
                            self._udp_transport.close()
                    except Exception:
                        pass
                    # Cancel + await every task BEFORE stopping the
                    # loop: the old cancel-then-stop-immediately
                    # stranded pending channel tasks (destroyed-task
                    # storm on Windows).
                    current = asyncio.current_task()
                    pending = [t for t in asyncio.all_tasks(loop)
                               if t is not current and not t.done()]
                    for task in pending:
                        task.cancel()
                    if pending:
                        await asyncio.wait_for(
                            asyncio.gather(*pending,
                                           return_exceptions=True),
                            timeout=3)
                    loop.stop()

                def _close():
                    asyncio.ensure_future(_shutdown())

                try:
                    loop.call_soon_threadsafe(_close)
                except RuntimeError:
                    pass
        finally:
            if self._thread is not None:
                self._thread.join(timeout=8)
                if self._thread.is_alive():
                    # Phase 3 / B11: a wedged relay thread may still
                    # be serving; keep port/thread refs so status
                    # stays honest instead of claiming stopped.
                    self._stop_timed_out = True
                    print("[RELAY] stop timed out; relay thread "
                          "still alive on port %s" % self.port,
                          flush=True)
                    # No return inside finally (SyntaxWarning; it
                    # also swallows any exception from the try).
                    stopped = False
                else:
                    self._thread = None
            if stopped:
                self._stop_timed_out = False
                self._handler = None
                self._udp_transport = None
                self.port = None
                self.udp_port = None
        return stopped

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *args):
        self.stop()
        return False


class RelayDeathWatchdog:
    """Decides when a relay is dead *for good* (fail-closed gate).

    A single ``is_alive()`` reading must never kill a browser: the
    supervisor restarts a crashed loop on the same port, and any
    transient reading (startup, restart, thread scheduling) would
    otherwise close a healthy profile seconds after launch with no
    evidence in the log (Husnain's Dec 12 2026 re-test). Rules:

    * startup grace: dead readings in the first
      ``startup_grace_s`` after the owner loop starts are only
      "suspect" (the relay starts before the browser, but launch
      sequencing must never be able to race the watchdog);
    * confirmation: death requires ``confirm_polls`` consecutive
      dead readings spanning at least ``confirm_window_s``;
    * a relay that comes back alive resets the count.

    ``poll()`` returns ``"ok"``, ``"suspect"`` (dead reading, not
    yet confirmed — caller logs it once so the next console log
    carries evidence) or ``"dead"`` (confirmed — caller closes the
    browser, fail-closed). Chromium already fails closed for a
    configured SOCKS proxy whose relay is gone (proven by
    experiment), so the confirmation window cannot leak the real
    IP; it only delays our own belt-and-braces close.
    """

    def __init__(self, startup_grace_s=10.0, confirm_polls=3,
                 confirm_window_s=4.0, now=None):
        self._started_at = time.monotonic() if now is None else now
        self._startup_grace_s = float(startup_grace_s)
        self._confirm_polls = int(confirm_polls)
        self._confirm_window_s = float(confirm_window_s)
        self._dead_polls = 0
        self._first_dead_at = None

    def poll(self, relay, now=None) -> str:
        if relay is None or relay.is_alive():
            self._dead_polls = 0
            self._first_dead_at = None
            return "ok"
        now = time.monotonic() if now is None else now
        if self._first_dead_at is None:
            self._first_dead_at = now
        self._dead_polls += 1
        if now - self._started_at < self._startup_grace_s:
            return "suspect"
        if (self._dead_polls >= self._confirm_polls
                and now - self._first_dead_at
                >= self._confirm_window_s):
            return "dead"
        return "suspect"


def relay_needed(proxy, dns_plan=None):
    """True when a relay must sit in-path: authenticated SOCKS
    (Playwright limit) or active DoH DNS interception."""
    if needs_relay(proxy):
        return True
    return bool(proxy and isinstance(dns_plan, dict)
                and dns_plan.get("active"))


def relay_for(proxy, dns_plan=None):
    """Start a relay for ``proxy`` when one is needed.

    Returns ``(effective_proxy, relay)``: the proxy dict the browser
    should use (the loopback relay when relaying, else the original
    dict) and the :class:`LocalProxyRelay` to stop at browser close
    (None when no relay was needed).
    """
    if not relay_needed(proxy, dns_plan):
        return proxy, None
    relay = LocalProxyRelay(proxy, dns_plan=dns_plan)
    local = relay.start()
    return local, relay


class RelayMonitor:
    """Watchdog thread attached to every launched profile (B3).

    Phase 3 / B3: previously only the GUI session-owner loop and the
    drive owner loop watched the relay; sync, RPA, warm-up, health,
    CLI, pool and cookie launches sat open with a dead proxy path
    and no status anywhere. The monitor is attached by the launch
    wrappers themselves, so every surface is covered by construction:

    * polls relay death through :class:`RelayDeathWatchdog`
      (confirmed death only — supervisor restarts never trip it);
    * probes THROUGH the upstream (real handshake + auth + HTTP,
      every ``probe_interval_s``; H2 — a bare TCP connect used to
      reset the failure count for an auth-dead upstream forever)
      and folds the relay's own verdict in, so upstream death is
      surfaced as ``launched.proxy_status == "proxy dead"`` with a
      ``proxy_error`` — fail-closed browsing is preserved (the
      browser cannot fall back to direct), the window stays for the
      user, but the state is never silent;
    * on confirmed relay death, marks
      ``launched.relay_dead_reason`` and — unless an owner loop
      (GUI/drive) has registered itself via
      ``launched._owner_watchdog`` and will close on its own thread —
      graduated-terminates the identity-pinned owned process tree
      (never raw PIDs, never Playwright objects cross-thread).

    ``poll_s``/``probe_interval_s`` are attributes so experiments can
    shorten them. The thread is a daemon and ``stop()`` is called by
    every wrapper's ``close()`` before teardown.
    """

    def __init__(self, launched, relay, poll_s=1.0,
                 probe_interval_s=10.0, watchdog=None,
                 check_host=None, check_port=None):
        self._launched = launched
        self._relay = relay
        self.poll_s = float(poll_s)
        self.probe_interval_s = float(probe_interval_s)
        self._watchdog = watchdog or RelayDeathWatchdog()
        self._stop = threading.Event()
        self._thread = None
        self._tree = None
        self._upstream_failures = 0
        self._upstream_dead = False
        self._last_probe = 0.0
        self._suspect_logged = False
        self._check_host = check_host
        self._check_port = check_port

    # -- lifecycle ---------------------------------------------------
    def start(self):
        if self._relay is None:
            return self
        self._thread = threading.Thread(
            target=self._run, name="relay-monitor", daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()

    @property
    def alive(self):
        return bool(self._thread and self._thread.is_alive())

    # -- internals -----------------------------------------------------
    def _capture_tree(self):
        if self._tree is not None and not self._tree.uncertain:
            return self._tree
        try:
            from src.profiles.lifecycle import capture_process_tree
            tree = capture_process_tree(self._launched)
        except Exception:
            return self._tree
        if tree is not None and not tree.uncertain:
            self._tree = tree
        elif self._tree is None:
            self._tree = tree
        return self._tree

    def _set_proxy_status(self, status, error=None):
        try:
            self._launched.proxy_status = status
            self._launched.proxy_error = error
        except Exception:
            pass

    def _probe_upstream(self):
        """Real through-proxy probe; True/False/None (H2).

        Authenticates to the upstream and carries an HTTP request
        through it. A TCP connect to the endpoint is NOT evidence
        the proxy works and is never used as a success signal.
        """
        proxy = getattr(self._relay, "_proxy", None) or {}
        if not proxy.get("host") or not proxy.get("port"):
            return None
        check_host = self._check_host or getattr(
            self._relay, "_check_host", None)
        check_port = self._check_port or getattr(
            self._relay, "_check_port", None)
        return _probe_upstream_proxy(
            dict(proxy), check_host, check_port, timeout=5.0)

    def _check_upstream(self, now):
        if now - self._last_probe < self.probe_interval_s:
            return
        self._last_probe = now
        try:
            status = self._relay.status()
        except Exception:
            status = {}
        # The relay's own decayed verdict is evidence too: traffic
        # failing repeatedly (or its real probe failing) counts
        # even between monitor probes.
        relay_dead_verdict = status.get("verdict") == "proxy dead"
        probe = self._probe_upstream()
        if probe is True:
            self._upstream_failures = 0
        elif probe is False or relay_dead_verdict:
            self._upstream_failures += 1
        # Two consecutive real-probe failures surface upstream
        # death; one transient failure reads "proxy degraded",
        # never a false green (H2).
        dead = self._upstream_failures >= 2
        if dead and not self._upstream_dead:
            self._upstream_dead = True
            self._set_proxy_status(
                "proxy dead",
                "proxy upstream failed real through-proxy probes "
                "(auth/exit dead); pages will fail until it "
                "recovers (browser stays fail-closed, never direct)")
            print("[RELAY] upstream dead for profile proxy %s; "
                  "surfaced as proxy_status='proxy dead'"
                  % (status.get("upstream"),), flush=True)
            self._record_traffic()
        elif not dead and self._upstream_dead and probe is True:
            self._upstream_dead = False
            self._set_proxy_status("proxy OK", None)
            print("[RELAY] upstream recovered (real probe ok)",
                  flush=True)
        elif not self._upstream_dead:
            if probe is True:
                self._set_proxy_status("proxy OK", None)
            elif self._upstream_failures == 1:
                self._set_proxy_status(
                    "proxy degraded",
                    "one through-proxy probe failed; confirming")

    def _record_traffic(self):
        try:
            from src.proxy.sticky import record_relay_traffic
            record_relay_traffic(
                getattr(self._launched, "_proxy_name", None),
                self._relay)
        except Exception:
            pass

    def _on_relay_dead(self):
        reason = ("proxy relay died; browser closed to avoid direct "
                  "browsing (real IP leak protection)")
        try:
            self._launched.relay_dead_reason = reason
        except Exception:
            pass
        self._set_proxy_status("proxy dead", reason)
        self._record_traffic()
        print("[RELAY] monitor: relay confirmed dead %s "
              "(fail-closed)" % (self._relay.death_state(),),
              flush=True)
        if getattr(self._launched, "_owner_watchdog", False):
            # GUI/drive owner loop closes on its own thread and
            # surfaces the reason in dashboard status.
            return
        tree = self._capture_tree()
        if tree is not None and not tree.uncertain:
            try:
                # Descendants only: killing the driver root wedges
                # owner close() (experiment-proven); browser death
                # is the fail-closed act, driver teardown stays
                # with the owner.
                tree.finish_descendants(grace_s=2.0)
                return
            except Exception as exc:
                print("[RELAY] monitor: tree finish unconfirmed: %s"
                      % exc, flush=True)
        # Uncertain tree: nothing may be signalled by PID. Best
        # effort close() — Playwright objects are thread-affine so
        # this may fail, but the mark above keeps status honest and
        # the browser remains fail-closed behind the dead relay.
        try:
            self._launched.close()
        except Exception:
            pass

    def _run(self):
        # Capture the owned tree early (root pid resolvable right
        # after launch); retry while uncertain.
        self._capture_tree()
        while not self._stop.wait(self.poll_s):
            if getattr(self._launched, "_closed", False):
                return
            verdict = self._watchdog.poll(self._relay)
            if verdict == "suspect" and not self._suspect_logged:
                self._suspect_logged = True
                print("[RELAY] monitor: relay not alive %s; "
                      "confirming before fail-closed close"
                      % (self._relay.death_state(),), flush=True)
            elif verdict == "ok":
                self._suspect_logged = False
            if verdict == "dead":
                self._on_relay_dead()
                return
            self._check_upstream(time.monotonic())
            if self._tree is None or self._tree.uncertain:
                self._capture_tree()


def attach_relay_monitor(launched):
    """Attach + start a RelayMonitor when ``launched`` has a relay.

    Sets ``proxy_status``/``proxy_error``/``relay_dead_reason``
    defaults on the launched object either way, so every surface can
    read them. Returns the monitor or None.
    """
    launched.proxy_status = None
    launched.proxy_error = None
    launched.relay_dead_reason = None
    relay = getattr(launched, "_relay", None)
    if relay is None:
        return None
    # H2: never claim OK before any probe/traffic evidence.
    launched.proxy_status = "proxy checking"
    monitor = RelayMonitor(launched, relay).start()
    launched._relay_monitor = monitor
    return monitor


def stop_relay_monitor(launched):
    monitor = getattr(launched, "_relay_monitor", None)
    if monitor is not None:
        monitor.stop()
        launched._relay_monitor = None
