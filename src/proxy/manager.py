"""Proxy storage and reachability testing.

Storage choice
--------------
Proxies live in their OWN SQLite file: ``~/.antidetect-browser/proxies.db``
(table ``proxies``), separate from the profiles database
(``~/.antidetect-browser/profiles.db``). Rationale: proxy credentials are a
separate concern from profile fingerprints; a dedicated file lets a user back
up, wipe, or restrict permissions on proxy credentials independently, and
avoids any schema lock-in between the two workers. Both databases live under
the same ``~/.antidetect-browser/`` home directory.

Security note
-------------
Proxy AUTH passwords are encrypted at rest with the master Fernet key
(``~/.antidetect-browser/.master.key``, see :mod:`src.security.crypto`).
:meth:`ProxyManager.add`/:meth:`update` always treat the supplied
password as plaintext and store ``"enc:" + encrypt_str(...)`` — a real
password that itself starts with ``enc:`` is therefore safe (deep10 F5
H7; it used to be stored verbatim and then bricked every read).
:meth:`get` and :meth:`list` decrypt before returning. A stored value
that no longer decrypts (wrong/rotated key, tampering) does NOT brick
the store: that one proxy comes back with ``password=None`` and
``_password_unreadable=True`` so launch/test paths refuse it
(fail-closed) while every other proxy stays readable. Rows written
before encryption (plaintext, no marker) are returned as-is.

The store is meant for a single-user local machine; do not copy the file
to shared hosts.

:meth:`ProxyManager.test` is a real protocol probe (delegates to
:meth:`test_with_latency`/:meth:`check_endpoint`): TCP reachability
alone is never reported as a working proxy.
"""

import os
import socket
import sqlite3
import threading

import src._vendor  # noqa: F401  (first import: keep stdlib + venv only after this)

from src import paths as _paths

#: Default proxies DB path, resolved at import time for backward
#: compatibility. ``ProxyManager()`` with no argument resolves the path at
#: call time instead, so a later ``ANTIDETECT_HOME`` change is honored.
DB_PATH = _paths.proxies_db()

_PROXY_TYPES = {"http", "https", "socks5", "socks4"}

#: Hourly verified proxy feed published by the proxy-scraper project
#: (MIT, https://github.com/maximilianfeix/proxy-scraper) — the same data
#: that ``proxyscraper.live_proxies()`` reads. Used as a fallback when the
#: library's own HTTP client cannot reach the network (e.g. behind a
#: proxy-tunneling MITM gateway, whose raw-asyncio client it does not
#: honor). stdlib ``urllib`` honors ``https_proxy`` env vars there.
_WARMUP_FEED_URL = (
    "https://maximilianfeix.github.io/proxy-scraper/proxies.json"
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS proxies (
    name     TEXT PRIMARY KEY,
    host     TEXT NOT NULL,
    port     INTEGER NOT NULL,
    username TEXT,
    password TEXT,
    ptype    TEXT NOT NULL DEFAULT 'http'
)
"""

_COLUMNS = ("name", "host", "port", "username", "password", "ptype")

import re as _re

_HOST_LABEL_RE = _re.compile(
    r"^[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?$")


def validate_proxy_host(host) -> str:
    """Validate a proxy host (Phase 3 / B12); return it stripped.

    The host flows into the relay URI and the Playwright server
    string unsanitized: a host containing ``/``, ``#``, ``@``,
    whitespace or a stray ``:`` mangles the upstream URI (and can
    smuggle a different authority). Accept DNS names, IPv4, and
    bare/bracketed IPv6; reject everything else loudly. The error
    never echoes credential material (host only).
    """
    if not isinstance(host, str) or not host.strip():
        raise ValueError("proxy host must be a non-empty string")
    host = host.strip()
    if any(c.isspace() or ord(c) < 0x20 for c in host):
        raise ValueError("proxy host must not contain whitespace")
    if any(c in host for c in "/#@?\\"):
        raise ValueError("proxy host must not contain / # @ ? or \\")
    candidate = host[1:-1] if host.startswith("[") and host.endswith("]") \
        else host
    if ":" in candidate:
        import ipaddress
        try:
            return str(ipaddress.IPv6Address(candidate))
        except ValueError:
            raise ValueError("proxy host is not a valid IPv6 address")
    labels = candidate.rstrip(".").split(".")
    if not labels or any(not lbl or len(lbl) > 63 for lbl in labels) \
            or len(candidate) > 253:
        raise ValueError(
            "proxy host %r is not a valid hostname or IP" % host)
    if all(lbl.isdigit() for lbl in labels):
        # Lane5 LOW-16: 999.999.999.999 used to pass as a hostname
        # and trigger a local DNS lookup. All-numeric = IPv4 or junk.
        import ipaddress
        try:
            return str(ipaddress.IPv4Address(candidate.rstrip(".")))
        except ValueError:
            raise ValueError(
                "proxy host %r is not a valid IPv4 address" % host)
    # IDN hosts are accepted and stored as punycode (LOW-16);
    # underscore labels (real-world proxy hosts) pass the regex.
    try:
        ascii_host = candidate.rstrip(".").encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        raise ValueError(
            "proxy host %r is not a valid hostname or IP" % host)
    if any(not _HOST_LABEL_RE.match(lbl)
           for lbl in ascii_host.split(".")):
        raise ValueError(
            "proxy host %r is not a valid hostname or IP" % host)
    return ascii_host


class ProxyManager:
    """SQLite-backed store for named proxy definitions.

    Proxy definitions are plain dicts::

        {'name': str, 'host': str, 'port': int,
         'username': str | None, 'password': str | None, 'type': str}

    where ``type`` is one of ``http``, ``https``, ``socks5``, ``socks4``.
    """

    def __init__(self, db_path: str = None):
        """Open (creating if needed) the proxies database.

        Args:
            db_path: Path to the SQLite file. Defaults to
                ``src.paths.proxies_db()`` (honors ``ANTIDETECT_HOME``);
                tests may pass a temporary path instead.
        """
        self._db_path = db_path or _paths.proxies_db()
        os.makedirs(os.path.dirname(os.path.abspath(self._db_path)),
                    exist_ok=True)
        self._lock = threading.Lock()
        with self._connect() as conn:
            conn.execute(_SCHEMA)
            conn.commit()

    # -- internals ------------------------------------------------------
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        return conn

    @staticmethod
    def _normalize_name(name):
        return name.strip() if isinstance(name, str) else name

    @staticmethod
    def _encrypt_password(password):
        """Always encrypt: the input contract is plaintext (H7)."""
        if password is None:
            return None
        from src.security.crypto import encrypt_str
        return "enc:" + encrypt_str(password)

    # Lane5 LOW-16: usernames are credential material too; store
    # them Fernet-encrypted like passwords. Legacy plaintext rows
    # stay readable; an undecryptable username flags the proxy
    # _password_unreadable (fail-closed, same as password).
    _encrypt_username = _encrypt_password

    @staticmethod
    def _purge_proxy_state(conn, name, include_pins=True):
        """Drop pins/health/verdicts/spares for ``name`` (H6).

        Tables are created on demand by sticky/bulk modules in the
        same DB file, so each delete is existence-guarded. Called on
        delete (a deleted proxy must not keep launching via its pin,
        nor bequeath health to a same-name re-add) and on add (any
        pre-existing state for a not-yet-existing name is orphaned).
        """
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if include_pins and "sticky_pins" in tables:
            conn.execute(
                "DELETE FROM sticky_pins WHERE proxy_name = ?", (name,))
        if "proxy_health" in tables:
            conn.execute(
                "DELETE FROM proxy_health WHERE proxy_name = ?", (name,))
        if "proxy_check_verdicts" in tables:
            conn.execute(
                "DELETE FROM proxy_check_verdicts"
                " WHERE proxy_name = ?", (name,))
        if include_pins and "spare_proxies" in tables:
            conn.execute(
                "DELETE FROM spare_proxies WHERE name = ?", (name,))

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict:
        # Passwords come back decrypted. An undecryptable stored
        # value flags ONLY this proxy (_password_unreadable) instead
        # of raising and bricking list()/every launch (H7).
        password = row["password"]
        username = row["username"]
        unreadable = False
        from src.security.crypto import decrypt_str, is_encrypted
        for label in ("password", "username"):
            value = password if label == "password" else username
            if value is not None and is_encrypted(value):
                try:
                    value = decrypt_str(value[len("enc:"):])
                except Exception:
                    value = None
                    unreadable = True
            if label == "password":
                password = value
            else:
                username = value
        out = {
            "name": row["name"],
            "host": row["host"],
            "port": row["port"],
            "username": username,
            "password": password,
            "type": row["ptype"],
        }
        if unreadable:
            out["_password_unreadable"] = True
        return out

    # -- public API -----------------------------------------------------
    def add(self, name, host, port, username=None, password=None,
            ptype="http") -> dict:
        """Add a named proxy definition and return it as a dict.

        Args:
            name: Unique label for the proxy.
            host: Proxy hostname or IP.
            port: Proxy port, must be 1..65535.
            username: Optional proxy-auth username.
            password: Optional proxy-auth password.
            ptype: One of ``http``, ``https``, ``socks5``, ``socks4``.

        Returns:
            ``{'name','host','port','username','password','type'}``.
            ``password`` is returned in plaintext (decrypted if stored
            encrypted).

        Raises:
            ValueError: If ``name`` already exists, ``port`` is out of
                range, or ``ptype`` is unknown.
        """
        if not isinstance(name, str) or not name.strip():
            raise ValueError("proxy name must be a non-empty string")
        host = validate_proxy_host(host)
        if isinstance(port, bool) or not isinstance(port, int) \
                or not 1 <= port <= 65535:
            raise ValueError(f"port must be an integer in 1..65535, got {port!r}")
        if ptype not in _PROXY_TYPES:
            raise ValueError(
                f"ptype must be one of {sorted(_PROXY_TYPES)}, got {ptype!r}"
            )
        # Credential validation at proxy-add time (#6/#15): pproxy's
        # URI-fragment auth is verbatim, so credentials it would
        # mangle are refused here instead of failing mysteriously at
        # launch. The error never echoes the credential value.
        from src.proxy.relay import validate_proxy_credentials
        validate_proxy_credentials(
            {"type": ptype, "username": username, "password": password})
        name = name.strip()
        password = self._encrypt_password(password)
        username = self._encrypt_username(username)
        with self._lock, self._connect() as conn:
            if conn.execute(
                "SELECT 1 FROM proxies WHERE name = ?", (name,)
            ).fetchone():
                raise ValueError(f"proxy '{name}' already exists")
            # Orphaned pin/health/verdict state for this name (from a
            # deleted same-name proxy or a stray record_result) must
            # not be inherited by the new definition (H6).
            self._purge_proxy_state(conn, name)
            conn.execute(
                "INSERT INTO proxies (name, host, port, username, password, ptype)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (name, host, port, username, password, ptype),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM proxies WHERE name = ?", (name,)
            ).fetchone()
        return self._row_to_dict(row)

    def get(self, name) -> dict:
        """Return the proxy definition for ``name``.

        ``password`` comes back in plaintext (decrypted if stored
        encrypted).

        Raises:
            KeyError: If no proxy with ``name`` exists.
        """
        name = self._normalize_name(name)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM proxies WHERE name = ?", (name,)
            ).fetchone()
        if row is None:
            raise KeyError(f"no proxy named '{name}'")
        return self._row_to_dict(row)

    def list(self) -> list:
        """Return all stored proxy definitions, ordered by name.

        ``password`` values come back in plaintext (decrypted if stored
        encrypted).
        """
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM proxies ORDER BY name").fetchall()
        return [self._row_to_dict(r) for r in rows]

    def delete(self, name) -> bool:
        """Delete the proxy named ``name``.

        Returns:
            True if a row was deleted, False if ``name`` did not exist.
        """
        name = self._normalize_name(name)
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM proxies WHERE name = ?", (name,))
            if cur.rowcount > 0:
                # H6: pins/health/verdicts/spares die with the proxy;
                # a surviving pin kept launching the deleted proxy
                # and a same-name re-add inherited all of it.
                self._purge_proxy_state(conn, name)
            conn.commit()
        return cur.rowcount > 0

    def test(self, name) -> bool:
        """Real protocol probe of the proxy (see test_with_latency).

        ``True`` means the proxy authenticated (when credentials are
        stored), spoke its protocol, and carried an HTTP request to
        the check target — never mere TCP reachability.

        Returns:
            True if the TCP connection succeeded, False on any error.
            Never raises.
        """
        result = self.test_with_latency(name)
        return result["ok"]

    @staticmethod
    def parse_proxy_line(line: str, default_type: str = "http") \
            -> dict | None:
        """Parse one proxy line into {host, port, type[, auth]}.

        Accepts: ``host:port``, ``type://host:port``,
        ``host:port:user:pass`` (password may contain ``:`` and
        ``@``; username may be an email / percent-encoded),
        ``type://user:pass@host:port`` (auth percent-decoded,
        password may contain ``:``), scheme-less type prefixes
        (``socks5:host:port[:user:pass]``), and IPv6 hosts
        bracketed or bare in the ``host:port`` forms.
        ``https://`` stays ``https`` (Phase 3 / B6: it used to
        silently downgrade to plain ``http``). A scheme-less line
        takes ``default_type`` (never silently ``http`` when the
        caller said socks5); an explicit scheme/prefix wins.
        A percent-encoded username that decodes to contain ``:``
        is refused (None) rather than silently split into a
        different username/password pair downstream. Returns
        None for blank/invalid lines.
        """
        from urllib.parse import unquote
        line = (line or "").strip()
        if not line or line.startswith("#"):
            return None
        _aliases = {"socks4a": "socks4", "socks5h": "socks5"}
        ptype = str(default_type or "http").strip().lower()
        ptype = _aliases.get(ptype, ptype)
        if ptype not in _PROXY_TYPES:
            return None
        rest = line
        if "://" in line:
            scheme, rest = line.split("://", 1)
            scheme = _aliases.get(scheme.lower(), scheme.lower())
            if scheme in _PROXY_TYPES:
                ptype = scheme
            else:
                return None
        else:
            # Scheme-less type prefix: "socks5:host:port:user:pass"
            # (a common provider paste). Only when what follows is
            # itself host:port-shaped, so a host literally named
            # e.g. "socks5" in "socks5:1080" still parses as host.
            head, sep, tail = line.partition(":")
            kind = _aliases.get(head.strip().lower(),
                                head.strip().lower())
            if sep and kind in _PROXY_TYPES and ":" in tail:
                ptype, rest = kind, tail.strip()
            else:
                # "socks5 host:port" space-separated prefix.
                word, sep2, tail2 = line.partition(" ")
                kind2 = _aliases.get(word.strip().lower(),
                                     word.strip().lower())
                if sep2 and kind2 in _PROXY_TYPES and ":" in tail2:
                    ptype, rest = kind2, tail2.strip()

        def _colon_format(text):
            """host:port:user:pass shape (vs user:pass@host:port).

            The numeric second field is the tell: in
            ``user:pass@host:port`` the second field carries the
            ``@host`` and is never a bare port. Recognising the
            colon form FIRST keeps ``@`` inside its password (or
            an email username) from being mistaken for the
            userinfo separator.
            """
            if text.startswith("["):
                end = text.find("]")
                if end < 0 or not text[end + 1:].startswith(":"):
                    return False
                tail = text[end + 2:].split(":")
                return len(tail) >= 3 and tail[0].strip().isdigit()
            parts = text.split(":")
            return (len(parts) >= 4
                    and parts[1].strip().isdigit()
                    and "@" not in parts[0])

        def _decode_user(user):
            """Percent-decode a username; None if it would mangle.

            ``user%40dom`` is ``user@dom``. ``user%3Aname``
            decodes to a ``:`` the ``user:pass`` auth string
            cannot represent — refuse instead of silently
            shifting the password boundary.
            """
            if "%" in user:
                user = unquote(user)
            if ":" in user or any(ord(c) < 0x20 or ord(c) == 0x7F
                                  for c in user):
                return None
            return user

        auth = ""
        if "@" in rest and not _colon_format(rest):
            auth, rest = rest.rsplit("@", 1)
            if ":" in auth:
                user, _, pw = auth.partition(":")
                user = _decode_user(user)
                if user is None:
                    return None
                auth = "%s:%s" % (user, unquote(pw))
            else:
                auth = _decode_user(auth)
                if auth is None:
                    return None
        host = port_s = None
        if rest.startswith("["):
            # [IPv6]:port[:user:pass...]
            end = rest.find("]")
            if end < 0 or not rest[end + 1:].startswith(":"):
                return None
            host = rest[1:end]
            tail = rest[end + 2:].split(":")
            port_s = tail[0]
            if len(tail) >= 3 and not auth:
                user = _decode_user(tail[1])
                if user is None:
                    return None
                auth = "%s:%s" % (user, ":".join(tail[2:]))
            elif len(tail) not in (1, 2) and not auth:
                return None
            elif len(tail) == 2 and not auth:
                return None
        else:
            parts = rest.split(":")
            if len(parts) >= 4 and not auth:
                # host:port:user:pass:with:colons (auth already
                # split off means a bare IPv6 host instead, below)
                host, port_s = parts[0], parts[1]
                user = _decode_user(parts[2])
                if user is None:
                    return None
                auth = "%s:%s" % (user, ":".join(parts[3:]))
            elif len(parts) == 2:
                host, port_s = parts
            elif len(parts) > 2 and auth:
                # user:pass@<bare IPv6>:port — last field is port.
                host, port_s = ":".join(parts[:-1]), parts[-1]
            else:
                return None
        host = (host or "").strip()
        if not host or not (port_s or "").strip().isdigit():
            return None
        try:
            host = validate_proxy_host(host)
        except ValueError:
            return None
        port = int(port_s.strip())
        if not 1 <= port <= 65535:
            return None
        d = {"host": host, "port": port, "type": ptype}
        if auth:
            d["auth"] = auth
        return d

    def bulk_check_proxies(self, lines: list, timeout: int = 10,
                           workers: int = 10) -> list:
        """Check many proxy lines concurrently.

        Returns [{host, port, type, ok, latency_ms, exit_ip, error}].
        Invalid lines are reported with ok=False and an error.
        """
        import concurrent.futures
        parsed = []
        for ln in lines or []:
            p = self.parse_proxy_line(ln)
            if p is None:
                # Phase 3 / B12: never echo the raw line back — it
                # may carry credentials. Index only.
                parsed.append({"ok": False,
                               "latency_ms": None, "exit_ip": None,
                               "error": "invalid format (use host:port)"})
            else:
                parsed.append(p)
        valid = [p for p in parsed if "host" in p]

        def _one(p):
            r = self.check_endpoint(p["host"], p["port"], p["type"],
                                    timeout=timeout,
                                    auth=p.get("auth", ""))
            # H1: NEVER echo credentials back. The parsed dict
            # carries auth="user:pass"; merging it verbatim put
            # passwords in API responses/devtools/logs. Only the
            # endpoint identity + a has_auth flag return.
            return {"host": p["host"], "port": p["port"],
                    "type": p["type"],
                    "has_auth": bool(p.get("auth")), **r}

        with concurrent.futures.ThreadPoolExecutor(
                max_workers=max(1, min(workers, 20))) as ex:
            results = list(ex.map(_one, valid))
        out, it = [], iter(results)
        for p in parsed:
            out.append(next(it) if "host" in p else p)
        return out

    #: Check targets tried in order when the caller does not pin one.
    #: ipify first (lane5 MED-8): it returns only the peer IP, so a
    #: transparent proxy's X-Forwarded-For cannot put the REAL IP
    #: first in httpbin's ``origin`` list and poison geo verdicts.
    #: Fallbacks engage only on target-side failures (403/429/5xx /
    #: unparseable body), never on proxy-auth (407) or protocol
    #: failures, so dead proxies still fail fast (MED-7).
    _CHECK_TARGETS = (("api.ipify.org", 80), ("httpbin.org", 80))
    #: HTTPS check targets (Dec 16): residential providers (Decodo
    #: AND IPRoyal, same error) refuse plain-HTTP/port-80 CONNECTs
    #: with SOCKS 0x02 "Connection not allowed by ruleset" or a
    #: reset, while HTTPS browsing through the same proxy works —
    #: a port-80-only check marked a working proxy dead and left
    #: exit geo unresolved. On ruleset/reset failures (never auth
    #: failures) the check retries over TLS to port 443 through
    #: the same tunnel; exit IP still comes from the target's
    #: reply, so the real IP is never exposed.
    _TLS_CHECK_TARGETS = (("api.ipify.org", 443),
                          ("icanhazip.com", 443),
                          ("checkip.amazonaws.com", 443),
                          ("httpbin.org", 443),
                          ("ipinfo.io", 443))
    #: Last-resort neutral HTTPS probe (Dec 16): Decodo/IPRoyal
    #: refuse CONNECT to IP-echo sites on 443 too (0x02 ruleset),
    #: so every echo target can fail for a proxy that browses
    #: fine. A CONNECT+TLS+HTTP round trip to a neutral site
    #: proves the tunnel; exit IP stays None and geo callers
    #: (which require exit_ip) remain unverified.
    _NEUTRAL_PROBE = ("example.com", 443)

    def check_endpoint(self, host: str, port: int, ptype: str = "http",
                       timeout: int = 10, auth: str = "",
                       check_host: str = None,
                       check_port: int = None) -> dict:
        """Health-check an arbitrary proxy endpoint (not in the store).

        ``timeout`` is a TOTAL monotonic budget for the primary
        attempt incl. check-target fallback (lane5 MED-6: per-recv
        timeouts let a slow-drip target hold a check for 15x the
        stated timeout). The HTTPS-443 leg, neutral probe and
        credential-free type auto-detect share ONE further equal
        budget under a hard cap: the whole check, TCP probe
        included, never exceeds ~2x ``timeout`` (the legs used to
        stack to 3-4x).
        Chunked replies are decoded. Type handling is exact (M9);
        auto-detect runs ONLY credential-free and https is never
        downgraded. Password-only auth is refused (MED-10).

        Returns {"ok", "latency_ms", "exit_ip", "error", "note",
        "detected_type", "http_status", "transparent_xff"}.
        ``ok`` with ``exit_ip=None`` and a ``note`` means the
        neutral HTTPS probe proved the tunnel but no echo target
        yielded an exit IP — geo is NOT verified in that case.
        Never raises.
        """
        import time
        import socket
        import json as _json
        import base64
        ptype = str(ptype or "http").strip().lower()
        fail = {"ok": False, "latency_ms": None, "exit_ip": None,
                "detected_type": None, "http_status": None,
                "transparent_xff": False, "note": None}
        if ptype not in _PROXY_TYPES:
            return {**fail, "error": "unknown proxy type %r "
                    "(expected one of %s)" % (ptype, sorted(_PROXY_TYPES))}
        if isinstance(port, bool) or not isinstance(port, int) \
                or not 1 <= port <= 65535:
            return {**fail, "error": "port must be an integer in 1..65535"}
        try:
            host = validate_proxy_host(host)
        except ValueError as exc:
            return {**fail, "error": str(exc)}
        if auth and auth.startswith(":"):
            return {**fail, "error": "proxy has a password but no "
                    "username; refusing to probe unauthenticated"}
        try:
            budget = max(0.2, float(timeout))
        except (TypeError, ValueError):
            budget = 10.0
        targets = ([(check_host, int(check_port or 80))]
                   if check_host else list(self._CHECK_TARGETS))
        # Hard total cap: primary budget + ONE shared extra budget
        # for TLS/neutral/auto-detect legs (see docstring).
        hard_deadline = time.monotonic() + 2 * budget

        def _remaining(deadline):
            return deadline - time.monotonic()

        def _tcp_ok():
            left = _remaining(hard_deadline)
            if left <= 0.05:
                return False
            try:
                with socket.create_connection(
                        (host, port),
                        timeout=min(2.0, budget, left)):
                    return True
            except Exception:
                return False

        def _status_of(head):
            try:
                return int(head.split(b" ", 2)[1])
            except Exception:
                return None

        def _exit_ip_of(body):
            """(exit_ip, transparent_xff). Last origin entry wins
            (MED-8); a multi-entry origin means XFF was appended."""
            import ipaddress
            try:
                data = _json.loads(body.decode())
                raw = str(data.get("origin") or data.get("ip") or "")
                entries = [e.strip() for e in raw.split(",")
                           if e.strip()]
                if not entries:
                    return None, False
                return (str(ipaddress.ip_address(entries[-1])),
                        len(entries) > 1)
            except Exception:
                text = body.decode("latin1", "replace").strip()
                try:
                    return str(ipaddress.ip_address(
                        text.split()[0])), False
                except Exception:
                    return None, False

        def _verdict(head, body, neutral=False):
            status_code = _status_of(head)
            if neutral:
                # Neutral probe: any real HTTP reply over the
                # TLS tunnel proves CONNECT+TLS+HTTP flowed;
                # no exit IP is expected or claimed.
                if status_code is None or not 200 <= status_code < 400:
                    status = head.split(b"\r\n", 1)[0].decode(
                        "latin1", "replace")[:60]
                    return None, "proxy replied %s" % (
                        status or "no status"), False
                return None, None, False
            if status_code is None or not 200 <= status_code < 300:
                status = head.split(b"\r\n", 1)[0].decode(
                    "latin1", "replace")[:60]
                return None, "proxy replied %s" % (status or "no status"), False
            exit_ip, transparent = _exit_ip_of(body)
            if not exit_ip:
                return None, "unparseable proxy reply (no exit IP)", False
            return exit_ip, None, transparent

        def _path_for(target_host):
            # Echo targets: ipify JSON, httpbin/ipinfo /ip,
            # icanhazip/checkip plain IP at /. _exit_ip_of
            # parses JSON {"ip": ...} and plain-IP bodies.
            if "ipify" in target_host:
                return "/?format=json"
            if target_host in ("icanhazip.com",
                               "checkip.amazonaws.com"):
                return "/"
            return "/ip"

        def _try_http(target_host, target_port, deadline, use_tls=False,
                      target_tls=False, neutral=False):
            left = _remaining(deadline)
            if left <= 0:
                raise TimeoutError("check deadline exceeded")
            s = socket.create_connection((host, port), timeout=left)
            try:
                s.settimeout(max(0.05, _remaining(deadline)))
                if use_tls:
                    import ssl as _ssl
                    context = _ssl.create_default_context()
                    s = context.wrap_socket(s, server_hostname=host)
                auth_header = []
                if auth:
                    token = base64.b64encode(auth.encode()).decode()
                    auth_header.append(
                        f"Proxy-Authorization: Basic {token}")
                if target_tls:
                    # CONNECT tunnel, then TLS to the check target
                    # itself (port-443 fallback, see _TLS_CHECK_TARGETS).
                    authority = f"{target_host}:{target_port}"
                    lines = [f"CONNECT {authority} HTTP/1.1",
                             f"Host: {authority}"] + auth_header
                    s.sendall(("\r\n".join(lines)
                               + "\r\n\r\n").encode())
                    raw = b""
                    while b"\r\n\r\n" not in raw:
                        s.settimeout(max(0.05, _remaining(deadline)))
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        raw += chunk
                        if len(raw) > 65536:
                            break
                    head, _, leftover = raw.partition(b"\r\n\r\n")
                    code = _status_of(head)
                    if code is None or not 200 <= code < 300:
                        status = head.split(b"\r\n", 1)[0].decode(
                            "latin1", "replace")[:60]
                        return (None, "proxy replied %s"
                                % (status or "no status"), head, False)
                    if leftover:
                        return (None, "unparseable proxy reply "
                                "(bytes before TLS)", head, False)
                    import ssl as _ssl
                    context = _ssl.create_default_context()
                    s = context.wrap_socket(
                        s, server_hostname=target_host)
                    s.settimeout(max(0.05, _remaining(deadline)))
                    headers = [
                        "GET %s HTTP/1.0" % (
                            "/" if neutral
                            else _path_for(target_host)),
                        f"Host: {target_host}",
                        "User-Agent: Mozilla/5.0",
                        "Connection: close",
                    ]
                else:
                    headers = [
                        f"GET http://{target_host}:{target_port}/ip "
                        "HTTP/1.0",
                        f"Host: {target_host}",
                        "User-Agent: Mozilla/5.0",
                        "Connection: close",
                    ] + auth_header
                s.sendall(("\r\n".join(headers) + "\r\n\r\n").encode())
                head, body = self._read_http_body(
                    s, budget, deadline=deadline)
            finally:
                try:
                    s.close()
                except Exception:
                    pass
            exit_ip, err, transparent = _verdict(
                head, body, neutral=neutral)
            return exit_ip, err, head, transparent

        def _try_socks(stype, target_host, target_port, deadline,
                       target_tls=False, neutral=False):
            try:
                import socks as _socks
            except ImportError:
                return None, "PySocks not installed", b"", False
            user, pwd = (auth.split(":", 1) + [""])[:2] if auth else ("", "")
            s = _socks.socksocket()
            try:
                s.set_proxy(
                    _socks.SOCKS5 if stype == "socks5" else _socks.SOCKS4,
                    host, port, username=user or None,
                    password=pwd or None)
                s.settimeout(max(0.05, _remaining(deadline)))
                s.connect((target_host, target_port))
                if target_tls:
                    # TLS to the check target through the SOCKS
                    # tunnel (port-443 fallback): the target sees
                    # only the proxy exit, never the real IP.
                    import ssl as _ssl
                    context = _ssl.create_default_context()
                    s = context.wrap_socket(
                        s, server_hostname=target_host)
                    s.settimeout(max(0.05, _remaining(deadline)))
                s.sendall(b"GET " + (b"/" if neutral else
                          _path_for(target_host).encode())
                          + b" HTTP/1.0\r\nHost: "
                          + target_host.encode()
                          + b"\r\nUser-Agent: Mozilla/5.0\r\n"
                          b"Connection: close\r\n\r\n")
                head, body = self._read_http_body(
                    s, budget, deadline=deadline)
            finally:
                try:
                    s.close()
                except Exception:
                    pass
            exit_ip, err, transparent = _verdict(
                head, body, neutral=neutral)
            return exit_ip, err, head, transparent

        def _try(t, target_host, target_port, deadline,
                 target_tls=False, neutral=False):
            if t in ("socks5", "socks4"):
                return _try_socks(t, target_host, target_port, deadline,
                                  target_tls=target_tls,
                                  neutral=neutral)
            return _try_http(target_host, target_port, deadline,
                             use_tls=(t == "https"),
                             target_tls=target_tls, neutral=neutral)

        def _attempt(t, deadline, extend_for_tls=True):
            """(exit_ip, error, head, elapsed_ms, transparent, note).

            Legs: plain port-80 echo -> HTTPS-443 echo targets ->
            neutral HTTPS probe. Auth/407 fails fast at any leg;
            pinned check_host keeps its exact single target.
            """
            last = (None, "check failed", b"", None, False, None)
            # queue items: (host, port, mode) mode plain|tls|neutral
            queue = [(h, p, "plain") for h, p in targets]
            tls_tried = False
            neutral_tried = False
            plain_err = None    # first port-80 leg failure
            tls_err = None      # last HTTPS-443 echo failure
            neutral_err = None  # neutral probe failure
            plain_tls_worthy = False  # a plain failure TLS may fix

            def _combined():
                # Distinguish the legs in the final error: an
                # identical ruleset text for every leg left no
                # way to tell what actually ran (Husnain, Dec 16,
                # after 04b4d99). Check-target errors only — no
                # credentials involved.
                if not tls_tried or plain_err is None:
                    return last
                detail = (str(tls_err) if tls_err is not None
                          else "check deadline exceeded")
                msg = ("%s (HTTPS-443 fallback also failed: %s"
                       % (plain_err, detail))
                if neutral_tried:
                    msg += ("; neutral HTTPS probe also failed: %s"
                            % (neutral_err
                               if neutral_err is not None
                               else "check deadline exceeded"))
                msg += ")"
                return (None, msg, last[2], last[3], last[4], None)

            def _extend():
                # One extra equal budget for the fallback legs,
                # shared and hard-capped at 2x timeout total —
                # TLS and neutral must not each add a budget.
                nonlocal deadline
                if extend_for_tls:
                    deadline = min(
                        hard_deadline,
                        max(deadline, time.monotonic() + budget))

            def _queue_tls():
                nonlocal tls_tried
                tls_tried = True
                _extend()
                return [(h, p, "tls")
                        for h, p in self._TLS_CHECK_TARGETS]

            def _queue_neutral():
                nonlocal neutral_tried
                neutral_tried = True
                _extend()
                h, p = self._NEUTRAL_PROBE
                return [(h, p, "neutral")]

            while queue:
                target_host, target_port, mode = queue.pop(0)
                if _remaining(deadline) <= 0:
                    break
                started = time.monotonic()
                try:
                    exit_ip, err, head, transparent = _try(
                        t, target_host, target_port, deadline,
                        target_tls=(mode != "plain"),
                        neutral=(mode == "neutral"))
                except Exception as exc:
                    exit_ip, err, head, transparent = \
                        None, exc, b"", False
                elapsed = int((time.monotonic() - started) * 1000)
                if err is None:
                    if mode == "neutral":
                        # Tunnel proven, exit IP unknown: ok for
                        # health, NOT geo-verified (callers that
                        # need geo require exit_ip themselves).
                        return (None, None, head, elapsed, False,
                                "HTTPS tunnel OK via neutral probe "
                                "(%s:%d); exit IP unavailable — "
                                "provider blocks IP-echo sites, "
                                "geo unverified"
                                % (target_host, target_port))
                    return (exit_ip, None, head, elapsed,
                            transparent, None)
                last = (None, err, head, elapsed, transparent, None)
                if mode == "tls":
                    tls_err = err
                elif mode == "neutral":
                    neutral_err = err
                elif plain_err is None:
                    plain_err = err
                status_code = _status_of(head) if head else None
                err_text = str(err).lower()
                # Genuine auth failure: fail fast, no fallback
                # (retrying other legs cannot fix credentials).
                if status_code == 407 or "auth" in err_text:
                    break
                # MED-7: 403/429 from the TARGET (Cloudflare
                # blocking the exit) fall back like 5xx; only 407
                # is proxy-auth and stops here.
                target_side = status_code is not None and (
                    status_code >= 500 or status_code in (403, 429)
                    or 200 <= status_code < 300)
                # Provider ruleset/reset refusal (Decodo + IPRoyal
                # 0x02, Dec 16): plain HTTP and IP-echo sites are
                # refused while normal HTTPS browsing works.
                # SOCKS 0x05 (general failure / connection refused
                # BY THE PROXY for that target) is the same class:
                # the port-80 target is refused, 443 may tunnel.
                port_blocked = any(marker in err_text for marker in (
                    "not allowed by ruleset", "0x02", "0x05",
                    "forcibly closed", "10054",
                    "connection reset", "reset by peer"))
                if mode == "plain":
                    if target_side or port_blocked:
                        plain_tls_worthy = True
                    if target_side and queue:
                        continue  # next port-80 echo target
                    if plain_tls_worthy and not tls_tried \
                            and not check_host:
                        # Port-80 echo exhausted/refused (403,
                        # 429, 502/5xx, unparseable 2xx, ruleset
                        # or SOCKS 0x05): an HTTP proxy ruleset
                        # refusing plain HTTP looks exactly like
                        # this, while CONNECT+TLS may work. Auth
                        # (407) already failed fast above; a
                        # pinned check_host stays single-target.
                        queue = _queue_tls()
                        continue
                    break
                if mode == "tls":
                    if queue:
                        # One echo target failing (ruleset, reset,
                        # 403, TLS, unparseable) must not abandon
                        # the remaining echo targets.
                        continue
                    if not neutral_tried and not check_host:
                        # Every echo target failed non-auth: prove
                        # or disprove the tunnel itself neutrally.
                        queue = _queue_neutral()
                        continue
                    break
                break  # neutral leg failed; nothing left to try
            return _combined()

        def _finish(exit_ip, err, detected=None, head=b"",
                    elapsed=None, transparent=False, note=None):
            d = {"detected_type": detected,
                 "http_status": _status_of(head) if head else None,
                 "transparent_xff": bool(transparent),
                 "note": note}
            if err is None:
                # exit_ip may be None (neutral probe): ok means
                # tunnel proven, geo explicitly unverified.
                return {"ok": True, "latency_ms": elapsed,
                        "exit_ip": exit_ip, "error": None, **d}
            if _tcp_ok():
                return {"ok": False, "latency_ms": elapsed,
                        "exit_ip": None,
                        # 240, not 120: the combined port-80 +
                        # HTTPS-443-fallback error must not lose
                        # its distinguishing suffix to truncation.
                        "error": "TCP ok, HTTP failed: %s"
                                 % str(err)[:320], **d}
            return {"ok": False, "latency_ms": None, "exit_ip": None,
                    "error": str(err)[:200], **d}

        deadline = time.monotonic() + budget
        exit_ip, err, head, elapsed, transparent, note = _attempt(
            ptype, deadline)
        if err is None:
            return _finish(exit_ip, None, head=head, elapsed=elapsed,
                           transparent=transparent, note=note)
        primary = (err, head, elapsed)
        if not auth and ptype != "https" and _tcp_ok():
            # Auto-detect shares the ONE extra budget (hard cap)
            # across all alts; it does not add a third/fourth.
            alt_deadline = min(hard_deadline,
                               time.monotonic() + budget)
            for alt in ("http", "https", "socks5", "socks4"):
                if alt == ptype or _remaining(alt_deadline) <= 0:
                    continue
                (exit2, err2, head2, elapsed2, transp2,
                 note2) = _attempt(alt, alt_deadline,
                                   extend_for_tls=False)
                if err2 is None:
                    return _finish(exit2, None, detected=alt,
                                   head=head2, elapsed=elapsed2,
                                   transparent=transp2, note=note2)
        return _finish(None, primary[0], head=primary[1],
                       elapsed=primary[2])

    @staticmethod
    def _read_http_body(s, timeout, deadline=None) -> tuple:
        """Read an HTTP response; return (head, decoded_body).

        Total-deadline bounded (MED-6): every recv gets only the
        time left, so slow-drip cannot stretch the check. Chunked
        framing is DECODED (it used to return raw chunk-framed
        bytes, marking working proxies unparseable/dead).
        """
        import socket as _socket
        import time as _time
        if deadline is None:
            deadline = _time.monotonic() + max(0.2, float(timeout))

        def _recv():
            left = deadline - _time.monotonic()
            if left <= 0:
                raise TimeoutError("check deadline exceeded")
            s.settimeout(left)
            return s.recv(4096)

        raw = b""
        while b"\r\n\r\n" not in raw:
            chunk = _recv()
            if not chunk:
                break
            raw += chunk
            if len(raw) > 65536:
                break
        head, _, body = raw.partition(b"\r\n\r\n")
        clen, chunked = None, False
        for line in head.split(b"\r\n")[1:]:
            ln = line.lower()
            if ln.startswith(b"content-length:"):
                try:
                    clen = int(line.split(b":", 1)[1].strip())
                except ValueError:
                    pass
            elif ln.startswith(b"transfer-encoding:") and b"chunked" in ln:
                chunked = True
        if chunked:
            out = b""
            buf = body
            while True:
                while b"\r\n" not in buf:
                    chunk = _recv()
                    if not chunk:
                        return head, out
                    buf += chunk
                line, _, buf = buf.partition(b"\r\n")
                try:
                    size = int(line.strip().split(b";")[0] or b"0", 16)
                except ValueError:
                    return head, out
                if size == 0:
                    return head, out
                while len(buf) < size + 2:
                    chunk = _recv()
                    if not chunk:
                        return head, out + buf[:size]
                    buf += chunk
                    if len(out) + len(buf) > 65536:
                        return head, out
                out += buf[:size]
                buf = buf[size + 2:]
        if isinstance(clen, int):
            while len(body) < clen:
                chunk = _recv()
                if not chunk:
                    break
                body += chunk
            return head, body[:clen]
        # No framing: drain to EOF within the deadline.
        try:
            while len(body) <= 65536:
                chunk = _recv()
                if not chunk:
                    break
                body += chunk
        except (_socket.timeout, TimeoutError):
            pass
        return head, body

    def test_with_latency(self, name) -> dict:
        """Test a proxy with real HTTP request through it.

        Verifies: TCP connect, auth, protocol, and exit IP.
        Returns:
            ``{"ok": bool, "latency_ms": int|None, "exit_ip": str|None,
               "error": str|None}``. Never raises.
        """
        try:
            proxy = self.get(name)
        except KeyError:
            return {"ok": False, "latency_ms": None, "exit_ip": None,
                    "error": "no proxy named '%s'" % name}
        if proxy.get("_password_unreadable"):
            # Fail closed: never probe (or launch) with a guessed /
            # empty password in place of an undecryptable one (H7).
            return {"ok": False, "latency_ms": None, "exit_ip": None,
                    "error": "stored proxy password cannot be "
                             "decrypted (master key changed?); "
                             "re-enter the proxy credentials",
                    "detected_type": None, "http_status": None}

        host = proxy.get("host", "")
        port = proxy.get("port", 0)
        username = proxy.get("username", "")
        password = proxy.get("password", "")
        ptype = (proxy.get("type") or "http").lower()

        # Delegate to check_endpoint — the single correct implementation
        # (PySocks for SOCKS4/5, urllib for HTTP). The old inline urllib
        # code here could never speak SOCKS, so every SOCKS proxy showed
        # "TCP ok, HTTP failed" in the Proxies section.
        # M1: password may be None (username-only proxy) — the old
        # f-string sent the literal password "None".
        from src.proxy.relay import proxy_auth_string
        try:
            auth = proxy_auth_string(proxy)
        except ValueError as exc:
            return {"ok": False, "latency_ms": None, "exit_ip": None,
                    "error": str(exc), "detected_type": None,
                    "http_status": None}
        result = self.check_endpoint(host, port, ptype, timeout=10,
                                     auth=auth)
        # Self-heal a wrong stored type: if the endpoint only worked as a
        # different protocol (check_endpoint auto-detects), save that type
        # so the browser — which uses the stored type — can actually
        # browse through it. Without this the test said "works as SOCKS5"
        # while every launch kept failing as HTTP.
        detected = (result.get("detected_type") or "").lower()
        if result.get("ok") and detected and detected != ptype:
            try:
                self.update(name, ptype=detected)
                result["type_updated"] = detected
            except Exception:
                pass
        # Phase 3 / B5: sticky health is fed by real proxy probes
        # (this one), never by browser-launch success.
        try:
            self.sticky_pool.record_result(
                name, bool(result.get("ok")),
                http_status=result.get("http_status"),
                latency_ms=result.get("latency_ms"))
        except Exception:
            pass
        return result

    def update(self, name, **fields) -> dict:
        """Update a proxy's fields (host, port, username, password, ptype).

        Raises:
            KeyError: If no proxy with ``name`` exists.
            ValueError: On invalid port or ptype.
        """
        name = self._normalize_name(name)
        allowed = {"host", "port", "username", "password", "ptype"}
        updates = {k: v for k, v in fields.items() if k in allowed}
        if "host" in updates:
            updates["host"] = validate_proxy_host(updates["host"])
        if "port" in updates:
            port = updates["port"]
            if isinstance(port, bool) or not isinstance(port, int) \
                    or not 1 <= port <= 65535:
                raise ValueError(
                    f"port must be an integer in 1..65535, got {port!r}")
        if "ptype" in updates and updates["ptype"] not in _PROXY_TYPES:
            raise ValueError(
                f"ptype must be one of {sorted(_PROXY_TYPES)}, "
                f"got {updates['ptype']!r}")
        current = self.get(name) if updates else None
        if any(k in updates for k in ("username", "password", "ptype")):
            # Validate the merged credential shape (#6/#15) before
            # anything is encrypted/stored.
            from src.proxy.relay import validate_proxy_credentials
            validate_proxy_credentials({
                "type": updates.get("ptype", current.get("type")),
                "username": updates.get("username",
                                        current.get("username")),
                "password": updates.get("password",
                                        current.get("password")),
            })
        if not updates:
            return self.get(name)
        # Lane5 MED-12: health/verdict state is name-keyed; an
        # endpoint/credential change must not inherit the old
        # exit's health or verdict country. Pins stay (the operator
        # edited the pinned proxy deliberately).
        merged = {
            "host": updates.get("host", current.get("host")),
            "port": updates.get("port", current.get("port")),
            "ptype": updates.get("ptype", current.get("type")),
            "username": updates.get("username",
                                    current.get("username")),
            "password": updates.get("password",
                                    current.get("password")),
        }
        identity_changed = (
            merged["host"] != current.get("host")
            or merged["port"] != current.get("port")
            or merged["ptype"] != current.get("type")
            or (merged["username"] or None)
            != (current.get("username") or None)
            or (merged["password"] or None)
            != (current.get("password") or None))
        if "password" in updates:
            # Plaintext contract (H7): always encrypt, even when the
            # new password itself starts with "enc:".
            updates["password"] = self._encrypt_password(
                updates["password"])
        if "username" in updates:
            updates["username"] = self._encrypt_username(
                updates["username"])
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                f"UPDATE proxies SET {set_clause} WHERE name = ?",
                (*updates.values(), name),
            )
            if cur.rowcount == 0:
                raise KeyError(f"no proxy named '{name}'")
            if identity_changed:
                self._purge_proxy_state(conn, name,
                                        include_pins=False)
            conn.commit()
        return self.get(name)

    # -- Worker D: sticky proxy pool (additive) -----------------------
    @property
    def sticky_pool(self):
        """Sticky proxy pool bound to this manager's database.

        One pinned proxy per profile until it dies, with health
        tracking, exponential-backoff benching, and ban-code detection.
        See :mod:`src.proxy.sticky`. The pool is created on demand;
        nothing about the store changes by accessing this property.
        """
        from src.proxy.sticky import StickyPool
        return StickyPool(db_path=self._db_path, manager=self)

    # -- Worker B: proxy geo-sync (additive) --------------------------
    def assign_and_sync(self, profile_name, proxy_name,
                        profile_manager=None, running_fn=None):
        """Assign a proxy to a profile and geo-sync the profile's persona.

        Lazily imports :class:`ProfileManager` to avoid import cycles.

        Steps:
            1. Fetch the proxy dict via :meth:`get`.
            2. Attach it to the profile via ``pm.update(profile_name,
               proxy=proxy)``.
            3. Run :meth:`GeoSync.sync_persona_to_ip` on the updated persona.
            4. Persist any geo changes (timezone/locale/geolocation).

        Args:
            profile_name: name of an existing profile.
            proxy_name: name of an existing proxy.

        Returns:
            ``{'profile', 'proxy', 'persona', 'note'}`` where ``persona``
            is the synced persona dict and ``note`` is the geo-sync status
            string from :meth:`GeoSync.sync_persona_to_ip`.

        Raises:
            KeyError: If no proxy named ``proxy_name`` or no profile named
                ``profile_name`` exists. These are caller errors, so they
                propagate (unlike best-effort network failures).
        """
        from src.profiles.manager import ProfileManager
        from src.proxy.geosync import GeoSync

        proxy = self.get(proxy_name)  # KeyError on unknown proxy
        if proxy.get("_password_unreadable"):
            raise ValueError(
                "stored proxy password cannot be decrypted; "
                "re-enter the proxy credentials before assigning")
        if running_fn is not None and running_fn(profile_name):
            # M8: never re-proxy a running profile under its browser.
            raise RuntimeError(
                "profile '%s' is running; stop it before assigning "
                "a proxy" % profile_name)
        pm = profile_manager or ProfileManager()
        persona = pm.update(profile_name, proxy=proxy)  # KeyError unknown profile
        # Phase 3 / B5: assigning pins the proxy for sticky launches.
        pinned = True
        try:
            self.sticky_pool.pin(profile_name, proxy_name)
        except Exception:
            pinned = False
        synced, note = GeoSync.sync_persona_to_ip(persona)
        # Phase 3 / B7: persist geo only when the proxy EXIT was
        # verified; an unverified sync leaves the persona untouched
        # (it used to persist the machine's country).
        if note.startswith("synced to"):
            # M8: persist only fields geo-sync actually produced —
            # a country outside the suggest tables used to persist
            # timezone=None/locale=None, wiping the persona.
            geo_updates = {
                k: synced.get(k)
                for k in ("timezone", "locale", "geolocation")
                if synced.get(k) is not None}
            if geo_updates:
                pm.update(profile_name, **geo_updates)
        else:
            synced = persona
        return {
            "profile": profile_name,
            "proxy": proxy_name,
            "persona": synced,
            "note": note,
            "pinned": pinned,
        }

    def fetch_warmup_proxies(self, limit: int = 20, types=None,
                             countries=None,
                             anonymity: str = "", google_only: bool = False,
                             no_datacenter: bool = False,
                             max_latency: int = 0) -> list:
        """Fetch verified free proxies for the warm-up / testing tier.

        STANDING RULE (project policy): free proxies are NEVER used for
        real Gmail sessions or any profile holding a real login. This
        feed is for warm-up runs, connection-shape testing, and
        throwaway browsing only.

        This method only RETURNS data — it never assigns a proxy to any
        profile and never writes to the proxy store. The caller decides
        what to do with the result (print it, log it, run a warm-up
        scenario through it).

        Source: proxy-scraper (MIT, maximilianfeix/proxy-scraper) —
        prefers the ``proxyscraper.live_proxies()`` Python API (the
        hourly verified list); if the library's own HTTP client cannot
        reach the network, falls back to downloading the same published
        feed with stdlib ``urllib`` (which honors ``https_proxy`` env).

        Args:
            limit: Maximum number of proxies to return (0 = no limit).
                Must be non-negative.
            types: e.g. ["http", "socks5"]. None = all.
            countries: e.g. ["US", "DE"]. None = all.
            anonymity: "elite" | "anonymous" | "transparent" | "" (any).
            google_only: only proxies verified to reach google.com.
            no_datacenter: exclude datacenter exits.
            max_latency: max ms (0 = no cap).

        Returns:
            List of dicts, best first::

                {'host': str, 'port': int, 'type': 'http'|'socks5'|'socks4',
                 'country': str, 'latency_ms': int, 'anonymity': str,
                 'https_capable': bool|None, 'google_ok': bool|None}

        Raises:
            ValueError: If ``limit`` is negative.
            ImportError: If ``proxy-scraper-cli`` is not installed
                (``pip install proxy-scraper-cli``).
            ConnectionError: If neither the library API nor the feed
                fallback could reach the network.
        """
        if isinstance(limit, bool) or not isinstance(limit, int) \
                or limit < 0:
            raise ValueError(f"limit must be a non-negative int, got {limit!r}")
        filters = {"types": types, "countries": countries,
                   "anonymity": anonymity, "google_only": google_only,
                   "no_datacenter": no_datacenter, "max_latency": max_latency}
        rows = self._warmup_live_rows(limit=limit, filters=filters)
        return [self._warmup_row_to_dict(r) for r in rows]

    def warmup_feed_stats(self) -> dict:
        """Totals for the hourly feed (Scraper page header)."""
        import json
        import urllib.request
        from collections import Counter
        try:
            req = urllib.request.Request(
                _WARMUP_FEED_URL, headers={"User-Agent": "antidetect-browser/1.0"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            raise ConnectionError(f"feed unreachable: {exc}")
        google_n = sum(1 for x in payload if (x.get("sites") or {}).get("google"))
        countries = sorted({x.get("country") for x in payload if x.get("country")})
        return {"total": len(payload),
                "types": dict(Counter(x.get("ptype") for x in payload)),
                "anonymity": dict(Counter(x.get("anonymity") for x in payload)),
                "google_verified": google_n, "countries": countries}

    # -- warm-up feed internals -----------------------------------------
    @staticmethod
    def _warmup_row_to_dict(row: dict) -> dict:
        """Normalize one feed row to the warm-up proxy dict format.

        ``row`` is ``{'ptype', 'proxy' ('host:port'), 'country',
        'latency', 'https', 'anonymity'}``.
        """
        host, _, port_str = str(row.get("proxy", "")).rpartition(":")
        if not host or not port_str.isdigit():
            raise ValueError(f"bad proxy entry: {row.get('proxy')!r}")
        ptype = str(row.get("ptype", "http")).lower()
        if ptype not in _PROXY_TYPES:
            ptype = "http"
        return {
            "host": host,
            "port": int(port_str),
            "type": ptype,
            "country": str(row.get("country") or ""),
            "latency_ms": int(row.get("latency") or 0),
            "anonymity": str(row.get("anonymity") or ""),
            "https_capable": row.get("https"),
            "google_ok": row.get("google_ok"),
            # LOW-16 honesty: feed rows are NOT transparency-checked
            # by us (no direct-IP/XFF comparison) before display.
            "transparency_checked": False,
        }

    @staticmethod
    def _warmup_match(row: dict, filters: dict) -> bool:
        """Manual filter for the urllib fallback path."""
        f = filters or {}
        types = f.get("types")
        if types and str(row.get("ptype", "")).lower() not in types:
            return False
        countries = f.get("countries")
        if countries:
            want = {str(c).upper() for c in countries}
            if str(row.get("country", "")).upper() not in want:
                return False
        anon = (f.get("anonymity") or "").lower()
        if anon and str(row.get("anonymity", "")).lower() != anon:
            return False
        if not anon and str(row.get("anonymity", "")).lower() \
                == "transparent":
            # Safe default (LOW-16): transparent proxies leak the
            # real IP via XFF; only an explicit anonymity filter
            # may surface them.
            return False
        if f.get("google_only") and not (row.get("sites") or {}).get("google"):
            return False
        if f.get("no_datacenter") and row.get("datacenter"):
            return False
        ml = f.get("max_latency") or 0
        try:
            if ml and int(row.get("latency") or 0) > ml:
                return False
        except (TypeError, ValueError):
            pass
        return True

    def _warmup_live_rows(self, limit: int, filters=None) -> list:
        """Return normalized feed rows via the proxy-scraper API.

        Tries ``proxyscraper.live_proxies()`` first; on network failure
        falls back to the same published hourly feed over stdlib
        ``urllib``. Raises ImportError / ConnectionError as documented.
        """
        filters = filters or {}

        # Fast path first: the same hourly feed over stdlib urllib with a
        # hard 30s timeout. This supports all filters via _warmup_match
        # and never hangs the dashboard on slow networks.
        try:
            return self._warmup_fallback_rows(limit, filters)
        except ConnectionError:
            pass  # fall through to the library path below

        # Slow path: the proxy-scraper library's own HTTP client, run in a
        # worker thread so a stall can never hang the dashboard.
        import concurrent.futures
        try:
            from proxyscraper import live_proxies
        except ImportError as exc:
            raise ImportError(
                "proxy-scraper-cli is not installed; "
                "run: pip install proxy-scraper-cli"
            ) from exc

        kwargs: dict = {}
        if filters.get("types"):
            kwargs["types"] = filters["types"]
        if filters.get("countries"):
            kwargs["countries"] = [c.upper() for c in filters["countries"]]
        if filters.get("anonymity"):
            kwargs["anonymity"] = filters["anonymity"]
        if filters.get("google_only"):
            kwargs["works_on"] = ["google"]
        if filters.get("no_datacenter"):
            kwargs["no_datacenter"] = True
        if filters.get("max_latency"):
            kwargs["max_latency"] = filters["max_latency"]
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
            fut = ex.submit(live_proxies, limit or 0, **kwargs)
            try:
                proxies = fut.result(timeout=45)
            except concurrent.futures.TimeoutError:
                raise ConnectionError(
                    "proxy-scraper library timed out after 45s; "
                    "check your network and retry")
        if not proxies:
            raise ConnectionError("no proxies returned by the feed")
        return [
            {
                "ptype": p.ptype,
                "proxy": p.proxy,
                "country": p.country,
                "latency": p.latency,
                "https": p.https,
                "anonymity": p.anonymity,
                "google_ok": (getattr(p, "sites", None) or {}).get("google")
                             if hasattr(p, "sites") else None,
            }
            for p in proxies
        ]

    def _warmup_fallback_rows(self, limit: int, filters: dict) -> list:
        """Same hourly verified feed, fetched with urllib (30s timeout).

        Honors the ``https_proxy``/``HTTPS_PROXY`` environment and applies
        all filters manually via ``_warmup_match``.
        """
        import json
        import urllib.request

        try:
            req = urllib.request.Request(
                _WARMUP_FEED_URL, headers={"User-Agent": "antidetect-browser/1.0"}
            )
            with urllib.request.urlopen(req, timeout=30) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            raise ConnectionError(
                "warm-up proxy feed unreachable: "
                f"{exc}"
            ) from exc

        rows = []
        for row in payload:
            if not self._warmup_match(row, filters):
                continue
            try:
                d = self._warmup_row_to_dict(
                    {
                        "ptype": row.get("ptype"),
                        "proxy": row.get("proxy"),
                        "country": row.get("country"),
                        "latency": row.get("latency"),
                        "https": row.get("https"),
                        "anonymity": row.get("anonymity"),
                        "google_ok": (row.get("sites") or {}).get("google"),
                    }
                )
            except ValueError:
                continue  # skip malformed rows
            rows.append(d)
            if limit and len(rows) >= limit:
                break
        # Feed is published fastest-first; keep that order.
        return [
            {
                "ptype": d["type"],
                "proxy": f"{d['host']}:{d['port']}",
                "country": d["country"],
                "latency": d["latency_ms"],
                "https": d["https_capable"],
                "anonymity": d["anonymity"],
                "google_ok": d["google_ok"],
                "transparency_checked": False,
            }
            for d in rows
        ]
