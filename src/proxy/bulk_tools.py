"""Bulk proxy tools: preview -> apply, spare pool, persisted verdicts.

Pattern port (round-2 audit): AliasMode's bulk proxy tools (Apache-2.0,
pattern reimplemented in Python — no code copied) and CloutFox's
bulk-create proxy-pool assignment rule (MIT): in *order* mode fewer
proxies than profiles is refused outright, so accounts never share an
exit IP by accident.

What lives here
---------------
- **Persisted check verdicts** (``proxy_check_verdicts`` in proxies.db),
  keyed by a hashed proxy identity. A check runs up to 3 attempts
  through the real endpoint probe and classifies the proxy
  ``working`` / ``unstable`` / ``failed`` / ``unavailable`` with a
  reason (``auth`` / ``timeout`` / ``dns`` / ``unreachable`` /
  ``proxy_bypassed`` / ``rotating_exit``). ``proxy_bypassed`` means the
  exit IP seen through the "proxy" equals the direct IP — traffic is
  not actually going through it.
- **Saved-spare pool** (``spare_proxies``): unused proxies kept for
  later assignment, ranked working > unstable/rotating-exit (a
  normal residential shape, M6) > unchecked > unstable. Dead
  (``failed``/``unavailable``) spares are NEVER handed out. A spare is
  auto-pruned when a profile takes it.
- **Preview -> apply**: :meth:`BulkProxyTools.preview` builds a plan
  (nothing is written) and returns a ``preview_id``;
  :meth:`BulkProxyTools.apply` re-validates every row at apply time —
  profile still exists, not running, current proxy unchanged since the
  preview, target not dead, no duplicate target beyond the allowed
  sharing — then writes. Progress is reported per row (callback /
  NDJSON by the GUI layer).

Replacement modes: ``assign_pool`` (hand out pool/pasted proxies),
``rotate`` (every selected profile gets a different proxy than it has),
``replace_dead`` (only profiles whose current proxy verdict is dead —
or that have no proxy — are touched), ``replace_map`` (old proxy
name or ``host:port`` -> new proxy line, CSV-style mapping).

Secrets: spare passwords are Fernet-encrypted at rest like the main
proxy store; every public view here is password-free.
"""

import hashlib
import hmac as _hmac
import os
import random
import secrets as _secrets
import sqlite3
import threading
import time

import src._vendor  # noqa: F401

from src import paths as _paths

VERDICTS = ("working", "unstable", "failed", "unavailable")
DEAD_VERDICTS = ("failed", "unavailable")
MODES = ("assign_pool", "rotate", "replace_dead", "replace_map")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS proxy_check_verdicts (
    identity_hash TEXT PRIMARY KEY,
    proxy_name    TEXT,
    host          TEXT NOT NULL,
    port          INTEGER NOT NULL,
    ptype         TEXT NOT NULL DEFAULT 'http',
    verdict       TEXT NOT NULL,
    reason        TEXT,
    attempts      INTEGER NOT NULL DEFAULT 0,
    successes     INTEGER NOT NULL DEFAULT 0,
    latency_ms    INTEGER,
    exit_ip       TEXT,
    checked_at    REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS spare_proxies (
    identity_hash TEXT PRIMARY KEY,
    name          TEXT,
    host          TEXT NOT NULL,
    port          INTEGER NOT NULL,
    username      TEXT,
    password      TEXT,
    ptype         TEXT NOT NULL DEFAULT 'http',
    added_at      REAL NOT NULL
);
"""

_RANK = {"working": 0, None: 2, "unstable": 3,
         "failed": 4, "unavailable": 4}


def _verdict_rank(verdict_row):
    """Handout rank for a verdict row (or None = unchecked).

    M6: a proxy that succeeded 3/3 with rotating exit IPs is
    proven-working residential stock — it ranks ABOVE a
    never-checked unknown, not below it.
    """
    if not verdict_row:
        return _RANK[None]
    if verdict_row.get("verdict") == "unstable" \
            and verdict_row.get("reason") in ("rotating_exit",
                                              "exit_unverified"):
        # Tunnel proven (rotating exits, or neutral-probe ok with
        # echo sites blocked): ranks above never-checked.
        return 1
    return _RANK.get(verdict_row.get("verdict"), 2)

#: Phase 3 / B8 verdict freshness: a "working" verdict older than
#: 24h (or a dead verdict older than 1h) is expired — treated as
#: unchecked, never handed out / excluded on stale evidence.
VERDICT_TTL_S = {"working": 24 * 3600, "unstable": 24 * 3600,
                 "failed": 3600, "unavailable": 3600}

#: Preview lifetime + cap (previews hold proxy credentials in memory).
PREVIEW_TTL_S = 15 * 60
MAX_PREVIEWS = 50


def proxy_identity(proxy):
    """Stable identity tuple for a proxy dict (endpoint + credentials).

    Two definitions of the same endpoint with different credentials are
    different proxies (different exit/account); the same definition
    under two names is one proxy.
    """
    if not isinstance(proxy, dict):
        return None
    host = str(proxy.get("host") or "").strip().lower()
    raw_port = proxy.get("port")
    if isinstance(raw_port, bool):
        return None
    try:
        port = int(raw_port or 0)
    except (TypeError, ValueError):
        return None
    if not host or not 1 <= port <= 65535:
        return None
    ptype = str(proxy.get("type") or proxy.get("ptype")
                or "http").strip().lower()
    # H3: https is NOT http. Normalizing them together made an
    # https target silently register/assign as plain http and
    # shared verdicts/spares between the two protocols.
    return (ptype, host, port, proxy.get("username") or "",
            proxy.get("password") or "")


_HMAC_KEY_CACHE = {}


def _identity_hmac_key():
    """Master-key material for identity HMACs (lane5 LOW-16).

    The old unsalted SHA256 over host+user+password was offline
    brute-forceable if proxies.db leaked. HMAC keyed by the master
    key keeps identity stable on this machine and useless off it.
    Cached by key-file path+mtime. None when the key is unreadable
    (broken-key state: passwords are unreadable then anyway).
    """
    try:
        from src import paths as _p
        from src.security.crypto import get_or_create_key
        path = _p.master_key_path()
        stamp = (path, os.path.getmtime(path)
                 if os.path.exists(path) else None)
        if stamp not in _HMAC_KEY_CACHE:
            _HMAC_KEY_CACHE.clear()
            _HMAC_KEY_CACHE[stamp] = get_or_create_key()
        return _HMAC_KEY_CACHE[stamp]
    except Exception:
        return None


def legacy_identity_hash(proxy):
    """Pre-lane5 unsalted hash, for migrating stored rows only."""
    ident = proxy_identity(proxy)
    if ident is None:
        return None
    return hashlib.sha256(
        "\x1f".join(str(p) for p in ident).encode("utf-8")).hexdigest()


def identity_hash(proxy):
    """HMAC-SHA256 of the proxy identity (LOW-16).

    Falls back to the legacy hash only when the master key is
    unavailable, so a broken-key install degrades to the old
    behaviour instead of losing every verdict/spare.
    """
    ident = proxy_identity(proxy)
    if ident is None:
        return None
    key = _identity_hmac_key()
    if not key:
        return legacy_identity_hash(proxy)
    return _hmac.new(
        key, ("antidetect-proxy-identity\x1f"
              + "\x1f".join(str(p) for p in ident)).encode("utf-8"),
        hashlib.sha256).hexdigest()


def public_proxy(proxy):
    """Credential-free view of a proxy dict (LOW-16: username is
    credential material and no longer rides public views)."""
    if not isinstance(proxy, dict):
        return None
    out = {k: proxy.get(k) for k in ("name", "type", "host", "port")
           if proxy.get(k) is not None}
    if out:
        out["has_auth"] = bool(proxy.get("username")
                               or proxy.get("password"))
    return out or None


def _classify_reason(error):
    text = str(error or "").lower()
    # MED-7: only 407 is proxy-auth. A target-side 403/429 (check
    # service blocking the exit) must not bench a working proxy
    # as unavailable/auth.
    if "407" in text or "proxy authentication" in text:
        return "auth"
    if "403" in text or "429" in text:
        return "target_blocked"
    if "timed out" in text or "timeout" in text:
        return "timeout"
    if "getaddrinfo" in text or "name or service" in text \
            or "nodename" in text or "dns" in text:
        return "dns"
    return "unreachable"


def _validate_target(proxy):
    """Return an error string for an unassignable proxy, else None.

    H5: preview used to plan targets apply then exploded on (bad
    credentials, bad port/type/host). Preview and apply share this
    exact validation, so preview == apply by construction.
    """
    if not isinstance(proxy, dict) or proxy_identity(proxy) is None:
        return "invalid proxy (needs host and port in 1..65535)"
    if proxy.get("_password_unreadable"):
        return "stored proxy password cannot be decrypted"
    ptype = str(proxy.get("type") or proxy.get("ptype")
                or "http").strip().lower()
    if ptype not in ("http", "https", "socks5", "socks4"):
        return "unknown proxy type %r" % ptype
    from src.proxy.manager import validate_proxy_host
    try:
        validate_proxy_host(proxy.get("host"))
    except ValueError as exc:
        return str(exc)
    from src.proxy.relay import validate_proxy_credentials
    try:
        validate_proxy_credentials(
            {"type": ptype, "username": proxy.get("username"),
             "password": proxy.get("password")})
    except ValueError as exc:
        return str(exc)
    return None


class BulkProxyTools:
    """Bulk proxy assignment engine bound to the proxy/profile stores.

    Args:
        proxy_manager: :class:`src.proxy.manager.ProxyManager`.
        profile_manager: :class:`src.profiles.manager.ProfileManager`.
        running_fn: ``name -> bool`` live-profile check (GUI registry);
            a running profile is never re-proxied.
        checker: ``proxy_dict -> {ok, latency_ms, exit_ip, error}``
            one-attempt probe (defaults to the manager's real
            ``check_endpoint``); injectable for tests.
        direct_ip_fn: ``() -> str|None`` this machine's direct exit IP,
            for proxy-bypass detection. None disables bypass checks.
        db_path: proxies DB path (defaults to the manager's).
        now_fn: clock injection for tests.
    """

    def __init__(self, proxy_manager, profile_manager, running_fn=None,
                 checker=None, direct_ip_fn=None, db_path=None,
                 now_fn=None):
        self._proxies = proxy_manager
        self._profiles = profile_manager
        self._running = running_fn or (lambda name: False)
        self._checker = checker
        self._direct_ip = direct_ip_fn
        self._db_path = db_path or getattr(proxy_manager, "_db_path",
                                           None) or _paths.proxies_db()
        self._now = now_fn or time.time
        self._lock = threading.Lock()
        self._previews = {}
        os.makedirs(os.path.dirname(os.path.abspath(self._db_path)),
                    exist_ok=True)
        with self._connect() as conn:
            conn.executescript(_SCHEMA)
            conn.commit()

    def _connect(self):
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        return conn

    # -- persisted verdicts --------------------------------------------
    def verdict_for(self, proxy, include_stale=False):
        """Persisted verdict row for a proxy dict, or None.

        Phase 3 / B8: expired verdicts (see VERDICT_TTL_S) return
        None — unchecked — unless ``include_stale`` (display only,
        with ``stale: True`` marked).
        """
        h = identity_hash(proxy)
        if h is None:
            return None
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM proxy_check_verdicts"
                " WHERE identity_hash IN (?, ?)",
                (h, legacy_identity_hash(proxy))).fetchone()
        if not row:
            return None
        verdict = dict(row)
        ttl = VERDICT_TTL_S.get(verdict["verdict"], 3600)
        stale = (self._now() - (verdict.get("checked_at") or 0)) > ttl
        verdict["stale"] = stale
        if stale and not include_stale:
            return None
        return verdict

    def _store_verdict(self, proxy, verdict):
        h = identity_hash(proxy)
        with self._lock, self._connect() as conn:
            # Migrate: drop any legacy-hash row for this identity.
            conn.execute(
                "DELETE FROM proxy_check_verdicts"
                " WHERE identity_hash = ?",
                (legacy_identity_hash(proxy),))
            conn.execute(
                "INSERT OR REPLACE INTO proxy_check_verdicts"
                " (identity_hash, proxy_name, host, port, ptype, verdict,"
                "  reason, attempts, successes, latency_ms, exit_ip,"
                "  checked_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (h, proxy.get("name"), proxy.get("host"),
                 int(proxy.get("port")), proxy.get("type") or "http",
                 verdict["verdict"], verdict.get("reason"),
                 verdict["attempts"], verdict["successes"],
                 verdict.get("latency_ms"), verdict.get("exit_ip"),
                 self._now()))
            conn.commit()

    def _one_attempt(self, proxy):
        if self._checker is not None:
            return self._checker(proxy)
        from src.proxy.relay import proxy_auth_string
        auth = proxy_auth_string(proxy)
        return self._proxies.check_endpoint(
            proxy["host"], int(proxy["port"]),
            proxy.get("type") or "http", auth=auth)

    def check_proxy(self, proxy, attempts=3):
        """Probe a proxy up to ``attempts`` times; persist the verdict.

        Returns ``{proxy (public), verdict, reason, attempts,
        successes, latency_ms, exit_ip}``. Never raises for a dead
        proxy; raises ValueError for a malformed proxy dict.
        """
        invalid = _validate_target(proxy)
        if invalid:
            raise ValueError(invalid)
        attempts = max(1, min(int(attempts or 3), 5))
        direct = None
        if self._direct_ip is not None:
            try:
                direct = self._direct_ip()
            except Exception:
                direct = None
        successes, latencies, exits, last_error = 0, [], [], None
        tunnel_successes = 0  # ok incl. neutral-probe (no exit IP)
        transparent = False
        attempts_run = 0
        for _ in range(attempts):
            attempts_run += 1
            try:
                result = self._one_attempt(proxy) or {}
            except Exception as exc:  # probe blew up: count as failure
                result = {"ok": False, "error": str(exc)[:200]}
            if result.get("transparent_xff"):
                transparent = True
            if result.get("ok"):
                # Neutral-probe ok (exit_ip None): the tunnel is
                # PROVEN, only the exit is unverified. It must
                # never be counted as a dead/failed attempt.
                tunnel_successes += 1
                if result.get("latency_ms") is not None:
                    latencies.append(int(result["latency_ms"]))
                if result.get("exit_ip"):
                    successes += 1
                    exits.append(
                        str(result["exit_ip"]).split(",")[0].strip())
            else:
                last_error = result.get("error") or "check failed"
            # M6 early exit: two successes with DIFFERENT exits
            # already decide unstable/rotating_exit whatever a
            # third attempt does; don't burn another probe.
            if successes >= 2 and len(set(exits)) > 1:
                break
        attempts = attempts_run
        reason = None
        if transparent:
            # XFF chain seen at the check target: the real IP is
            # being forwarded (LOW-16 transparency check).
            verdict, reason = "failed", "proxy_bypassed"
        elif successes and direct and any(e == direct for e in exits):
            # Lane D: ANY attempt exiting on the direct IP is a
            # bypass/leak, even mixed with proxied exits (was:
            # all() — mixed direct+proxied read as rotating_exit).
            verdict, reason = "failed", "proxy_bypassed"
        elif successes == attempts and len(set(exits)) == 1:
            verdict = "working"
        elif successes == attempts:
            verdict, reason = "unstable", "rotating_exit"
        elif tunnel_successes == attempts:
            # Every attempt tunnelled; echo sites blocked the
            # exit IP (neutral probe). Working tunnel, exit/geo
            # unverified — unstable, never failed/unreachable.
            verdict, reason = "unstable", "exit_unverified"
        elif tunnel_successes and not successes:
            verdict, reason = "unstable", "exit_unverified"
        elif successes:
            verdict, reason = "unstable", _classify_reason(last_error)
        else:
            reason = _classify_reason(last_error)
            verdict = "unavailable" if reason == "auth" else "failed"
        out = {
            "proxy": public_proxy(proxy),
            "verdict": verdict,
            "reason": reason,
            "attempts": attempts,
            "successes": successes,
            "tunnel_successes": tunnel_successes,
            "exit_verified": bool(exits),
            "latency_ms": (sorted(latencies)[len(latencies) // 2]
                           if latencies else None),
            "exit_ip": exits[-1] if exits else None,
        }
        self._store_verdict(proxy, out)
        return out

    def check_many(self, proxies, attempts=3, progress=None):
        """Check a list of proxy dicts, reporting progress per item.

        Bounded-concurrent (M6: fully sequential checks made bulk
        verification take attempts x timeout x N). Result order
        matches input order; progress events carry the input index.
        """
        import concurrent.futures
        proxies = list(proxies or [])
        results = [None] * len(proxies)

        def _one(index_proxy):
            index, proxy = index_proxy
            try:
                row = self.check_proxy(proxy, attempts=attempts)
            except ValueError as exc:
                row = {"proxy": public_proxy(proxy), "verdict": "failed",
                       "reason": "invalid", "attempts": 0, "successes": 0,
                       "latency_ms": None, "exit_ip": None,
                       "error": str(exc)}
            return index, row

        workers = max(1, min(8, len(proxies) or 1))
        with concurrent.futures.ThreadPoolExecutor(
                max_workers=workers) as pool:
            futures = [pool.submit(_one, item)
                       for item in enumerate(proxies)]
            for future in concurrent.futures.as_completed(futures):
                index, row = future.result()
                results[index] = row
                if progress:
                    progress({"event": "checked", "index": index,
                              "total": len(proxies), **row})
        return results

    # -- spare pool ------------------------------------------------------
    def _spare_row_to_proxy(self, row):
        password = row["password"]
        unreadable = False
        if password is not None:
            from src.security.crypto import decrypt_str, is_encrypted
            if is_encrypted(password):
                try:
                    password = decrypt_str(password[len("enc:"):])
                except Exception:
                    # H7: one bad spare must not brick the pool.
                    password, unreadable = None, True
        username = row["username"]
        if username is not None:
            from src.security.crypto import decrypt_str, is_encrypted
            if is_encrypted(username):
                try:
                    username = decrypt_str(username[len("enc:"):])
                except Exception:
                    username, unreadable = None, True
        out = {"name": row["name"], "host": row["host"],
               "port": row["port"], "username": username,
               "password": password, "type": row["ptype"]}
        if unreadable:
            out["_password_unreadable"] = True
        return out

    def add_spares(self, proxies):
        """Save proxies into the spare pool (deduped by identity).

        Returns ``{added, skipped}`` (public views). Passwords are
        Fernet-encrypted at rest, exactly like the main proxy store.
        """
        added, skipped = [], []
        for proxy in proxies or []:
            h = identity_hash(proxy)
            invalid = _validate_target(proxy)
            if h is None or invalid:
                skipped.append({"proxy": public_proxy(proxy),
                                "reason": invalid or "invalid proxy"})
                continue
            password = proxy.get("password")
            if password is not None:
                # H7 plaintext contract: always encrypt, even an
                # "enc:"-prefixed real password.
                from src.security.crypto import encrypt_str
                password = "enc:" + encrypt_str(password)
            username = proxy.get("username")
            if username is not None:
                from src.security.crypto import encrypt_str
                username = "enc:" + encrypt_str(username)
            with self._lock, self._connect() as conn:
                # Legacy-hash row = same spare: migrate its PK.
                conn.execute(
                    "UPDATE OR IGNORE spare_proxies"
                    " SET identity_hash = ? WHERE identity_hash = ?",
                    (h, legacy_identity_hash(proxy)))
                cur = conn.execute(
                    "INSERT OR IGNORE INTO spare_proxies"
                    " (identity_hash, name, host, port, username,"
                    "  password, ptype, added_at)"
                    " VALUES (?,?,?,?,?,?,?,?)",
                    (h, proxy.get("name"), proxy["host"],
                     int(proxy["port"]), username, password,
                     proxy.get("type") or "http", self._now()))
                conn.commit()
            (added if cur.rowcount else skipped).append(
                public_proxy(proxy) if cur.rowcount else
                {"proxy": public_proxy(proxy), "reason": "already saved"})
        return {"added": added, "skipped": skipped}

    def _spare_proxies(self):
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM spare_proxies ORDER BY added_at").fetchall()
            proxies = [self._spare_row_to_proxy(r) for r in rows]
            for row, proxy in zip(rows, proxies):
                new_h = identity_hash(proxy)
                if new_h and row["identity_hash"] != new_h:
                    conn.execute(
                        "UPDATE OR IGNORE spare_proxies"
                        " SET identity_hash = ?"
                        " WHERE identity_hash = ?",
                        (new_h, row["identity_hash"]))
            conn.commit()
        return proxies

    def _in_use_hashes(self, exclude_profiles=()):
        """{identity_hash: use_count} for assigned proxies.

        Counts persona-embedded assignments AND sticky pins (M14:
        handout used to see only embedded proxies, so a pinned
        proxy could be handed to a second profile). One profile
        counts once even when its pin and embedded copy agree.
        """
        excluded = set(exclude_profiles or ())
        per_profile = {}
        for persona in self._profiles.list():
            name = persona.get("name")
            if name in excluded:
                continue
            h = identity_hash(persona.get("proxy") or {})
            if h:
                per_profile[name] = h
        try:
            with self._lock, self._connect() as conn:
                tables = {r[0] for r in conn.execute(
                    "SELECT name FROM sqlite_master"
                    " WHERE type='table'")}
                pins = []
                if "sticky_pins" in tables:
                    pins = conn.execute(
                        "SELECT profile_name, proxy_name"
                        " FROM sticky_pins").fetchall()
            for pin in pins:
                if pin["profile_name"] in excluded:
                    continue
                try:
                    pinned = self._proxies.get(pin["proxy_name"])
                except Exception:
                    continue
                h = identity_hash(pinned)
                if h:
                    per_profile[pin["profile_name"]] = h
        except Exception:
            pass
        used = {}
        for h in per_profile.values():
            used[h] = used.get(h, 0) + 1
        return used

    def list_spares(self, prune_used=False):
        """Spare pool, ranked working > rotating > unchecked > dead.

        M14: a read no longer mutates by default — in-use spares are
        flagged ``in_use`` (and never handed out); pruning happens
        only when the caller explicitly asks (``prune_used=True``)
        or a profile actually takes the spare at apply time. Dead
        spares stay listed (operator visibility) but are never
        handed out.
        """
        spares = self._spare_proxies()
        used = self._in_use_hashes()
        if prune_used:
            taken = [sp for sp in spares
                     if identity_hash(sp) in used]
            for sp in taken:
                self.remove_spare(sp)
            spares = [sp for sp in spares
                      if identity_hash(sp) not in used]
        out = []
        for spare in spares:
            verdict = self.verdict_for(spare, include_stale=True)
            fresh = verdict if verdict and not verdict["stale"] else None
            out.append({**public_proxy(spare),
                        "in_use": identity_hash(spare) in used,
                        "verdict": fresh["verdict"] if fresh else None,
                        "verdict_stale": bool(verdict and verdict["stale"]),
                        "reason": fresh.get("reason") if fresh else None,
                        "latency_ms": (fresh.get("latency_ms")
                                       if fresh else None),
                        "checked_at": (verdict.get("checked_at")
                                       if verdict else None)})
        out.sort(key=lambda r: _verdict_rank(
            {"verdict": r["verdict"], "reason": r["reason"]}
            if r["verdict"] else None))
        return out

    def remove_spare(self, proxy):
        h = identity_hash(proxy)
        if h is None:
            return False
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM spare_proxies WHERE identity_hash IN (?, ?)",
                (h, legacy_identity_hash(proxy)))
            conn.commit()
        return cur.rowcount > 0

    def _handout_candidates(self, provided):
        """Assignment candidates: provided proxies, else ranked spares.

        Dead-verdict and invalid proxies are filtered out in both
        cases — never handed to a profile. Duplicate identities
        collapse to ONE candidate (H4: capacity used to count the
        same proxy twice, so preview promised assignments apply
        then refused as duplicate_target).
        Returns ``(live, dead, invalid_count)``.

        Lane D: ``provided=None`` means "draw from spares"; an
        explicitly supplied empty list means the caller supplied
        proxies but none were valid — that must NEVER silently
        fall back to the spare pool.
        """
        if provided is not None:
            pool = list(provided)
        else:
            pool = self._spare_proxies()
            used = self._in_use_hashes()
            pool = [p for p in pool if identity_hash(p) not in used]
        live, dead, seen, invalid = [], [], set(), 0
        for proxy in pool:
            h = identity_hash(proxy)
            if h is not None and h in seen:
                continue
            if h is not None:
                seen.add(h)
            if _validate_target(proxy):
                invalid += 1
                continue
            verdict = self.verdict_for(proxy)
            if verdict and verdict["verdict"] in DEAD_VERDICTS:
                dead.append(proxy)
            else:
                live.append((_verdict_rank(verdict), proxy))
        live.sort(key=lambda pair: pair[0])
        return [p for _rank, p in live], dead, invalid

    # -- preview / apply -------------------------------------------------
    def preview(self, mode, profile_names, proxies=None, mapping=None,
                assignment="order", profiles_per_proxy=1, seed=None):
        """Build an assignment plan; writes nothing.

        Returns ``{preview_id, mode, rows, summary}``; each row is
        ``{profile, current (public|None), target (public|None),
        action: assign|skip, reason}``. In order mode, too few live
        proxies for the profiles needing one raises ValueError (the
        no-IP-sharing rule). Dead proxies are never planned.

        Lane D: ``proxies=None`` draws from the spare pool;
        ``proxies=[]`` (supplied but none valid) never does.
        """
        if mode not in MODES:
            raise ValueError("mode must be one of %s" % (MODES,))
        if assignment not in ("order", "random"):
            raise ValueError("assignment must be 'order' or 'random'")
        per = max(1, int(profiles_per_proxy or 1))
        # H4: duplicate profile names collapse to one row/plan
        # entry (summary used to count duplicates apply could
        # never perform). M14: >500 is refused loudly, never
        # silently truncated.
        names = list(dict.fromkeys(
            str(n) for n in (profile_names or [])))
        if len(names) > 500:
            raise ValueError(
                "too many profiles for one preview: %d (max 500); "
                "split the batch" % len(names))
        personas = {}
        for name in names:
            try:
                personas[name] = self._profiles.get(name)
            except KeyError:
                personas[name] = None

        # Which profiles need a (new) proxy in this mode?
        need, rows = [], {}
        for name in names:
            persona = personas[name]
            current = (persona or {}).get("proxy") or None
            row = {"profile": name, "current": public_proxy(current),
                   "target": None, "action": "skip", "reason": None}
            rows[name] = row
            if persona is None:
                row["reason"] = "profile not found"
                continue
            if self._running(name):
                row["reason"] = "profile is running"
                continue
            if mode == "replace_dead":
                verdict = self.verdict_for(current) if current else None
                # Phase 3 / B8: dead OR unchecked/expired current
                # proxies are replaced — the common "dead but never
                # checked" case used to be unfixable by this mode.
                # Only a fresh working/unstable verdict is kept.
                if current and verdict and verdict["verdict"] \
                        not in DEAD_VERDICTS:
                    row["reason"] = "current proxy verdict is %s" \
                        % verdict["verdict"]
                    continue
            need.append(name)

        plan = []  # (profile, target_proxy_dict, from_spare)
        # Uses by profiles OUTSIDE this request count against the
        # sharing allowance — exactly as apply re-validates (H4:
        # preview is the contract, so it must promise only what
        # apply will perform).
        in_use = self._in_use_hashes(exclude_profiles=set(need))
        if mode == "replace_map":
            plan = self._plan_replace_map(
                need, personas, mapping, rows,
                per=per if assignment == "order" else 10 ** 9,
                in_use=in_use)
        elif need:
            candidates, dead, invalid = self._handout_candidates(proxies)
            from_spare = proxies is None
            if assignment == "order":
                # Remaining capacity per candidate after existing
                # uses outside this batch.
                remaining = {}
                for cand in candidates:
                    h = identity_hash(cand)
                    remaining[h] = max(0, per - in_use.get(h, 0))
                capacity = sum(remaining.values())
                # Rotate: a profile whose current proxy is the only
                # capacity cannot be satisfied; capacity check is
                # per-profile below, the global refusal only fires
                # when total capacity cannot cover the batch at all
                # (non-rotate modes).
                if mode != "rotate" and capacity < len(need):
                    raise ValueError(
                        "order mode refuses IP sharing: %d live "
                        "proxies x %d profile(s) each < %d profiles "
                        "needing one (%d dead, %d invalid excluded); "
                        "add proxies or use random assignment"
                        % (len(candidates), per, len(need),
                           len(dead), invalid))
                for name in need:
                    current_h = identity_hash(
                        personas[name].get("proxy") or {})
                    # M5 rotate: pick the first candidate with
                    # capacity that is NOT the current proxy; the
                    # old queue assigned current-then-skipped even
                    # when an alternative existed.
                    target = next(
                        (c for c in candidates
                         if remaining[identity_hash(c)] > 0
                         and not (mode == "rotate"
                                  and identity_hash(c) == current_h)),
                        None)
                    if target is None:
                        rows[name]["reason"] = (
                            "only candidate is current proxy"
                            if mode == "rotate" and candidates
                            and all(identity_hash(c) == current_h
                                    or remaining[identity_hash(c)] == 0
                                    for c in candidates)
                            else "no live proxy capacity left "
                                 "(sharing limit)")
                        continue
                    remaining[identity_hash(target)] -= 1
                    plan.append((name, target, from_spare))
            else:
                if not candidates:
                    raise ValueError(
                        "no live proxies available (%d dead, %d "
                        "invalid excluded)" % (len(dead), invalid))
                rng = random.Random(seed)
                for name in need:
                    current_h = identity_hash(
                        personas[name].get("proxy") or {})
                    choices = candidates
                    if mode == "rotate":
                        choices = [c for c in candidates
                                   if identity_hash(c) != current_h]
                        if not choices:
                            rows[name]["reason"] = \
                                "only candidate is current proxy"
                            continue
                    plan.append((name, rng.choice(choices),
                                 from_spare))

        if assignment == "order" and plan:
            # Exact apply simulation (H4): apply counts uses by
            # profiles NOT in the final plan — including requested
            # profiles that ended up skipped. Drop any planned row
            # apply would refuse as duplicate_target, iterating
            # because dropping a row makes its current proxy count
            # as in-use again.
            while True:
                planned = {n for n, _t, _s in plan}
                sim_in_use = self._in_use_hashes(
                    exclude_profiles=planned)
                handed, kept, dropped = {}, [], False
                for name, target, spare in plan:
                    h = identity_hash(target)
                    shared = sim_in_use.get(h, 0) + handed.get(h, 0)
                    if shared >= per:
                        rows[name]["reason"] = "duplicate_target"
                        dropped = True
                        continue
                    handed[h] = handed.get(h, 0) + 1
                    kept.append((name, target, spare))
                plan = kept
                if not dropped:
                    break
        for name, target, _spare in plan:
            rows[name].update({"target": public_proxy(target),
                               "action": "assign", "reason": None})
        preview_id = _secrets.token_hex(8)
        with self._lock:
            # Phase 3 / B8: previews hold credentials in memory —
            # expire + cap them.
            now = self._now()
            expired = [pid for pid, pv in self._previews.items()
                       if now - pv.get("created_at", now)
                       > PREVIEW_TTL_S]
            for pid in expired:
                self._previews.pop(pid, None)
            while len(self._previews) >= MAX_PREVIEWS:
                oldest = min(self._previews,
                             key=lambda pid: self._previews[pid]
                             .get("created_at", 0))
                self._previews.pop(oldest, None)
            self._previews[preview_id] = {
                "mode": mode, "assignment": assignment, "per": per,
                "created_at": self._now(),
                "plan": [(name, dict(target), spare,
                          identity_hash(personas[name].get("proxy")
                                        or {}))
                         for name, target, spare in plan],
            }
        ordered = [rows[n] for n in names]
        return {"preview_id": preview_id, "mode": mode, "rows": ordered,
                "summary": {
                    "assign": sum(1 for r in ordered
                                  if r["action"] == "assign"),
                    "skip": sum(1 for r in ordered
                                if r["action"] == "skip"),
                    "total": len(ordered)}}

    def _plan_replace_map(self, need, personas, mapping, rows,
                          per=1, in_use=None):
        """old proxy name / host:port -> new proxy dict mapping plan.

        H4: the sharing allowance is enforced HERE (preview), not
        discovered at apply: two profiles mapped to one target
        with per=1 preview assign+skip, exactly what apply does.
        H5: mapped targets are validated at preview.
        """
        mapping = mapping or {}
        in_use = in_use or {}
        handed = {}
        plan = []
        for name in need:
            current = personas[name].get("proxy") or {}
            keys = [current.get("name"),
                    "%s:%s" % (current.get("host"), current.get("port"))
                    if current.get("host") else None]
            target = next((mapping[k] for k in keys
                           if k and k in mapping), None)
            if target is None:
                rows[name]["reason"] = "no mapping for current proxy"
                continue
            invalid = _validate_target(target)
            if invalid:
                rows[name]["reason"] = "mapped proxy invalid: %s" \
                    % invalid
                continue
            verdict = self.verdict_for(target)
            if verdict and verdict["verdict"] in DEAD_VERDICTS:
                rows[name]["reason"] = "mapped proxy is dead (%s)" \
                    % verdict["verdict"]
                continue
            target_h = identity_hash(target)
            shared = in_use.get(target_h, 0) + handed.get(target_h, 0)
            if shared >= per:
                rows[name]["reason"] = "duplicate_target"
                continue
            handed[target_h] = handed.get(target_h, 0) + 1
            plan.append((name, target, False))
        return plan

    def apply(self, preview_id, progress=None):
        """Apply a preview, re-validating every row at apply time.

        A row is refused (skipped with reason) when the profile vanished,
        started running, its proxy changed since preview, the target's
        verdict turned dead, the target is invalid, or the target would
        now be shared beyond the preview's profiles-per-proxy
        allowance (duplicate_target). H5: one bad row NEVER aborts
        the batch — every row gets a result, later rows still run,
        and a target registered for a row whose profile update then
        fails is rolled back (no orphan proxies in the store).
        Returns ``{results, applied, skipped, total}``.
        """
        with self._lock:
            preview = self._previews.pop(preview_id, None)
        if preview is None:
            raise KeyError("unknown or already-applied preview_id")
        if self._now() - preview.get("created_at", 0) > PREVIEW_TTL_S:
            raise KeyError(
                "preview expired (older than %ds); preview again"
                % PREVIEW_TTL_S)
        per = preview["per"] if preview["assignment"] == "order" else 10 ** 9
        planned_names = {name for name, _t, _s, _o in preview["plan"]}
        in_use = self._in_use_hashes(exclude_profiles=planned_names)
        results, handed = [], {}
        for i, (name, target, from_spare, original_hash) in enumerate(
                preview["plan"]):
            row = {"profile": name, "target": public_proxy(target),
                   "ok": False, "reason": None}
            try:
                self._apply_row(row, name, target, from_spare,
                                original_hash, per, in_use, handed)
            except Exception as exc:
                # H5 per-row isolation. Reason is sanitized: the
                # exception text could embed credential material.
                row["ok"] = False
                row["reason"] = "apply failed (%s)" % type(exc).__name__
            results.append(row)
            if progress:
                try:
                    progress({"event": "applied" if row["ok"]
                              else "skipped",
                              "index": i,
                              "total": len(preview["plan"]), **row})
                except Exception:
                    pass  # a broken progress sink must not abort apply
        return {"results": results,
                "applied": sum(1 for r in results if r["ok"]),
                "skipped": sum(1 for r in results if not r["ok"]),
                "total": len(results)}

    def _apply_row(self, row, name, target, from_spare, original_hash,
                   per, in_use, handed):
        """Apply one plan row into ``row`` (mutated). May raise —
        the caller isolates per-row failures (H5)."""
        try:
            persona = self._profiles.get(name)
        except KeyError:
            row["reason"] = "profile not found"
            return
        invalid = _validate_target(target)
        if invalid:
            row["reason"] = "target proxy invalid: %s" % invalid
            return
        current_hash = identity_hash(persona.get("proxy") or {})
        verdict = self.verdict_for(target)
        target_hash = identity_hash(target)
        shared = in_use.get(target_hash, 0) + handed.get(target_hash, 0)
        if self._running(name):
            row["reason"] = "profile is running"
            return
        if current_hash != original_hash:
            row["reason"] = "proxy changed since preview"
            return
        if verdict and verdict["verdict"] in DEAD_VERDICTS:
            row["reason"] = "target proxy is dead (%s)" \
                % verdict["verdict"]
            return
        if shared >= per:
            row["reason"] = "duplicate_target"
            return
        # Hold the profile lock across the write so launch-vs-apply
        # cannot race (running-check alone was check-then-update).
        from src.profiles.locks import (
            ProfileLockedError, acquire_profile_lock)
        try:
            row_lock = acquire_profile_lock(name, owner="bulk-proxy")
        except ProfileLockedError:
            row["reason"] = "profile is locked (in use)"
            return
        stored, created = None, False
        try:
            persona_now = self._profiles.get(name)
            if identity_hash(persona_now.get("proxy") or {}) \
                    != original_hash:
                row["reason"] = "proxy changed since preview"
                return
            stored, created = self._register_target_created(target)
            try:
                self._profiles.update(name, proxy=stored)
            except Exception:
                # H5 orphan rollback: a proxy registered solely for
                # this failed row leaves the store again. A
                # pre-existing definition is never deleted.
                if created:
                    try:
                        self._proxies.delete(stored["name"])
                    except Exception:
                        pass
                raise
        finally:
            row_lock.release()
        # Pin for sticky launches (B5) + report the actually-stored
        # definition (collision rename must be visible).
        row["pinned"] = True
        try:
            self._proxies.sticky_pool.pin(name, stored["name"])
        except Exception:
            row["pinned"] = False
        row["target"] = public_proxy(stored)
        handed[target_hash] = handed.get(target_hash, 0) + 1
        if from_spare:
            self.remove_spare(target)
        row["ok"] = True

    def _register_target(self, target):
        """Ensure the target exists in the proxy store; return its dict."""
        stored, _created = self._register_target_created(target)
        return stored

    def _register_target_created(self, target):
        """Like _register_target, also reporting whether THIS call
        created the store row (apply rolls back orphans, H5).

        Named targets keep their name; unnamed ones get a stable
        ``bulk-<hash>`` name. Phase 3 / B8: when the name already
        exists with a DIFFERENT identity (host/port/credentials),
        the existing definition no longer silently wins — the
        target registers under a hash-suffixed name and the caller
        reports the stored name, so apply never assigns a different
        proxy than previewed.
        """
        name = (target.get("name") or "").strip() \
            or "bulk-" + (identity_hash(target) or "")[:10]
        target_hash = identity_hash(target)
        candidates = [name,
                      "%s-bulk-%s" % (name, (target_hash or "")[:8]),
                      "%s-bulk-%s" % (name, target_hash or "")]
        for candidate in candidates:
            try:
                existing = self._proxies.get(candidate)
            except KeyError:
                existing = None
            if existing is not None:
                if identity_hash(existing) == target_hash:
                    return existing, False
                continue  # name collision, different proxy: rename
            try:
                return self._proxies.add(
                    candidate, target["host"], int(target["port"]),
                    username=target.get("username") or None,
                    password=target.get("password") or None,
                    ptype=target.get("type") or "http"), True
            except ValueError:
                # Lost an add race: re-read and identity-check.
                try:
                    existing = self._proxies.get(candidate)
                except KeyError:
                    continue
                if identity_hash(existing) == target_hash:
                    return existing, False
                continue
        raise ValueError(
            "could not register proxy target without a name collision")


def parse_proxy_lines(text, default_type="http"):
    """Parse pasted proxy lines into proxy dicts (invalid lines skipped).

    Reuses :meth:`ProxyManager.parse_proxy_line` (host:port,
    host:port:user:pass, type://user:pass@host:port,
    socks5:host:port). Scheme-less lines take ``default_type``
    — a socks5 paste must not silently become http. Returns
    ``(proxies, invalid_count)``.
    """
    from src.proxy.manager import ProxyManager
    proxies, invalid = [], 0
    for line in str(text or "").splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        parsed = ProxyManager.parse_proxy_line(
            line, default_type=default_type)
        if parsed is None:
            invalid += 1
            continue
        username = password = None
        if parsed.get("auth"):
            username, _, password = parsed["auth"].partition(":")
            username, password = username or None, password or None
        proxy = {"host": parsed["host"], "port": parsed["port"],
                 "type": parsed.get("type") or default_type,
                 "username": username, "password": password}
        # M11: credential shapes the relay would mangle (or a
        # password-only SOCKS proxy) are invalid HERE, not at
        # launch — CSV import embedded proxies included.
        if _validate_target(proxy):
            invalid += 1
            continue
        proxies.append(proxy)
    return proxies, invalid
