"""Sticky proxy pool: one proxy pinned per profile until it dies.

Sticky strategy pattern learned from gproxynet/proxyspin (MIT,
https://github.com/gproxynet/proxyspin); implementation is original
(package not depended upon — too new/unverified).

What "sticky" means here
------------------------
A profile keeps the SAME proxy across launches (same exit IP, better
trust signals) until the proxy stops working. Health is tracked per
proxy:

- ``record_result(proxy_name, ok, http_status)`` feeds successes and
  failures into per-proxy counters. A success resets the failure
  streak; a failure increments it.
- Failure streak >= ``FAIL_STREAK_BENCH`` (3) benches the proxy with
  exponential backoff: ``BASE_BENCH_S * 2**streak`` seconds, capped at
  ``MAX_BENCH_S`` (24h). The proxy rejoins the pool automatically when
  the bench expires.
- Only HTTP 407 (proxy authentication) counts as a ban and
  benches immediately. A target-side 403/429 relayed through the
  proxy is the check target blocking the exit, not the proxy
  dying (lane5 MED-7) — it is a plain failure.

When the pinned proxy for a profile is benched or dead, the pool
automatically picks the healthiest available replacement and re-pins
the profile to it. SOCKS4/5 proxies are fully supported: health probes
go through :meth:`ProxyManager.check_endpoint`, which speaks SOCKS via
PySocks and HTTP over raw sockets (see ``src/proxy/manager.py``).

Storage: two tables (``sticky_pins``, ``proxy_health``) inside the same
``proxies.db`` SQLite file the :class:`ProxyManager` uses — separate
from the profiles database, per repo convention. Accessed through
``ProxyManager.sticky_pool``.
"""

import os
import sqlite3
import threading
import time

import src._vendor  # noqa: F401  (first import: keep stdlib + venv only after this)

from src import paths as _paths

#: HTTP statuses treated as bans (MED-7: 407 only — the one status
#: that is unambiguously the proxy itself refusing auth).
BAN_CODES = {407}

#: Failure streak length that triggers a bench.
FAIL_STREAK_BENCH = 3

#: Bench base: 5 minutes, doubled per streak step, capped at 24h.
BASE_BENCH_S = 300
MAX_BENCH_S = 24 * 3600

#: Immediate bench on a ban code: 30 minutes, doubled per ban streak.
BAN_BENCH_BASE_S = 1800

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sticky_pins (
    profile_name TEXT PRIMARY KEY,
    proxy_name   TEXT NOT NULL,
    pinned_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS proxy_health (
    proxy_name      TEXT PRIMARY KEY,
    successes       INTEGER NOT NULL DEFAULT 0,
    failures        INTEGER NOT NULL DEFAULT 0,
    failure_streak  INTEGER NOT NULL DEFAULT 0,
    ban_streak      INTEGER NOT NULL DEFAULT 0,
    last_failure    INTEGER,
    last_success    INTEGER,
    benched_until   INTEGER NOT NULL DEFAULT 0,
    last_latency_ms INTEGER
);
"""


class StickyPool:
    """SQLite-backed sticky proxy pool.

    Args:
        db_path: Path to the proxies SQLite file. Defaults to
            ``src.paths.proxies_db()`` (honors ``ANTIDETECT_HOME``);
            tests may pass a temporary path instead.
        manager: Optional :class:`ProxyManager` bound to the same
            database. When given, the pool can resolve proxy dicts,
            run health probes, and build stats over the real store.
        now_fn: Clock injection for tests (defaults to
            ``time.time``).
    """

    def __init__(self, db_path=None, manager=None, now_fn=None):
        self._db_path = db_path or _paths.proxies_db()
        os.makedirs(os.path.dirname(os.path.abspath(self._db_path)),
                    exist_ok=True)
        self._manager = manager
        self._now = now_fn or time.time
        self._lock = threading.Lock()
        with self._connect() as conn:
            conn.executescript(_SCHEMA)
            conn.commit()

    # -- internals ------------------------------------------------------
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _ensure_health_row(self, conn, proxy_name: str):
        conn.execute(
            "INSERT OR IGNORE INTO proxy_health (proxy_name)"
            " VALUES (?)", (proxy_name,))

    @staticmethod
    def _bench_seconds(failure_streak: int) -> int:
        return min(BASE_BENCH_S * (2 ** failure_streak), MAX_BENCH_S)

    @staticmethod
    def _ban_bench_seconds(ban_streak: int) -> int:
        return min(BAN_BENCH_BASE_S * (2 ** (ban_streak - 1)), MAX_BENCH_S)

    _HEALTH_DEFAULTS = {
        "successes": 0, "failures": 0, "failure_streak": 0,
        "ban_streak": 0, "last_failure": None, "last_success": None,
        "benched_until": 0, "last_latency_ms": None}

    def _health_row(self, proxy_name):
        """Health dict for ``proxy_name`` WITHOUT creating a row.

        Reads used to INSERT (M4): health()/is_benched() on a
        deleted/never-seen name resurrected state rows that a
        same-name re-add then inherited.
        """
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM proxy_health WHERE proxy_name = ?",
                (proxy_name,)).fetchone()
        if row is None:
            return {"proxy_name": proxy_name, **self._HEALTH_DEFAULTS}
        return dict(row)

    # -- pinning --------------------------------------------------------
    def pin(self, profile_name: str, proxy_name: str) -> str:
        """Pin one proxy for ``profile_name``. Returns ``proxy_name``.

        Re-pinning a profile to a different proxy replaces the old pin.
        If a manager is bound, the proxy must exist in the store
        (KeyError otherwise).
        """
        if self._manager is not None:
            self._manager.get(proxy_name)  # KeyError on unknown proxy
        with self._lock, self._connect() as conn:
            self._ensure_health_row(conn, proxy_name)
            conn.execute(
                "INSERT INTO sticky_pins (profile_name, proxy_name, pinned_at)"
                " VALUES (?, ?, ?)"
                " ON CONFLICT(profile_name) DO UPDATE SET"
                " proxy_name = excluded.proxy_name,"
                " pinned_at = excluded.pinned_at",
                (profile_name, proxy_name, int(self._now())))
            conn.commit()
        return proxy_name

    def unpin(self, profile_name: str) -> bool:
        """Remove the pin for ``profile_name``. True if one existed."""
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM sticky_pins WHERE profile_name = ?",
                (profile_name,))
            conn.commit()
        return cur.rowcount > 0

    def pinned_name(self, profile_name: str) -> str | None:
        """Return the proxy name pinned for ``profile_name`` (no checks)."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT proxy_name FROM sticky_pins WHERE profile_name = ?",
                (profile_name,)).fetchone()
        return row["proxy_name"] if row else None

    def get_pinned(self, profile_name: str,
                   expected_country: str | None = None) -> dict | None:
        """Return the pinned proxy dict for ``profile_name``.

        Returns None when nothing is pinned (or no manager is bound).
        If the pinned proxy is currently benched, the profile is
        automatically re-pinned to the healthiest available proxy;
        when no replacement exists this returns None (Phase 3 / B5:
        it used to hand back the benched proxy silently, so benching
        changed nothing). Launch resolution treats pin-exists-but-
        None as fail-closed, never as "browse direct".
        """
        name = self.pinned_name(profile_name)
        if name is None or self._manager is None:
            return None
        if self.is_benched(name):
            replacement = self._pick_replacement(
                exclude=name, profile_name=profile_name,
                expected_country=expected_country)
            if replacement is None:
                return None
            self.pin(profile_name, replacement)
            name = replacement
        try:
            return self._manager.get(name)
        except KeyError:
            # Pinned proxy was deleted from the store: clean the pin.
            self.unpin(profile_name)
            return None

    # -- health ---------------------------------------------------------
    def record_result(self, proxy_name: str, ok: bool,
                      http_status: int | None = None,
                      latency_ms: int | None = None) -> dict:
        """Record one health-probe result for a proxy.

        Args:
            proxy_name: proxy whose result is recorded.
            ok: True on success; resets the failure streak.
            http_status: response status when available. A ban code
                (407) counts as an extra failure, bumps
                ``ban_streak``, and benches the proxy immediately.
            latency_ms: last observed latency (recorded on success).

        Returns the updated health row as a dict. Never raises.
        """
        now = int(self._now())
        with self._lock, self._connect() as conn:
            self._ensure_health_row(conn, proxy_name)
            if ok:
                # Phase 3 / B5: a real success un-benches immediately
                # and decays ban history (both used to stick forever).
                conn.execute(
                    "UPDATE proxy_health SET successes = successes + 1,"
                    " failure_streak = 0, benched_until = 0,"
                    " ban_streak = MAX(0, ban_streak - 1),"
                    " last_success = ?,"
                    " last_latency_ms = COALESCE(?, last_latency_ms)"
                    " WHERE proxy_name = ?",
                    (now, latency_ms, proxy_name))
            else:
                ban = (http_status is not None) and (http_status in BAN_CODES)
                conn.execute(
                    "UPDATE proxy_health SET failures = failures + ?"
                    " + ?,"  # ban codes count extra against health
                    " failure_streak = failure_streak + 1,"
                    " ban_streak = ban_streak + ?,"
                    " last_failure = ? WHERE proxy_name = ?",
                    (1, 1 if ban else 0, 1 if ban else 0, now, proxy_name))
                row = conn.execute(
                    "SELECT failure_streak, ban_streak, benched_until"
                    " FROM proxy_health"
                    " WHERE proxy_name = ?", (proxy_name,)).fetchone()
                # M2: an existing (ban) bench is never cancelled by
                # a later plain failure — benches only extend.
                benched_until = row["benched_until"] or 0
                if row["failure_streak"] >= FAIL_STREAK_BENCH:
                    benched_until = now + self._bench_seconds(
                        row["failure_streak"])
                if ban:
                    # Ban codes bench immediately, whatever the streak.
                    ban_bench = now + self._ban_bench_seconds(row["ban_streak"])
                    benched_until = max(benched_until, ban_bench)
                conn.execute(
                    "UPDATE proxy_health SET benched_until = ?"
                    " WHERE proxy_name = ?",
                    (benched_until, proxy_name))
            conn.commit()
            row = conn.execute(
                "SELECT * FROM proxy_health WHERE proxy_name = ?",
                (proxy_name,)).fetchone()
        return dict(row)

    def health(self, proxy_name: str) -> dict:
        """Return the health row for ``proxy_name`` as a dict.

        Never-checked proxies report zeroed counters with
        ``checked=False`` — they are NOT healthy, just unknown (M4).
        """
        row = self._health_row(proxy_name)
        row["checked"] = bool(row.get("last_success")
                              or row.get("last_failure"))
        return row

    def is_benched(self, proxy_name: str, now: float | None = None) -> bool:
        """True when the proxy is currently benched."""
        row = self._health_row(proxy_name)
        return (row["benched_until"] or 0) > (now if now is not None
                                              else self._now())

    def probe(self, proxy_name: str) -> dict:
        """Health-probe one proxy and record the result.

        Goes through :meth:`ProxyManager.check_endpoint` — raw sockets
        for HTTP, PySocks for SOCKS4/5 — so SOCKS5 proxies are probed
        end to end (TCP + protocol handshake + exit IP).

        Requires a bound manager. Returns the check result dict
        (``{"ok", "latency_ms", "exit_ip", "error", "detected_type"}``).
        """
        if self._manager is None:
            raise RuntimeError("probe() needs a StickyPool with manager")
        proxy = self._manager.get(proxy_name)  # KeyError on unknown
        if proxy.get("_password_unreadable"):
            result = {"ok": False, "latency_ms": None,
                      "exit_ip": None, "detected_type": None,
                      "http_status": None,
                      "error": "stored proxy password cannot be "
                               "decrypted; re-enter credentials"}
            self.record_result(proxy_name, False)
            return result
        from src.proxy.relay import proxy_auth_string
        try:
            auth = proxy_auth_string(proxy)
        except ValueError as exc:
            result = {"ok": False, "latency_ms": None,
                      "exit_ip": None, "detected_type": None,
                      "http_status": None, "error": str(exc)}
            self.record_result(proxy_name, False)
            return result
        result = self._manager.check_endpoint(
            proxy["host"], proxy["port"],
            proxy.get("type") or "http", timeout=10, auth=auth)
        # M4: self-heal a wrong stored type like test_with_latency,
        # so green health cannot hide a launch-breaking protocol.
        detected = (result.get("detected_type") or "").lower()
        if result.get("ok") and detected \
                and detected != (proxy.get("type") or "http").lower():
            try:
                self._manager.update(proxy_name, ptype=detected)
                result["type_updated"] = detected
            except Exception:
                pass
        self.record_result(proxy_name, result["ok"],
                           http_status=result.get("http_status"),
                           latency_ms=result.get("latency_ms"))
        return result

    # -- replacement selection ------------------------------------------
    def _proxy_country(self, proxy):
        """Best-effort exit country for a store proxy, or None.

        Uses an explicit ``country`` field when present, else the
        persisted bulk-check verdict's exit IP through local GeoIP.
        Unknown is allowed (ranked below a known match) — inventing
        a country would be worse.
        """
        country = proxy.get("country")
        if country:
            return str(country).upper()
        try:
            with self._lock, self._connect() as conn:
                tables = {r[0] for r in conn.execute(
                    "SELECT name FROM sqlite_master"
                    " WHERE type='table'")}
                if "proxy_check_verdicts" not in tables:
                    return None
                # MED-12: verdict country by IDENTITY (endpoint +
                # credentials), never by name alone — an edited
                # proxy must not inherit the old exit's country —
                # and only while the verdict is fresh (24h).
                from src.proxy.bulk_tools import (
                    identity_hash, legacy_identity_hash)
                row = conn.execute(
                    "SELECT exit_ip FROM proxy_check_verdicts"
                    " WHERE identity_hash IN (?, ?)"
                    " AND exit_ip IS NOT NULL AND checked_at >= ?",
                    (identity_hash(proxy),
                     legacy_identity_hash(proxy),
                     self._now() - 24 * 3600)).fetchone()
            if not row or not row["exit_ip"]:
                return None
            from src.proxy.geoip import lookup
            geo = lookup(row["exit_ip"]) or {}
            code = geo.get("country_code")
            return str(code).upper() if code else None
        except Exception:
            return None

    def _pick_replacement(self, exclude: str | None = None,
                          profile_name: str | None = None,
                          expected_country: str | None = None
                          ) -> str | None:
        """Name of the healthiest available replacement, or None.

        M3 rules: never a proxy pinned to ANOTHER profile (shared
        exit), never a free/warm-up proxy (``free-*`` — standing
        rule: never for real sessions), never benched, never an
        unreadable-credential proxy. A known country mismatch with
        the persona is excluded; a known match ranks first.
        Proven-healthy (a recorded success) ranks above
        never-probed — unknown is not healthier than proven.
        """
        if self._manager is None:
            return None
        with self._lock, self._connect() as conn:
            pinned_elsewhere = {
                r["proxy_name"] for r in conn.execute(
                    "SELECT proxy_name, profile_name FROM sticky_pins")
                if r["profile_name"] != profile_name}
        expected = (str(expected_country).upper()
                    if expected_country else None)
        candidates = []
        for p in self._manager.list():
            name = p["name"]
            if name == exclude or name in pinned_elsewhere:
                continue
            if name.startswith(("free-", "warmup-")):
                continue
            if p.get("_password_unreadable"):
                continue
            row = self._health_row(name)
            if (row["benched_until"] or 0) > self._now():
                continue
            country_rank = 1  # unknown
            if expected:
                country = self._proxy_country(p)
                if country and country != expected:
                    continue  # known geo mismatch: never assign
                country_rank = 0 if country == expected else 1
            proven = 0 if row["successes"] > 0 else 1
            candidates.append((country_rank, proven,
                               row["failure_streak"],
                               -row["successes"], name))
        candidates.sort()
        return candidates[0][-1] if candidates else None

    # -- stats ----------------------------------------------------------
    def pool_stats(self) -> dict:
        """``{total, healthy, unchecked, benched, pinned}``.

        M4: never-checked proxies are ``unchecked``, not
        ``healthy``. Healthy = a recorded success, not benched,
        and no current failure streak.
        """
        now = self._now()
        if self._manager is not None:
            names = [p["name"] for p in self._manager.list()]
        else:
            with self._lock, self._connect() as conn:
                names = [r["proxy_name"] for r in conn.execute(
                    "SELECT proxy_name FROM proxy_health").fetchall()]
        healthy = unchecked = benched = 0
        for name in names:
            row = self._health_row(name)
            if (row["benched_until"] or 0) > now:
                benched += 1
            elif not row["last_success"] and not row["last_failure"]:
                unchecked += 1
            elif row["successes"] > 0 and row["failure_streak"] == 0:
                healthy += 1
        with self._lock, self._connect() as conn:
            pinned = conn.execute(
                "SELECT COUNT(*) AS c FROM sticky_pins").fetchone()["c"]
        return {"total": len(names),
                "healthy": healthy,
                "unchecked": unchecked,
                "benched": benched,
                "pinned": pinned}

    def pins(self) -> list:
        """All pins as ``[{profile_name, proxy_name, pinned_at}]``."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM sticky_pins ORDER BY profile_name").fetchall()
        return [dict(r) for r in rows]


def resolve_launch_persona(persona, proxy_manager=None):
    """Resolve the proxy a launch must actually use (Phase 3 / B5+B12).

    Every launch surface calls this on its persona copy before
    building browser kwargs:

    * a sticky pin for the profile drives the launch (re-pinning to
      the healthiest replacement when the pinned proxy is benched);
      pin-exists-but-benched-with-no-replacement raises
      ``RuntimeError`` — fail closed, never direct browsing;
    * otherwise a named proxy is resolved fresh from the store, so
      editing a proxy in the Proxies page changes what profiles
      launch with (the persona's embedded copy used to win forever);
    * a named proxy MISSING from the store (deleted) refuses the
      launch (H6) — the persona's embedded copy of a deleted proxy
      must never keep launching with its old credentials;
    * an unnamed embedded proxy is used as-is (custom per-profile
      proxy), labelled via ``_proxy_source`` on the copy.

    Returns a shallow persona copy; the stored persona is untouched.
    ``proxy_manager`` defaults to the real store. A store READ
    failure (not a clean "missing") falls back to the embedded
    proxy — still proxied, never direct.
    """
    if not isinstance(persona, dict):
        return persona
    resolved = dict(persona)
    proxy = persona.get("proxy") if isinstance(
        persona.get("proxy"), dict) else None
    name = persona.get("name")
    manager = proxy_manager
    if manager is None:
        try:
            from src.proxy.manager import ProxyManager
            manager = ProxyManager()
        except Exception:
            return resolved
    try:
        pool = manager.sticky_pool
        pinned_name = pool.pinned_name(name) if name else None
    except Exception:
        pinned_name = None
        pool = None
    if pinned_name:
        # H6: a pin to a deleted proxy refuses — it used to clean
        # the pin and fall through to the persona's embedded copy
        # of that same deleted proxy (credentials included).
        try:
            manager.get(pinned_name)
        except KeyError:
            pool.unpin(name)
            raise RuntimeError(
                "sticky proxy '%s' for profile '%s' was deleted "
                "from the proxy store; launch refused instead of "
                "using its embedded copy or browsing direct — "
                "assign another proxy" % (pinned_name, name))
        except Exception:
            pass  # store read failure: get_pinned decides below
        expected_country = None
        try:
            from src.proxy.geosync import country_from_timezone
            expected_country = country_from_timezone(
                persona.get("timezone"))
        except Exception:
            expected_country = None
        pinned = pool.get_pinned(
            name, expected_country=expected_country)
        if pinned is None:
            raise RuntimeError(
                "sticky proxy '%s' for profile '%s' is benched "
                "(unhealthy) and no healthy replacement exists; "
                "launch refused instead of browsing direct — "
                "test/fix the proxy or assign another"
                % (pinned_name, name))
        if pinned.get("_password_unreadable"):
            raise RuntimeError(
                "sticky proxy '%s' password cannot be decrypted; "
                "launch refused — re-enter the proxy credentials"
                % pinned_name)
        resolved["proxy"] = pinned
        resolved["_proxy_source"] = "sticky-pin"
        return resolved
    if proxy and proxy.get("name"):
        try:
            fresh = manager.get(proxy["name"])
        except KeyError:
            # H6: named but not in store = deleted (or never
            # registered). Refuse; never resurrect the embedded
            # copy. Unnamed custom proxies remain usable below.
            raise RuntimeError(
                "proxy '%s' for profile '%s' is not in the proxy "
                "store (deleted?); launch refused instead of using "
                "its embedded copy or browsing direct — assign "
                "another proxy" % (proxy["name"], name))
        except Exception:
            return resolved
        if fresh.get("_password_unreadable"):
            raise RuntimeError(
                "proxy '%s' password cannot be decrypted; launch "
                "refused — re-enter the proxy credentials"
                % proxy["name"])
        resolved["proxy"] = fresh
        resolved["_proxy_source"] = "store"
        return resolved
    if proxy:
        resolved["_proxy_source"] = "embedded"
    return resolved


def record_relay_traffic(proxy_name, relay, proxy_manager=None):
    """Feed sticky health from real relay traffic (Phase 3 / B5).

    Called once at browser close (and on upstream-death transition):
    traffic that actually flowed (connections_ok > 0, upstream not
    declared dead) is a success; an upstream-dead verdict or
    failures with zero successes is a failure. No traffic at all
    records nothing — an idle launch proves nothing either way.
    Never raises.
    """
    if not proxy_name or relay is None:
        return None
    try:
        status = relay.status()
    except Exception:
        return None
    ok_count = status.get("connections_ok") or 0
    failed = status.get("connections_failed") or 0
    if status.get("upstream_alive") is False or (failed and not ok_count):
        verdict = False
    elif ok_count:
        verdict = True
    else:
        return None
    try:
        manager = proxy_manager
        if manager is None:
            from src.proxy.manager import ProxyManager
            manager = ProxyManager()
        manager.get(proxy_name)  # only store proxies carry health
        return manager.sticky_pool.record_result(proxy_name, verdict)
    except Exception:
        return None
