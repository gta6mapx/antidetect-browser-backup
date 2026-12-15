"""Event webhooks for the external REST API (``/api/v1``).

Pattern learned from J1BON/BZ-Browser (MIT,
https://github.com/j1bon/bz-browser); implementation is original.

Events fired: ``profile.launched``, ``profile.stopped``, ``profile.failed``.

Delivery contract
-----------------
- JSON body: ``{"event": ..., "profile": ..., "at": <ISO-8601 UTC>, ...}``.
- Integrity: ``X-Webhook-Signature: sha256=<hex HMAC-SHA256>`` over the raw
  request body, keyed with the webhook's per-URL secret. The secret is
  returned ONCE at registration (generated or supplied) and never again.
  Receivers should reject bodies whose ``at`` is older than ~5 minutes
  (replay window); ``X-Webhook-Timestamp`` mirrors ``at``. Redirects are
  not followed on delivery.
- Dispatch is non-blocking (a daemon thread per fire), with up to 3
  attempts using exponential backoff (1s, 2s, 4s). Failed deliveries are
  logged to stdout, never raised — a dead webhook must not take down a
  profile launch.
- stdlib only (``urllib``) so webhook delivery has no new dependencies.
"""

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
import urllib.request

from src.api.keys import _api_db_path

# ---------------------------------------------------------------------------
# Event names
# ---------------------------------------------------------------------------

EVENT_PROFILE_LAUNCHED = "profile.launched"
EVENT_PROFILE_STOPPED = "profile.stopped"
EVENT_PROFILE_FAILED = "profile.failed"

EVENTS = (EVENT_PROFILE_LAUNCHED, EVENT_PROFILE_STOPPED, EVENT_PROFILE_FAILED)

_MAX_ATTEMPTS = 3
_BACKOFF_BASE_S = 1.0
_DELIVERY_TIMEOUT_S = 10
SIGNATURE_HEADER = "X-Webhook-Signature"


def sign_payload(secret: str, body: bytes) -> str:
    """``sha256=<hex>`` HMAC-SHA256 of ``body`` keyed by ``secret``."""
    return "sha256=" + hmac.new(
        secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def _locked(fn):
    """Serialize shared-connection use across threads (one conn,
    check_same_thread=False: concurrent callers must not interleave
    statements/commits)."""
    import functools
    @functools.wraps(fn)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return fn(self, *args, **kwargs)
    return wrapper


def _validate_webhook_url(url):
    """Metadata/link-local blocked in every spelling browsers and
    inet_aton accept (lane1/lane7 F3); loopback/LAN receivers are
    explicitly allowed (admin-registered local n8n etc. is the
    legitimate use). URL userinfo is refused (stored plaintext)."""
    from urllib.parse import urlsplit as _split
    parts = _split(url or "")
    if parts.username or parts.password:
        raise ValueError(
            "webhook url must not embed credentials; use the "
            "signing secret instead")
    from src.agent_guard import normalize_host, _parse_aton_ipv4
    host = normalize_host(parts.hostname or "")
    if not host:
        raise ValueError("webhook url host is not allowed")
    if host == "metadata.google.internal" or host.endswith(
            ".metadata.google.internal"):
        raise ValueError(
            "webhook url host is not allowed (metadata/link-local)")
    import ipaddress
    ip = _parse_aton_ipv4(host)
    if ip is None:
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
    if ip is not None:
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None:
            ip = mapped
        blocked = (
            ipaddress.ip_network("169.254.0.0/16"),
            ipaddress.ip_network("fe80::/10"),
            ipaddress.ip_network("fd00:ec2::/32"),
        )
        if ip.is_unspecified or ip.is_multicast or any(
                ip.version == net.version and ip in net
                for net in blocked):
            raise ValueError(
                "webhook url host is not allowed "
                "(metadata/link-local)")


class WebhookStore:
    """SQLite-backed webhook registration.

    Args:
        db_path: Path to the SQLite file. Defaults to the shared API db
            (``<ANTIDETECT_HOME>/.antidetect-browser/api.db``).
    """

    def __init__(self, db_path: str | None = None):
        self.db_path = db_path or _api_db_path()
        self._lock = threading.RLock()
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS webhooks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                events TEXT NOT NULL DEFAULT '[]',
                secret TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        self._conn.commit()
        # Encrypt legacy plaintext secrets in place (D5).
        try:
            from src.security.crypto import encrypt_value, is_encrypted
            for row in self._conn.execute(
                    "SELECT id, secret FROM webhooks").fetchall():
                if row["secret"] and not is_encrypted(row["secret"]):
                    self._conn.execute(
                        "UPDATE webhooks SET secret = ? WHERE id = ?",
                        (encrypt_value(row["secret"]), row["id"]))
            self._conn.commit()
            os.chmod(self.db_path, 0o600)
        except Exception:
            pass

    @staticmethod
    def _now() -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    @staticmethod
    def _public_url(url):
        # Never echo embedded credentials/query tokens (lane7 F3).
        from urllib.parse import urlsplit, urlunsplit
        try:
            parts = urlsplit(url or "")
            host = parts.hostname or ""
            if ":" in host:
                host = "[%s]" % host
            netloc = host + (":%d" % parts.port if parts.port else "")
            query = "***" if parts.query else ""
            return urlunsplit((parts.scheme, netloc, parts.path,
                               query, ""))
        except Exception:
            return "***"

    @staticmethod
    def _row_to_public(row) -> dict:
        try:
            events = json.loads(row["events"] or "[]")
        except (ValueError, TypeError):
            events = []
        return {
            "id": row["id"],
            "url": WebhookStore._public_url(row["url"]),
            "events": events,
            "created_at": row["created_at"],
            # The secret is never returned after registration; the test
            # endpoint uses it server-side for signing.
        }

    @_locked
    def register(self, url: str, events: list | tuple | None = None,
                 secret: str | None = None) -> dict:
        """Register a webhook URL for ``events``.

        :raises ValueError: on a bad URL or an unknown event name.
        """
        url = (url or "").strip()
        if not (url.startswith("http://") or url.startswith("https://")):
            raise ValueError("webhook url must start with http:// or https://")
        _validate_webhook_url(url)
        events = list(events) if events else list(EVENTS)
        for event in events:
            if event not in EVENTS:
                raise ValueError(
                    "unknown event %r; choose from %s" % (event, list(EVENTS)))
        secret = secret or secrets.token_urlsafe(24)
        from src.security.crypto import encrypt_value
        cur = self._conn.execute(
            "INSERT INTO webhooks (url, events, secret, created_at) "
            "VALUES (?, ?, ?, ?)",
            (url, json.dumps(events), encrypt_value(secret),
             self._now()),
        )
        self._conn.commit()
        row = self._conn.execute(
            "SELECT * FROM webhooks WHERE id = ?", (cur.lastrowid,)
        ).fetchone()
        record = self._row_to_public(row)
        # Returned ONCE so the receiver can verify signatures;
        # list/get never carry it again.
        record["secret"] = secret
        return record

    @_locked
    def unregister(self, webhook_id: int) -> bool:
        """Remove a webhook. Returns True when one was removed."""
        cur = self._conn.execute(
            "DELETE FROM webhooks WHERE id = ?", (int(webhook_id),))
        self._conn.commit()
        return cur.rowcount > 0

    @_locked
    def list(self) -> list:
        """All registered webhooks (secrets never included)."""
        rows = self._conn.execute(
            "SELECT * FROM webhooks ORDER BY id DESC").fetchall()
        return [self._row_to_public(r) for r in rows]

    @_locked
    def _with_secrets(self, event: str) -> list:
        """Internal: (url, secret) pairs subscribed to ``event``."""
        rows = self._conn.execute("SELECT url, events, secret FROM webhooks"
                                  ).fetchall()
        from src.security.crypto import decrypt_value
        out = []
        for row in rows:
            try:
                events = json.loads(row["events"] or "[]")
            except (ValueError, TypeError):
                events = []
            if event in events:
                try:
                    secret = decrypt_value(row["secret"])
                except Exception:
                    continue
                out.append((row["url"], secret))
        return out


# ---------------------------------------------------------------------------
# Delivery (stdlib urllib, non-blocking, retry w/ exponential backoff)
# ---------------------------------------------------------------------------

def _deliver(url: str, secret: str, payload: dict) -> bool:
    """POST ``payload`` to ``url``; 3 attempts, exponential backoff.

    Returns True on the first 2xx response. Never raises.
    """
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "antidetect-webhooks/1.0",
        SIGNATURE_HEADER: sign_payload(secret, body),
        "X-Webhook-Timestamp": str(payload.get("at") or ""),
    }
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    # No env proxy: payloads must never transit a proxy (lane7 F3);
    # re-validate at delivery so legacy rows cannot reach metadata.
    try:
        _validate_webhook_url(url)
    except ValueError:
        return False
    _opener = urllib.request.build_opener(
        _NoRedirect, urllib.request.ProxyHandler({}))
    for attempt in range(_MAX_ATTEMPTS):
        try:
            req = urllib.request.Request(url, data=body, headers=headers,
                                         method="POST")
            with _opener.open(req,
                              timeout=_DELIVERY_TIMEOUT_S) as resp:
                if 200 <= resp.status < 300:
                    return True
        except Exception as exc:  # network errors, 4xx/5xx, timeouts
            if attempt == _MAX_ATTEMPTS - 1:
                from urllib.parse import urlsplit
                _parts = urlsplit(url)
                print("[WEBHOOK] delivery to %s://%s failed after "
                      "%d attempts: %s"
                      % (_parts.scheme, _parts.hostname,
                         _MAX_ATTEMPTS, type(exc).__name__))
            else:
                time.sleep(_BACKOFF_BASE_S * (2 ** attempt))
    return False


def fire_event(store: WebhookStore, event: str, payload: dict,
               block: bool = False) -> threading.Thread:
    """Fire ``event`` to every subscribed webhook (daemon thread).

    :param block: when True, deliver synchronously (used by tests and the
        ``/test`` endpoint).
    :returns: the delivery thread.
    """
    body = {
        "event": event,
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    body.update(payload or {})

    def _run():
        for url, secret in store._with_secrets(event):
            _deliver(url, secret, body)

    thread = threading.Thread(target=_run, daemon=True,
                              name="webhook-%s" % event)
    if block:
        _run()
    else:
        thread.start()
    return thread


# ---------------------------------------------------------------------------
# Process-wide dispatcher used by the ``on_profile_*`` hooks
# ---------------------------------------------------------------------------

_dispatcher: WebhookStore | None = None
_dispatcher_lock = threading.Lock()


def get_dispatcher(db_path: str | None = None) -> WebhookStore:
    """Process-wide dispatcher, keyed by resolved DB path so a
    data-home switch/restore never serves a stale store (lane1)."""
    global _dispatcher
    wanted = db_path or _api_db_path()
    with _dispatcher_lock:
        if _dispatcher is None or _dispatcher.db_path != wanted:
            _dispatcher = WebhookStore(wanted)
        return _dispatcher


def dispatch(event: str, profile_name: str, extra: dict | None = None,
             block: bool = False) -> threading.Thread | None:
    """Fire ``event`` for ``profile_name`` through the shared dispatcher.

    Never raises — webhook delivery must not break the profile lifecycle.
    """
    try:
        store = get_dispatcher()
        payload = {"profile": profile_name}
        if extra:
            payload.update(extra)
        return fire_event(store, event, payload, block=block)
    except Exception as exc:
        print("[WEBHOOK] dispatch error for event %s: %s" % (event, exc))
        return None
