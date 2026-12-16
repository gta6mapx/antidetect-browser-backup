"""External automation API package (``/api/v1`` + webhooks).

Pattern learned from J1BON/BZ-Browser (MIT,
https://github.com/j1bon/bz-browser); implementation is original.

Public surface
--------------
- :func:`mount_api` — mount the v1 router and the Bearer-bypass middleware
  on the GUI's FastAPI app. The GUI's own session auth stays the default;
  only ``/api/v1/*`` (and ``/mcp``, the hosted MCP server) requests
  carrying ``Authorization: Bearer <key>`` skip the session check. The
  bypass middleware verifies the key itself and stamps an internal auth
  context (``request.state.auth_via = "api_key"``) that the GUI session
  middleware recognises only on ``/api/v1/*`` + ``/mcp`` (Phase 5 / D9:
  no borrowed admin session cookie — a path trick cannot turn an API key
  into a dashboard admin). The v1 router enforces the key's scopes
  itself, and its key/webhook-management endpoints reject any request that
  arrived via Bearer (``request.state.api_key`` marker) — an external key
  can never mint new keys.
- :func:`on_profile_launched`, :func:`on_profile_stopped`,
  :func:`on_profile_failed` — webhook fire hooks. Wire these into the
  profile lifecycle (launch success / stop / launch failure) so external
  automation receives ``profile.launched`` / ``profile.stopped`` /
  ``profile.failed`` events.
"""

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from src.api import adspower_compat, keys, v1, webhooks

__all__ = [
    "adspower_compat", "keys", "v1", "webhooks",
    "mount_api",
    "on_profile_launched", "on_profile_stopped", "on_profile_failed",
]


# ---------------------------------------------------------------------------
# Webhook fire hooks (server calls these from the profile lifecycle)
# ---------------------------------------------------------------------------

def on_profile_launched(name: str) -> None:
    """Fire ``profile.launched`` — call after a profile's browser is up."""
    webhooks.dispatch(webhooks.EVENT_PROFILE_LAUNCHED, name)


def on_profile_stopped(name: str) -> None:
    """Fire ``profile.stopped`` — call after a profile's browser is closed."""
    webhooks.dispatch(webhooks.EVENT_PROFILE_STOPPED, name)


def on_profile_failed(name: str, error: str) -> None:
    """Fire ``profile.failed`` — call when a profile launch fails."""
    webhooks.dispatch(webhooks.EVENT_PROFILE_FAILED, name,
                      extra={"error": str(error)[:500]})


# ---------------------------------------------------------------------------
# Mount helper
# ---------------------------------------------------------------------------

_bearer_store: keys.ApiKeyStore | None = None
_bearer_failures: dict = {}
import threading as _threading
import time as _time
_bearer_lock = _threading.Lock()


def _bearer_key_store() -> keys.ApiKeyStore:
    """Shared ApiKeyStore, keyed by resolved DB path (lane1)."""
    global _bearer_store
    wanted = keys._api_db_path()
    if _bearer_store is None or _bearer_store.db_path != wanted:
        _bearer_store = keys.ApiKeyStore(wanted)
    return _bearer_store


_BEARER_MAX_FAILURES = 30
_BEARER_WINDOW_S = 60


def _bearer_throttled(ip):
    now = _time.time()
    with _bearer_lock:
        hits = [t for t in _bearer_failures.get(ip, [])
                if now - t < _BEARER_WINDOW_S]
        _bearer_failures[ip] = hits
        return len(hits) >= _BEARER_MAX_FAILURES


def _bearer_failed(ip):
    """Record one invalid-key attempt; True when now throttled.

    Failures past the budget are NOT appended: the list stays capped
    at the budget (a flood cannot grow it without bound) and the
    window still expires from the recorded attempts.
    """
    now = _time.time()
    with _bearer_lock:
        if len(_bearer_failures) > 4096:
            _bearer_failures.clear()
        hits = [t for t in _bearer_failures.get(ip, [])
                if now - t < _BEARER_WINDOW_S]
        if len(hits) < _BEARER_MAX_FAILURES:
            hits.append(now)
        _bearer_failures[ip] = hits
        return len(hits) >= _BEARER_MAX_FAILURES


def _audit(request, response):
    """Activity-log mutating API-key/compat ops (lane7 F5)."""
    try:
        if request.method in ("GET", "HEAD", "OPTIONS"):
            return
        if getattr(response, "status_code", 500) >= 400:
            return
        via = getattr(request.state, "auth_via", None)
        if via not in ("api_key", "compat"):
            return
        record = getattr(request.state, "api_key", None) or {}
        actor = ("api-key:%s" % record.get("id")
                 if via == "api_key" else "adspower-compat")
        from src.team.activity import ActivityLog
        ActivityLog().record(
            actor, "api.%s" % request.method.lower(),
            request.url.path)
    except Exception:
        pass


async def _bearer_bypass_middleware(request, call_next):
    """Verify ``Authorization: Bearer`` on ``/api/v1/*`` and let it through.

    Steps: (1) non-/api/v1/ requests, or /api/v1/ without a Bearer header,
    pass through untouched (dashboard session flow). (2) With a Bearer
    header, the key is verified here; invalid keys get an immediate 401.
    (3) Valid keys are stashed on ``request.state.api_key`` with
    ``auth_via="api_key"``; the GUI session middleware honours that
    internal context only on /api/v1/* + /mcp (D9).

    ``/mcp`` (the hosted MCP server, ``src/mcp_host.py``) is treated the
    same way, with one difference: MCP clients have no dashboard-session
    fallback, so a missing Bearer header is answered 401 here instead of
    falling through to the session middleware's login redirect.
    """
    path = request.url.path
    auth = request.headers.get("authorization", "")
    # AdsPower-compat facade (src/api/adspower_compat.py): unauthenticated
    # by ecosystem design, so its own gate (opt-in toggle default OFF,
    # loopback client + Host, Origin/CSRF checks) runs HERE. Only a
    # request that passes the gate gets the internal compat auth
    # context (D9 — no borrowed admin cookie), recognised by the GUI
    # middleware only on the exact compat routes. Any dashboard
    # cookie the caller sent is stripped so it cannot ride along.
    if adspower_compat.is_compat_path(path):
        refused = adspower_compat.gate_check(request)
        if refused is not None:
            return refused
        request.state.auth_via = "compat"
        request.scope["headers"] = [
            (k, v) for k, v in request.scope.get("headers", [])
            if k.lower() != b"cookie"]
        response = await call_next(request)
        _audit(request, response)
        return response
    is_mcp = path == "/mcp" or path.startswith("/mcp/")
    if is_mcp and not auth.lower().startswith("bearer "):
        return JSONResponse(
            {"error": "API key required (Authorization: Bearer <key>)"},
            status_code=401)
    if not ((path.startswith("/api/v1/") or is_mcp)
            and auth.lower().startswith("bearer ")):
        return await call_next(request)

    token = auth[7:].strip()
    client_ip = request.client.host if request.client else "?"
    # Verify BEFORE throttling (lane6): the throttle counts invalid
    # attempts only and must never lock out a valid key holder.
    # Checking the budget first let anyone sharing the client IP
    # (loopback / tunnel / NAT — the normal deployment here) DoS the
    # real key with 30 bad attempts. Verification is an indexed
    # SHA-256 lookup, cheap enough to run first; a success does not
    # clear the failure budget, so legitimate traffic cannot reset
    # an attacker's throttle either.
    try:
        record = _bearer_key_store().verify_bearer(token)
    except Exception:
        record = None
    if record is None:
        if _bearer_throttled(client_ip):
            return JSONResponse(
                {"error": "too many invalid API key attempts; "
                          "retry in 60s"}, status_code=429)
        _bearer_failed(client_ip)
        return JSONResponse({"error": "invalid or revoked API key"},
                            status_code=401)
    # Marker read by v1.require_bearer (skip re-verify) and
    # v1.require_dashboard_admin (reject Bearer outright).
    request.state.api_key = record
    request.state.auth_via = "api_key"
    # Strip any dashboard cookie: the API key is the only credential
    # on this request, so nothing can ride along into handlers.
    request.scope["headers"] = [
        (k, v) for k, v in request.scope.get("headers", [])
        if k.lower() != b"cookie"]
    response = await call_next(request)
    _audit(request, response)
    return response


def mount_api(app, profile_manager_getter, *,
              launch_profile=None, stop_profile=None,
              profile_status=None, profile_view=None,
              browser_launcher=None):
    """Mount the external API on a FastAPI app.

    Args:
        app: the FastAPI application (from ``src.gui.server.create_app``).
        profile_manager_getter: zero-arg callable returning the live
            :class:`src.profiles.manager.ProfileManager`.
        launch_profile: optional ``fn(name) -> status`` that starts a
            profile's browser via the server's own lifecycle (shares the
            dashboard's ``_running`` registry). When omitted,
            ``POST /api/v1/profiles/{name}/launch`` answers 503.
        stop_profile: optional ``fn(name) -> status`` that stops a profile.
        profile_status: optional ``fn(name) -> str`` launch status lookup.
        profile_view: optional ``fn(persona) -> dict`` profile serializer.

    Returns:
        The mounted ``APIRouter``.
    """
    v1.configure(v1.ApiContext(
        profile_manager_getter,
        launch_profile=launch_profile,
        stop_profile=stop_profile,
        profile_status=profile_status,
        profile_view=profile_view,
        browser_launcher=browser_launcher,
    ))
    adspower_compat.configure(adspower_compat.CompatContext(
        profile_manager_getter,
        launch_profile=launch_profile,
        stop_profile=stop_profile,
        profile_status=profile_status,
        browser_launcher=browser_launcher,
        drive_registry_getter=v1.get_drive_registry,
    ))
    # NOTE: FastAPI >= 0.142 changed include_router() to a lazy
    # _IncludedRouter that does not resolve routes (all /api/v1/* 404).
    # Register the routes directly, BEFORE the "/" static Mount —
    # Starlette matches in order and the Mount would swallow /api/v1/*.
    from starlette.routing import Mount
    mount_idx = next(
        (i for i, r in enumerate(app.router.routes)
         if isinstance(r, Mount)), len(app.router.routes))
    for j, route in enumerate(v1.router.routes):
        app.router.routes.insert(mount_idx + j, route)
    # AdsPower-compat facade routes (incl. the admin toggle endpoint),
    # also before the static Mount. The facade gate runs in the
    # middleware below + again in each handler.
    mount_idx += len(v1.router.routes)
    for j, route in enumerate(adspower_compat.router.routes):
        app.router.routes.insert(mount_idx + j, route)
    # Added LAST so it runs FIRST (Starlette middleware ordering) — the
    # Bearer check must precede the session middleware's 401/302.
    app.add_middleware(BaseHTTPMiddleware, dispatch=_bearer_bypass_middleware)
    return v1.router
