"""Hosted (remote) MCP server — the dashboard serves MCP itself at ``/mcp``.

Unlike ``agent/mcp_server.py`` (a stdio script an agent runs locally),
this server is built into the dashboard: any MCP-capable AI connects
with just the dashboard URL + its own API key — nothing to install:

    POST/GET  /mcp     Authorization: Bearer <api-key>

Transport: MCP streamable HTTP, stateless + JSON responses (no session
state on the server, so every request stands alone). Tools are the same
set as ``agent/mcp_server.py`` and are implemented by calling the v1
API's own handler functions (``src.api.v1``) directly — one code path
for REST and MCP, including the drive registry and the running-profile
guards.

Auth model (two layers, mirroring ``/api/v1``):
- :class:`_BearerGuardMiddleware` sits in front of the MCP app: it
  verifies the Bearer key against the shared API-key store (401 when
  missing/invalid/revoked) and stashes the key record in a contextvar.
- Every tool then enforces the same scope as its REST twin
  (read/write/launch/drive) via :func:`_require` and fails with a
  clear error when the key lacks it.

Wiring: :func:`mount_mcp` is called by ``src.gui.server.create_app``
after ``src.api.mount_api``; the parent app's lifespan must run
``server.session_manager.run()`` (FastMCP requirement — a mounted
sub-app's own lifespan never runs). The dashboard's Bearer-bypass
middleware (``src.api``) treats ``/mcp`` like ``/api/v1`` so no
dashboard session cookie is needed.
"""

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import contextvars
import json

import anyio
from fastapi import HTTPException
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import ValidationError
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route

from src.api import keys as _keys
from src.api import v1 as _v1

#: The verified API-key record for the request currently being served.
_current_key: contextvars.ContextVar = contextvars.ContextVar(
    "mcp_host_api_key", default=None)


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------

class _BearerGuardMiddleware:
    """Pure-ASGI guard in front of the MCP app.

    Verifies ``Authorization: Bearer <key>`` against the shared API-key
    store; on success the key record is stashed in :data:`_current_key`
    for the per-tool scope checks. Anything else gets a 401 JSON body
    (MCP clients never see the dashboard's login redirect).
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in scope.get("headers", [])
        }
        auth = headers.get("authorization", "")
        record = None
        if auth.lower().startswith("bearer "):
            try:
                record = _v1.get_key_store().verify_bearer(auth[7:].strip())
            except Exception:
                record = None
        if record is None:
            resp = JSONResponse(
                {"error": "invalid or missing API key "
                          "(Authorization: Bearer <key>)"},
                status_code=401)
            await resp(scope, receive, send)
            return
        token = _current_key.set(record)
        try:
            await self.app(scope, receive, send)
        finally:
            _current_key.reset(token)


def _require(scope: str) -> dict:
    """Return the current request's key record, enforcing ``scope``.

    Raises RuntimeError (surfaced to the MCP client as a tool error)
    when no verified key is present or the scope is missing.
    """
    record = _current_key.get()
    if record is None:
        raise RuntimeError(
            "unauthorized: a valid API key is required "
            "(Authorization: Bearer <key>)")
    if not _keys.has_scope(record.get("scopes"), scope):
        raise RuntimeError(
            "API key %r lacks required scope %r"
            % (record.get("name"), scope))
    return record


async def _run(scope: str, fn, *args):
    """Scope-check, then run one v1 handler off the event loop.

    HTTPExceptions from the v1 handlers become plain tool errors with
    the same message the REST API would have returned.
    """
    _require(scope)
    try:
        result = await anyio.to_thread.run_sync(lambda: fn(*args))
    except HTTPException as exc:
        raise RuntimeError(str(exc.detail)) from exc
    return json.dumps(result, indent=1)


async def _drive(name: str, cmd: dict):
    body = _v1.DriveCommandBody(**cmd)
    return await _run(_keys.SCOPE_DRIVE, _v1.v1_drive_cmd, name, body)


# ---------------------------------------------------------------------------
# Server construction
# ---------------------------------------------------------------------------

def build_mcp_server() -> FastMCP:
    """Build the hosted FastMCP server (tools bound to the v1 handlers)."""
    server = FastMCP(
        "antidetect-browser",
        instructions=(
            "Operate the owner's antidetect browser: create, edit, "
            "launch and delete profiles, and drive a profile's browser "
            "(drive_open, then drive_goto/click/fill/type/content/"
            "screenshot/eval, then drive_close) to manage its accounts "
            "and publish content. Never invent profile names — call "
            "list_profiles first. If a site asks for phone verification "
            "or a CAPTCHA, stop and tell the user that step is theirs."),
        stateless_http=True,
        json_response=True,
        # The app is mounted at /mcp by mount_mcp(); the inner route
        # must be "/" so the public path is exactly /mcp.
        streamable_http_path="/",
        # The dashboard is reached by design via Tailscale / tunnel
        # hostnames, so the SDK's localhost-only DNS-rebinding guard
        # would reject every real client. The Bearer key (verified by
        # _BearerGuardMiddleware on every request) is the auth
        # boundary — the same posture as the /api/v1 REST API.
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=False),
    )

    # -- profiles -----------------------------------------------------

    @server.tool()
    async def list_profiles() -> str:
        """List all browser profiles with their launch status."""
        return await _run(_keys.SCOPE_READ, _v1.v1_list_profiles)

    @server.tool()
    async def create_profile(name: str, os: str = "windows",
                             proxy_name: str = "",
                             client_tag: str = "") -> str:
        """Create a new profile. proxy_name optionally attaches a saved
        proxy."""
        body = _v1.ProfileCreateBody(
            name=name, os=os,
            proxy_name=proxy_name or None,
            client_tag=client_tag or None)
        return await _run(_keys.SCOPE_WRITE, _v1.v1_create_profile, body)

    @server.tool()
    async def edit_profile(name: str, fields_json: str) -> str:
        """Edit a profile. `fields_json` is a JSON object of fields to
        change (same fields as the dashboard edit): e.g.
        {"client_tag": "client-a", "proxy_name": "my-proxy"} —
        proxy_name "" detaches the proxy;
        {"custom_proxy": {"type": "socks5", "host": "1.2.3.4",
        "port": 1080}} sets a raw proxy; also os, engine, group_name,
        timezone, locale, user_agent, screen_width/screen_height,
        fingerprint modes and {"regenerate_fingerprint": true}.
        Refused while the profile runs."""
        try:
            fields = json.loads(fields_json)
        except ValueError as exc:
            raise RuntimeError("fields_json is not valid JSON: %s" % exc)
        if not isinstance(fields, dict):
            raise RuntimeError("fields_json must be a JSON object")
        try:
            body = _v1.ProfileEditBody(**fields)
        except ValidationError as exc:
            raise RuntimeError("invalid edit fields: %s" % exc)
        return await _run(_keys.SCOPE_WRITE, _v1.v1_edit_profile,
                          name, body)

    @server.tool()
    async def delete_profile(name: str) -> str:
        """Permanently delete a profile (refused while it is running)."""
        return await _run(_keys.SCOPE_WRITE, _v1.v1_delete_profile, name)

    @server.tool()
    async def launch_profile(name: str) -> str:
        """Launch a profile's browser from the dashboard (normal
        window)."""
        return await _run(_keys.SCOPE_LAUNCH, _v1.v1_launch_profile, name)

    @server.tool()
    async def stop_profile(name: str) -> str:
        """Stop a dashboard-launched profile's browser."""
        return await _run(_keys.SCOPE_LAUNCH, _v1.v1_stop_profile, name)

    @server.tool()
    async def profile_status(name: str) -> str:
        """Launch status of one profile (starting/running/stopped/...)."""
        return await _run(_keys.SCOPE_READ, _v1.v1_profile_status, name)

    # -- full session import (live AdsPower on the dashboard's PC) ------

    @server.tool()
    async def list_adspower_profiles() -> str:
        """List the profiles in the AdsPower app running on the
        dashboard's PC (id, profile number, name, group, running) —
        the candidates for import_adspower_full_session. Fails with a
        plain-language error when AdsPower is not open there or its
        Local API is off."""
        return await _run(_keys.SCOPE_READ,
                          _v1.v1_list_adspower_profiles)

    @server.tool()
    async def import_adspower_full_session(profile_id: str = "",
                                           profile_no: str = "") -> str:
        """Import one live AdsPower profile into this app WITH its
        logins and open tabs (full session migration, Chromium engine).
        Pass profile_id (or profile_no) from list_adspower_profiles.
        Creates a NEW profile here — it refuses when the name already
        exists and never overwrites. The result is counts only (tabs /
        cookies / sites) — session values are never returned. Some
        sites may still ask the user to verify again afterwards."""
        body = _v1.FullSessionImportBody(
            profile_id=profile_id or None,
            profile_no=profile_no or None)
        return await _run(_keys.SCOPE_WRITE,
                          _v1.v1_full_session_import, body)

    # -- drive sessions -------------------------------------------------

    @server.tool()
    async def drive_open(name: str) -> str:
        """Open an agent drive session for a profile: launches its
        browser under your control so you can use drive_goto /
        drive_click / ... on it. The profile must not already be
        running in the dashboard."""
        return await _run(_keys.SCOPE_DRIVE, _v1.v1_drive_open, name)

    @server.tool()
    async def drive_close(name: str) -> str:
        """Close the drive session and its browser."""
        return await _run(_keys.SCOPE_DRIVE, _v1.v1_drive_close, name)

    @server.tool()
    async def drive_goto(name: str, url: str) -> str:
        """Navigate the driven browser to a URL. Returns final URL +
        title."""
        return await _drive(name, {"action": "goto", "url": url})

    @server.tool()
    async def drive_click(name: str, selector: str) -> str:
        """Click an element (CSS selector) in the driven browser."""
        return await _drive(name, {"action": "click", "selector": selector})

    @server.tool()
    async def drive_fill(name: str, selector: str, text: str) -> str:
        """Set a form field's value (fast, no keystrokes)."""
        return await _drive(
            name, {"action": "fill", "selector": selector, "text": text})

    @server.tool()
    async def drive_type(name: str, selector: str, text: str) -> str:
        """Type text into a field with real keystrokes (human-like)."""
        return await _drive(
            name, {"action": "type", "selector": selector, "text": text})

    @server.tool()
    async def drive_press(name: str, key: str) -> str:
        """Press a keyboard key, e.g. 'Enter', 'Tab', 'Escape'."""
        return await _drive(name, {"action": "press", "key": key})

    @server.tool()
    async def drive_wait_for(name: str, selector: str) -> str:
        """Wait until an element appears on the page."""
        return await _drive(
            name, {"action": "wait_for", "selector": selector})

    @server.tool()
    async def drive_content(name: str) -> str:
        """Read the current page: URL, title and visible text."""
        return await _drive(name, {"action": "content"})

    @server.tool()
    async def drive_screenshot(name: str) -> str:
        """Screenshot the driven browser. The result JSON carries the
        PNG as base64 in `screenshot_b64` (the browser runs on the
        server, so there is no local file path)."""
        return await _drive(name, {"action": "screenshot"})

    @server.tool()
    async def drive_eval(name: str, script: str) -> str:
        """Run JavaScript in the page and return its (JSON-able)
        result. Use for anything the other drive tools cannot
        express."""
        return await _drive(name, {"action": "eval", "script": script})

    return server


# ---------------------------------------------------------------------------
# Mounting
# ---------------------------------------------------------------------------

class _BarePathForwarder:
    """Forward the bare ``/mcp`` path to the MCP app as ``/``.

    Starlette's ``Mount("/mcp")`` only matches ``/mcp/...`` — a request
    for exactly ``/mcp`` falls through to the next route (in the
    dashboard: the static mount, which answers POSTs with 405). MCP
    clients connect to the bare path, so it gets its own exact Route
    that rewrites the path exactly like the Mount would have.
    """

    def __init__(self, app, prefix: str):
        self.app = app
        self.prefix = prefix

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            scope = dict(scope)
            scope["root_path"] = scope.get("root_path", "") + self.prefix
            scope["path"] = "/"
        await self.app(scope, receive, send)


def mount_mcp(app) -> FastMCP:
    """Mount the hosted MCP server on a FastAPI app at ``/mcp``.

    Two route entries are inserted BEFORE the app's first existing
    Mount (the dashboard's "/" static mount) — Starlette matches in
    order and the static mount would otherwise swallow /mcp:

    - an exact ``Route("/mcp")`` forwarding to the MCP app (the Mount
      alone never matches the bare path — see _BarePathForwarder), and
    - a ``Mount("/mcp")`` for ``/mcp/...`` subpaths (e.g. ``/mcp/``).

    The FastMCP instance is stored on ``app.state.mcp_server``; the
    parent app's lifespan MUST run ``server.session_manager.run()``
    (see src/gui/server.py).
    """
    server = build_mcp_server()
    guarded = _BearerGuardMiddleware(server.streamable_http_app())
    routes = app.router.routes
    mount_idx = next(
        (i for i, r in enumerate(routes) if isinstance(r, Mount)),
        len(routes))
    routes.insert(mount_idx, Mount("/mcp", app=guarded))
    routes.insert(mount_idx,
                  Route("/mcp", endpoint=_BarePathForwarder(guarded, "/mcp")))
    app.state.mcp_server = server
    return server
