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
from mcp.types import ToolAnnotations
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
            # Same failure throttle as /api/v1 (lane6), shared
            # counters: in the dashboard app the Bearer-bypass
            # middleware answers invalid keys before this guard runs,
            # so this only bites when the MCP app is mounted alone.
            # Verify-first above means a valid key is never throttled.
            status = 401
            if auth.lower().startswith("bearer "):
                try:
                    from src import api as _api_pkg
                    client = scope.get("client") or ("?",)
                    if _api_pkg._bearer_throttled(client[0]):
                        status = 429
                    else:
                        _api_pkg._bearer_failed(client[0])
                except Exception:
                    status = 401
            resp = JSONResponse(
                {"error": "too many invalid API key attempts; "
                          "retry in 60s" if status == 429 else
                          "invalid or missing API key "
                          "(Authorization: Bearer <key>)"},
                status_code=status)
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
    record = _require(scope)
    _v1.current_api_key.set(record)
    try:
        result = await anyio.to_thread.run_sync(lambda: fn(*args))
    except HTTPException as exc:
        # Redact credential-shaped text a downstream message may
        # carry; never echo a submitted secret back (lane6).
        raise RuntimeError(
            _v1.redact_error_text(exc.detail)) from None
    except ValidationError as exc:
        # Field/msg only — never echo submitted input (cookie
        # values rode the raw ValidationError, lane1).
        raise RuntimeError("invalid request: %s"
                           % _v1.safe_validation_text(exc)) from None
    return json.dumps(result, indent=1)


def _make_body(model, **kwargs):
    """Build a v1 request body, sanitising validation errors.

    Tool functions construct bodies outside :func:`_run`; a raw
    ValidationError there echoes ``input_value`` (proxy password,
    typed text, storage items) into the MCP client transcript.
    """
    try:
        return model(**kwargs)
    except ValidationError as exc:
        raise RuntimeError("invalid request: %s"
                           % _v1.safe_validation_text(exc)) from None


async def _drive(name: str, cmd: dict):
    body = _make_body(_v1.DriveCommandBody, **cmd)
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

    # Tool annotations (readOnly/destructive/openWorld hints) come
    # from the canonical table so hosted/local/REST never disagree.
    _annotations = {
        row["name"]: ToolAnnotations(
            readOnlyHint=bool(row.get("read_only")),
            destructiveHint=bool(row.get("destructive")),
            openWorldHint=bool(row.get("open_world")))
        for row in _v1.MCP_TOOL_TABLE}

    def tool(name):
        return server.tool(annotations=_annotations.get(name))

    # -- profiles -----------------------------------------------------

    @tool("list_profiles")
    async def list_profiles() -> str:
        """List all browser profiles with their launch status."""
        return await _run(_keys.SCOPE_READ, _v1.v1_list_profiles)

    @tool("create_profile")
    async def create_profile(name: str, os: str = "windows",
                             proxy_name: str = "",
                             client_tag: str = "") -> str:
        """Create a new profile. proxy_name optionally attaches a saved
        proxy."""
        body = _make_body(_v1.ProfileCreateBody,
            name=name, os=os,
            proxy_name=proxy_name or None,
            client_tag=client_tag or None)
        return await _run(_keys.SCOPE_WRITE, _v1.v1_create_profile, body)

    @tool("edit_profile")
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
        body = _make_body(_v1.ProfileEditBody, **fields)
        return await _run(_keys.SCOPE_WRITE, _v1.v1_edit_profile,
                          name, body)

    @tool("delete_profile")
    async def delete_profile(name: str) -> str:
        """Permanently delete a profile (refused while it is running)."""
        return await _run(_keys.SCOPE_WRITE, _v1.v1_delete_profile, name)

    @tool("launch_profile")
    async def launch_profile(name: str) -> str:
        """Launch a profile's browser from the dashboard (normal
        window)."""
        return await _run(_keys.SCOPE_LAUNCH, _v1.v1_launch_profile, name)

    @tool("stop_profile")
    async def stop_profile(name: str) -> str:
        """Stop a dashboard-launched profile's browser."""
        return await _run(_keys.SCOPE_LAUNCH, _v1.v1_stop_profile, name)

    @tool("profile_status")
    async def profile_status(name: str) -> str:
        """Launch status of one profile (starting/running/stopped/...)."""
        return await _run(_keys.SCOPE_READ, _v1.v1_profile_status, name)

    @tool("get_profile")
    async def get_profile(name: str) -> str:
        """One profile's public view (never proxy password/cookies)."""
        return await _run(_keys.SCOPE_READ, _v1.v1_get_profile, name)

    @tool("create_profiles_bulk")
    async def create_profiles_bulk(pattern: str, count: int,
                                   os: str = "windows",
                                   proxy_names_json: str = "[]",
                                   proxy_mode: str = "order",
                                   client_tag: str = "",
                                   engine: str = "") -> str:
        """Bulk-create profiles: pattern must contain {n} (e.g.
        'fb-{n}'), count 1-100. proxy_names_json is a JSON list of
        saved proxy names; order mode refuses fewer proxies than
        profiles (no shared exit IPs), random picks with replacement.
        Existing names are skipped."""
        try:
            proxy_names = json.loads(proxy_names_json or "[]")
        except ValueError as exc:
            raise RuntimeError("proxy_names_json is not valid JSON: %s" % exc)
        body = _make_body(_v1.BulkCreateBody,
            pattern=pattern, count=count, os=os, engine=engine or None,
            client_tag=client_tag or None, proxy_names=proxy_names,
            proxy_mode=proxy_mode)
        return await _run(_keys.SCOPE_WRITE,
                          _v1.v1_create_profiles_bulk, body)

    @tool("clone_profile")
    async def clone_profile(name: str, new_name: str,
                            proxy_name: str = "") -> str:
        """Clone a profile's configuration with a FRESH fingerprint
        identity. Cookies/startup tabs are never copied and the
        source proxy is not shared unless proxy_name is given."""
        body = _make_body(_v1.CloneBody, new_name=new_name,
                             proxy_name=proxy_name or None)
        return await _run(_keys.SCOPE_WRITE, _v1.v1_clone_profile,
                          name, body)

    @tool("list_extensions")
    async def list_extensions(name: str) -> str:
        """List a profile's extensions (read-only; install is an
        operator dashboard action, never an agent one)."""
        return await _run(_keys.SCOPE_READ, _v1.v1_list_extensions, name)

    @tool("set_proxies")
    async def set_proxies(profiles_json: str, proxy_names_json: str,
                          mode: str = "order") -> str:
        """Assign saved proxies to profiles from a pool. Both args are
        JSON lists. Order mode refuses fewer proxies than profiles;
        random picks with replacement. Running profiles are reported
        per-item and left unchanged."""
        try:
            profiles = json.loads(profiles_json)
            proxy_names = json.loads(proxy_names_json)
        except ValueError as exc:
            raise RuntimeError("profiles/proxy_names must be JSON lists: %s"
                               % exc)
        body = _make_body(_v1.SetProxiesBody, profiles=profiles,
                                  proxy_names=proxy_names, mode=mode)
        return await _run(_keys.SCOPE_WRITE, _v1.v1_set_proxies, body)

    @tool("check_proxy")
    async def check_proxy(proxy_name: str) -> str:
        """Health-check a saved proxy: protocol, exit IP, latency.
        The proxy password is never returned."""
        return await _run(_keys.SCOPE_WRITE, _v1.v1_check_proxy, proxy_name)

    @tool("check_profile_ip")
    async def check_profile_ip(name: str) -> str:
        """Geo cross-check: the profile proxy's exit country vs its
        timezone/locale (ok/warn/fail + warnings)."""
        return await _run(_keys.SCOPE_WRITE, _v1.v1_check_profile_ip, name)

    @tool("check_fingerprint")
    async def check_fingerprint(name: str) -> str:
        """Live fingerprint leak probe on the profile's drive session
        (drive_open first): UA/platform/touch/timezone/language/
        WebGL/WebRTC readback vs persona, ok/warn/fail verdict."""
        return await _run(_keys.SCOPE_DRIVE, _v1.v1_check_fingerprint, name)

    # -- full session import (live AdsPower on the dashboard's PC) ------

    @tool("list_adspower_profiles")
    async def list_adspower_profiles() -> str:
        """List the profiles in the AdsPower app running on the
        dashboard's PC (id, profile number, name, group, running) —
        the candidates for import_adspower_full_session. Fails with a
        plain-language error when AdsPower is not open there or its
        Local API is off."""
        return await _run(_keys.SCOPE_WRITE,
                          _v1.v1_list_adspower_profiles)

    @tool("import_adspower_full_session")
    async def import_adspower_full_session(profile_id: str = "",
                                           profile_no: str = "") -> str:
        """Import one live AdsPower profile into this app WITH its
        logins and open tabs (full session migration, Chromium engine).
        Pass profile_id (or profile_no) from list_adspower_profiles.
        Creates a NEW profile here — it refuses when the name already
        exists and never overwrites. The result is counts only (tabs /
        cookies / sites) — session values are never returned. Some
        sites may still ask the user to verify again afterwards."""
        body = _make_body(_v1.FullSessionImportBody,
            profile_id=profile_id or None,
            profile_no=profile_no or None)
        return await _run(_keys.SCOPE_WRITE,
                          _v1.v1_full_session_import, body)

    # -- drive sessions -------------------------------------------------

    @tool("drive_open")
    async def drive_open(name: str) -> str:
        """Open an agent drive session for a profile: launches its
        browser under your control so you can use drive_goto /
        drive_click / ... on it. The profile must not already be
        running in the dashboard."""
        return await _run(_keys.SCOPE_DRIVE, _v1.v1_drive_open, name)

    @tool("drive_close")
    async def drive_close(name: str) -> str:
        """Close the drive session and its browser."""
        return await _run(_keys.SCOPE_DRIVE, _v1.v1_drive_close, name)

    @tool("drive_goto")
    async def drive_goto(name: str, url: str,
                         changes: bool = False) -> str:
        """Navigate the driven browser to a URL (http/https only).
        Returns final URL + title; changes=true attaches an
        added/removed element diff."""
        cmd = {"action": "goto", "url": url}
        if changes:
            cmd["changes"] = True
        return await _drive(name, cmd)

    @tool("drive_click")
    async def drive_click(name: str, selector: str,
                          changes: bool = False) -> str:
        """Click an element (CSS selector or snapshot ref e12).
        changes=true attaches an added/removed element diff."""
        cmd = {"action": "click", "selector": selector}
        if changes:
            cmd["changes"] = True
        return await _drive(name, cmd)

    @tool("drive_fill")
    async def drive_fill(name: str, selector: str, text: str) -> str:
        """Set a form field's value (fast, no keystrokes)."""
        return await _drive(
            name, {"action": "fill", "selector": selector, "text": text})

    @tool("drive_type")
    async def drive_type(name: str, selector: str, text: str) -> str:
        """Type text into a field with real keystrokes (human-like)."""
        return await _drive(
            name, {"action": "type", "selector": selector, "text": text})

    @tool("drive_press")
    async def drive_press(name: str, key: str) -> str:
        """Press a keyboard key, e.g. 'Enter', 'Tab', 'Escape'."""
        return await _drive(name, {"action": "press", "key": key})

    @tool("drive_wait_for")
    async def drive_wait_for(name: str, selector: str) -> str:
        """Wait until an element appears on the page."""
        return await _drive(
            name, {"action": "wait_for", "selector": selector})

    @tool("drive_content")
    async def drive_content(name: str) -> str:
        """Read the current page: URL, title and visible text."""
        return await _drive(name, {"action": "content"})

    @tool("drive_screenshot")
    async def drive_screenshot(name: str) -> str:
        """Screenshot the driven browser. The result JSON carries the
        PNG as base64 in `screenshot_b64` (the browser runs on the
        server, so there is no local file path)."""
        return await _drive(name, {"action": "screenshot"})

    @tool("drive_eval")
    async def drive_eval(name: str, script: str) -> str:
        """Run JavaScript in the page and return its (JSON-able)
        result. Use for anything the other drive tools cannot
        express."""
        return await _drive(name, {"action": "eval", "script": script})

    # -- drive surface expansion (#11) ----------------------------------

    @tool("drive_snapshot")
    async def drive_snapshot(name: str) -> str:
        """Accessibility snapshot + compact elements with refs
        (e1, e2, ...) usable as selectors in click/fill/type/drag."""
        return await _drive(name, {"action": "snapshot"})

    @tool("drive_back")
    async def drive_back(name: str) -> str:
        """Go back one page in the driven browser."""
        return await _drive(name, {"action": "back"})

    @tool("drive_forward")
    async def drive_forward(name: str) -> str:
        """Go forward one page in the driven browser."""
        return await _drive(name, {"action": "forward"})

    @tool("drive_tabs")
    async def drive_tabs(name: str) -> str:
        """List open tabs (index, url, title, active) in the drive session."""
        return await _drive(name, {"action": "tabs"})

    @tool("drive_tab_new")
    async def drive_tab_new(name: str, url: str = "") -> str:
        """Open a new tab (optionally at url) and switch to it."""
        cmd = {"action": "tab_new"}
        if url:
            cmd["url"] = url
        return await _drive(name, cmd)

    @tool("drive_tab_select")
    async def drive_tab_select(name: str, index: int) -> str:
        """Switch the drive session to the tab at index (see drive_tabs)."""
        return await _drive(name, {"action": "tab_select", "index": index})

    @tool("drive_tab_close")
    async def drive_tab_close(name: str, index: int = -1) -> str:
        """Close a tab by index (default: the active tab)."""
        cmd = {"action": "tab_close"}
        if index >= 0:
            cmd["index"] = index
        return await _drive(name, cmd)

    @tool("drive_scroll")
    async def drive_scroll(name: str, dy: float = 600,
                           selector: str = "") -> str:
        """Humanized scroll by dy pixels, or scroll a selector into view."""
        cmd = {"action": "scroll", "dy": dy}
        if selector:
            cmd["selector"] = selector
        return await _drive(name, cmd)

    @tool("drive_hover")
    async def drive_hover(name: str, selector: str) -> str:
        """Hover an element (CSS selector) in the driven browser."""
        return await _drive(name, {"action": "hover", "selector": selector})

    @tool("drive_select")
    async def drive_select(name: str, selector: str, value: str = "",
                           label: str = "") -> str:
        """Choose a <select> option by value or label."""
        cmd = {"action": "select", "selector": selector}
        if value:
            cmd["value"] = value
        elif label:
            cmd["label"] = label
        return await _drive(name, cmd)

    @tool("drive_upload")
    async def drive_upload(name: str, selector: str,
                           files_json: str) -> str:
        """Upload files to a file input. files_json is a JSON list of
        paths ON THE DASHBOARD PC, restricted to the operator's
        upload allowlist directories/extensions (media folders by
        default)."""
        try:
            files = json.loads(files_json)
        except ValueError as exc:
            raise RuntimeError("files_json is not valid JSON: %s" % exc)
        if not isinstance(files, list) or not files:
            raise RuntimeError("files_json must be a non-empty JSON list")
        return await _drive(name, {"action": "upload",
                                   "selector": selector, "files": files})

    @tool("drive_reload")
    async def drive_reload(name: str) -> str:
        """Reload the driven page."""
        return await _drive(name, {"action": "reload"})

    @tool("drive_drag")
    async def drive_drag(name: str, selector: str, target: str) -> str:
        """Drag an element onto a target (selectors or snapshot refs)."""
        return await _drive(name, {"action": "drag",
                                   "selector": selector, "target": target})

    @tool("drive_keyboard_type")
    async def drive_keyboard_type(name: str, text: str) -> str:
        """Type text into the currently focused element."""
        return await _drive(name, {"action": "keyboard_type", "text": text})

    @tool("drive_click_at")
    async def drive_click_at(name: str, x: float, y: float) -> str:
        """Click at viewport coordinates."""
        return await _drive(name, {"action": "click_at", "x": x, "y": y})

    @tool("drive_fill_form")
    async def drive_fill_form(name: str, fields_json: str) -> str:
        """Fill many fields in one call. fields_json is a JSON list of
        {"selector": ..., "text": ...} (selectors or snapshot refs)
        or an object mapping selector -> text."""
        try:
            fields = json.loads(fields_json)
        except ValueError as exc:
            raise RuntimeError("fields_json is not valid JSON: %s" % exc)
        return await _drive(name, {"action": "fill_form",
                                   "fields": fields})

    @tool("drive_console_logs")
    async def drive_console_logs(name: str, limit: int = 100) -> str:
        """Recent browser console entries from the drive session."""
        return await _drive(name, {"action": "console_logs",
                                   "limit": limit})

    @tool("drive_network_log")
    async def drive_network_log(name: str, limit: int = 100) -> str:
        """Recent network responses (query strings stripped)."""
        return await _drive(name, {"action": "network_log",
                                   "limit": limit})

    @tool("drive_get_storage")
    async def drive_get_storage(name: str, kind: str = "local") -> str:
        """Read local/session storage of the current origin."""
        return await _drive(name, {"action": "get_storage", "kind": kind})

    @tool("drive_set_storage")
    async def drive_set_storage(name: str, items_json: str,
                                kind: str = "local",
                                clear: bool = False) -> str:
        """Write local/session storage items (JSON object; null value
        removes a key)."""
        try:
            items = json.loads(items_json)
        except ValueError as exc:
            raise RuntimeError("items_json is not valid JSON: %s" % exc)
        if not isinstance(items, dict):
            raise RuntimeError("items_json must be a JSON object")
        return await _drive(name, {"action": "set_storage", "kind": kind,
                                   "items": items, "clear": clear})

    @tool("drive_request_human")
    async def drive_request_human(name: str, reason: str) -> str:
        """Ask the operator to step in (captcha, phone verification, 2FA).
        Non-blocking: poll drive_human_status for their answer. Stop and
        tell the user this step is theirs."""
        return await _drive(name, {"action": "request_human",
                                   "reason": reason})

    @tool("drive_human_status")
    async def drive_human_status(name: str) -> str:
        """Status of a drive_request_human handoff (none/pending/answered)."""
        return await _run(_keys.SCOPE_DRIVE, _v1.v1_drive_human_status, name)

    # -- cookies + warm-up (#11; shaped results only) ---------------------

    @tool("cookie_export")
    async def cookie_export(name: str, fmt: str = "cookie-editor") -> str:
        """Export the profile's cookies to a file on the dashboard PC
        (fmt: cookie-editor|netscape|playwright). Returns the file name
        only — cookie values are credentials and never returned.
        Profile must be stopped."""
        body = _make_body(_v1.CookieExportBody, fmt=fmt)
        return await _run(_keys.SCOPE_WRITE, _v1.v1_cookie_export,
                          name, body)

    @tool("cookie_import")
    async def cookie_import(name: str, cookies_json: str = "",
                            text: str = "", clear: bool = False) -> str:
        """Import cookies into a stopped profile from a JSON list
        (cookies_json) or raw JSON/Netscape text. Returns count only."""
        cookies = None
        if cookies_json:
            try:
                cookies = json.loads(cookies_json)
            except ValueError as exc:
                raise RuntimeError(
                    "cookies_json is not valid JSON: %s" % exc)
        body = _make_body(_v1.CookieImportBody, cookies=cookies,
                          text=text or None, clear=clear)
        return await _run(_keys.SCOPE_WRITE, _v1.v1_cookie_import,
                          name, body)

    @tool("warmup_run")
    async def warmup_run(name: str, scenario: str = "youtube") -> str:
        """Start a warm-up scenario (youtube|ecommerce|crypto|finance)
        for a stopped profile. Poll warmup_status."""
        body = _make_body(_v1.WarmupRunBody, scenario=scenario)
        return await _run(_keys.SCOPE_DRIVE, _v1.v1_warmup_run, name, body)

    @tool("warmup_status")
    async def warmup_status(name: str) -> str:
        """Warm-up state/result for a profile."""
        return await _run(_keys.SCOPE_READ, _v1.v1_warmup_status, name)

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
