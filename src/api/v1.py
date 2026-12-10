"""External automation API v1 (``/api/v1``) — AdsPower-style REST surface.

Pattern learned from J1BON/BZ-Browser (MIT,
https://github.com/j1bon/bz-browser); implementation is original.

Authentication: ``Authorization: Bearer <api-key>`` (see ``src/api/keys.py``).
:func:`src.api.mount_api` installs a middleware that verifies the Bearer
token and lets the request past the GUI's session middleware; the router's
``require_bearer`` then enforces per-route scopes. Key-management and
webhook-management routes on this router are instead guarded by the
*dashboard session* (admin role, Bearer requests rejected outright) — the
same RBAC the rest of the GUI uses — so keys can be issued from the new
"API" dashboard page.

Routes (Bearer-auth, scoped):
    GET    /api/v1/profiles                       profiles:read
    POST   /api/v1/profiles                       profiles:write
    GET    /api/v1/profiles/{name}                profiles:read
    PATCH  /api/v1/profiles/{name}                profiles:write
    DELETE /api/v1/profiles/{name}                profiles:write
    POST   /api/v1/profiles/{name}/launch         profiles:launch
    POST   /api/v1/profiles/{name}/stop           profiles:launch
    GET    /api/v1/profiles/{name}/status         profiles:read
    POST   /api/v1/profiles/{name}/drive/open     profiles:drive
    POST   /api/v1/profiles/{name}/drive/cmd      profiles:drive
    GET    /api/v1/profiles/{name}/drive/status   profiles:read
    POST   /api/v1/profiles/{name}/drive/close    profiles:drive
    GET    /api/v1/migrate/adspower/profiles      profiles:read
    POST   /api/v1/migrate/adspower/full-session  profiles:write

Routes (dashboard admin session):
    GET    /api/v1/keys, POST /api/v1/keys, DELETE /api/v1/keys/{id}
    GET    /api/v1/webhooks, POST /api/v1/webhooks,
           DELETE /api/v1/webhooks/{id}, POST /api/v1/webhooks/{id}/test

The router is configured with a :class:`ApiContext` supplied by
:func:`src.api.mount_api` — it reuses the server's live ProfileManager and,
when the integration snippet wires them, the server's real launch/stop
worker functions so external callers share one ``_running`` registry with
the dashboard. Unwired launch/stop returns 503 instead of forking a second
lifecycle.
"""

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import datetime
import threading

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

from src.api import keys as _keys
from src.api import webhooks as _webhooks

router = APIRouter(prefix="/api/v1")

_bearer_scheme = HTTPBearer(auto_error=False)


# ---------------------------------------------------------------------------
# Context: supplied by src.api.mount_api()
# ---------------------------------------------------------------------------

class ApiContext:
    """Wiring between the v1 router and the running GUI server.

    ``profile_manager_getter`` must be a zero-arg callable returning the
    live :class:`src.profiles.manager.ProfileManager`. The launch/stop
    callables, when provided, reuse the server's own profile lifecycle
    (single ``_running`` registry shared with the dashboard); otherwise the
    corresponding endpoints answer 503.
    """

    def __init__(self, profile_manager_getter,
                 launch_profile=None, stop_profile=None,
                 profile_status=None, profile_view=None,
                 browser_launcher=None):
        self.profile_manager_getter = profile_manager_getter
        self.launch_profile = launch_profile
        self.stop_profile = stop_profile
        self.profile_status = profile_status
        self.profile_view = profile_view
        # fn(persona) -> LaunchedProfile for agent drive sessions
        # (src/drive.py); wired by mount_api from the server's engines.
        self.browser_launcher = browser_launcher

    @property
    def profile_manager(self):
        return self.profile_manager_getter()


_CTX = ApiContext(lambda: None)  # replaced by mount_api()
_ctx_lock = threading.Lock()

#: Lazily-built stores, shared across requests.
_stores: dict = {}


def configure(context: ApiContext) -> None:
    """Install the live context (called once by ``mount_api``)."""
    global _CTX
    with _ctx_lock:
        _CTX = context


def get_key_store() -> _keys.ApiKeyStore:
    store = _stores.get("keys")
    if store is None:
        store = _keys.ApiKeyStore()
        _stores["keys"] = store
    return store


def get_webhook_store() -> _webhooks.WebhookStore:
    store = _stores.get("webhooks")
    if store is None:
        store = _webhooks.WebhookStore()
        _stores["webhooks"] = store
    return store


# ---------------------------------------------------------------------------
# Auth dependencies
# ---------------------------------------------------------------------------

def require_bearer(scope: str):
    """FastAPI dependency: valid Bearer key with ``scope``.

    The mount middleware (``src.api._bearer_bypass_middleware``) already
    verified the token and stashed the record on ``request.state.api_key``;
    when the router is used without that middleware the header is verified
    here instead. On success sets ``request.state.api_key`` to the key
    record. 401 when the token is missing/invalid/revoked, 403 when the
    scope is missing.
    """

    def _dep(request: Request,
             creds: HTTPAuthorizationCredentials = Depends(_bearer_scheme)):
        record = getattr(request.state, "api_key", None)
        if record is None:
            token = creds.credentials if creds is not None else None
            record = get_key_store().verify_bearer(token) if token else None
        if record is None:
            raise HTTPException(
                401, "invalid or missing API key "
                     "(Authorization: Bearer <key>)")
        if not _keys.has_scope(record["scopes"], scope):
            raise HTTPException(
                403, "API key lacks required scope %r" % scope)
        request.state.api_key = record
        return record

    return _dep


def require_dashboard_admin(request: Request) -> dict:
    """Dashboard-session admin check for key/webhook management routes.

    Requests that arrived via Bearer (``request.state.api_key`` set by the
    mount middleware) are rejected even when a borrowed dashboard session
    rides along — an external API key must never mint or manage keys.
    """
    if getattr(request.state, "api_key", None) is not None:
        raise HTTPException(
            403, "API key management requires a dashboard admin session")
    user = getattr(request.state, "user", None)
    role = user.get("role") if isinstance(user, dict) else None
    if role != "admin":
        raise HTTPException(403, "forbidden: administrators only")
    return user


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------

_VALID_OS = ("windows", "macos", "linux")


class ProfileCreateBody(BaseModel):
    """Body for POST /api/v1/profiles."""

    name: str
    os: str = "windows"
    proxy_name: str | None = None
    client_tag: str | None = None
    engine: str | None = None


class KeyCreateBody(BaseModel):
    """Body for POST /api/v1/keys (dashboard admin)."""

    name: str
    scopes: list[str] = ["profiles:read"]


class WebhookCreateBody(BaseModel):
    """Body for POST /api/v1/webhooks (dashboard admin)."""

    url: str
    events: list[str] | None = None
    secret: str | None = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Persona keys that carry stored secrets; a public v1 view must never
# contain them at any depth (mirrors src/gui/server.py's shaping — the
# server's ``profile_view`` hook already returns the shaped public
# view, this is defence-in-depth so no hook can leak them either).
_VIEW_SECRET_KEYS = frozenset({
    "cookie_json", "cookies", "cookie", "storage_state",
    "session_storage", "local_storage",
})
_PROXY_PUBLIC_KEYS = ("name", "type", "host", "port", "username")


def _sanitize_view(value):
    """Deep-copy ``value`` dropping secret-bearing keys at any depth:
    ``password`` keys and stored-cookie payload fields; proxy dicts are
    whitelist-shaped (name/type/host/port/username — never password)."""
    if isinstance(value, dict):
        out = {}
        for key, val in value.items():
            if key == "password" or key in _VIEW_SECRET_KEYS:
                continue
            if key == "proxy":
                if isinstance(val, dict):
                    clean = {k: val[k] for k in _PROXY_PUBLIC_KEYS
                             if val.get(k) is not None}
                    out[key] = clean or None
                else:
                    out[key] = None
            else:
                out[key] = _sanitize_view(val)
        return out
    if isinstance(value, (list, tuple)):
        return [_sanitize_view(v) for v in value]
    return value


def _view(persona: dict) -> dict:
    if _CTX.profile_view is not None:
        try:
            return _sanitize_view(_CTX.profile_view(persona))
        except Exception:
            pass
    return {
        "name": persona.get("name"),
        "os": persona.get("os"),
        "engine": persona.get("engine") or "camoufox",
        "client_tag": persona.get("client_tag"),
    }


def _status_of(name: str) -> str:
    if _CTX.profile_status is not None:
        try:
            return _CTX.profile_status(name)
        except Exception:
            pass
    return "unknown"


# ---------------------------------------------------------------------------
# Profile routes (Bearer-auth)
# ---------------------------------------------------------------------------

@router.get("/profiles")
def v1_list_profiles(api_key=Depends(require_bearer(_keys.SCOPE_READ))):
    """List profiles (name, engine, client tag, launch status)."""
    manager = _CTX.profile_manager
    if manager is None:
        raise HTTPException(500, "profile manager not configured")
    profiles = manager.list()
    out = []
    for persona in profiles:
        view = _view(persona)
        view["status"] = _status_of(persona.get("name"))
        out.append(view)
    return {"profiles": out, "total": len(out)}


@router.post("/profiles", status_code=201)
def v1_create_profile(body: ProfileCreateBody,
                      api_key=Depends(require_bearer(_keys.SCOPE_WRITE))):
    """Create a new profile (same semantics as the dashboard's create)."""
    manager = _CTX.profile_manager
    if manager is None:
        raise HTTPException(500, "profile manager not configured")
    name = (body.name or "").strip()
    if not name:
        raise HTTPException(400, "name is required and must be non-empty")
    if body.os not in _VALID_OS:
        raise HTTPException(400, "os must be one of %s" % (list(_VALID_OS),))
    try:
        from src.engines import normalize_engine_name
        engine = normalize_engine_name(body.engine or "camoufox")
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    proxy = None
    if body.proxy_name:
        try:
            from src.proxy.manager import ProxyManager
            proxy = ProxyManager().get(body.proxy_name)
        except KeyError:
            raise HTTPException(
                400, "unknown proxy_name '%s'" % body.proxy_name)
    try:
        persona = manager.create(name, os=body.os, proxy=proxy,
                                 client_tag=body.client_tag, engine=engine)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"profile": _view(persona)}


@router.get("/profiles/{name}")
def v1_get_profile(name: str,
                   api_key=Depends(require_bearer(_keys.SCOPE_READ))):
    """Return one profile's public view."""
    manager = _CTX.profile_manager
    if manager is None:
        raise HTTPException(500, "profile manager not configured")
    try:
        persona = manager.get(name)
    except KeyError:
        raise HTTPException(404, "no profile named '%s'" % name)
    view = _view(persona)
    view["status"] = _status_of(name)
    return {"profile": view}


class ProfileEditBody(BaseModel):
    """Body for PATCH /api/v1/profiles/{name} (mirrors the dashboard's
    profile edit; every field optional, only given fields change)."""

    client_tag: str | None = None
    os: str | None = None
    engine: str | None = None
    proxy_name: str | None = None  # "" detaches the proxy
    custom_proxy: dict | None = None  # {type, host, port, username, ...}
    group_name: str | None = None  # "" ungroups
    timezone: str | None = None
    locale: str | None = None
    user_agent: str | None = None
    platform: str | None = None
    screen_width: int | None = None
    screen_height: int | None = None
    webgl_vendor: str | None = None
    webgl_renderer: str | None = None
    hardware_concurrency: int | None = None
    device_memory: int | None = None
    timezone_mode: str | None = None
    language_mode: str | None = None
    webrtc_mode: str | None = None
    location_mode: str | None = None
    location_perm: str | None = None
    display_lang_mode: str | None = None
    screen_mode: str | None = None
    fonts_mode: str | None = None
    webgl_mode: str | None = None
    webgpu_mode: str | None = None
    noise_canvas: bool | None = None
    noise_webgl: bool | None = None
    noise_audio: bool | None = None
    noise_mediadevice: bool | None = None
    noise_clientrects: bool | None = None
    noise_speech: bool | None = None
    ext_mode: str | None = None
    sync_mode: str | None = None
    bsettings_mode: str | None = None
    random_fingerprint: bool | None = None
    regenerate_fingerprint: bool = False
    platform_acct: str | None = None
    startup_urls: list | None = None
    remark: str | None = None


def _refuse_if_busy(name: str):
    """409 when the profile is running (dashboard) or agent-driven."""
    if _status_of(name) in ("running", "starting", "downloading"):
        raise HTTPException(
            409, "profile '%s' is %s; stop it before editing"
                 % (name, _status_of(name)))
    if drive_session_active(name):
        raise HTTPException(
            409, "profile '%s' has an active drive session; "
                 "close it before editing" % name)


@router.patch("/profiles/{name}",
              dependencies=[Depends(require_bearer(_keys.SCOPE_WRITE))])
def v1_edit_profile(name: str, body: ProfileEditBody):
    """Edit a profile (same fields and rules as the dashboard edit)."""
    manager = _CTX.profile_manager
    if manager is None:
        raise HTTPException(500, "profile manager not configured")
    try:
        persona = manager.get(name)
    except KeyError:
        raise HTTPException(404, "no profile named '%s'" % name)
    _refuse_if_busy(name)

    fields: dict = {}
    if body.client_tag is not None:
        fields["client_tag"] = body.client_tag
    if body.os is not None:
        if body.os not in _VALID_OS:
            raise HTTPException(
                400, "os must be one of %s" % (list(_VALID_OS),))
        fields["os"] = body.os
    if body.engine is not None:
        try:
            from src.engines import normalize_engine_name
            fields["engine"] = normalize_engine_name(body.engine)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
    if body.proxy_name is not None:
        if body.proxy_name == "":
            fields["proxy"] = None
        else:
            try:
                from src.proxy.manager import ProxyManager
                fields["proxy"] = ProxyManager().get(body.proxy_name)
            except KeyError:
                raise HTTPException(
                    400, "unknown proxy_name '%s'" % body.proxy_name)
    if body.custom_proxy is not None:
        cp = body.custom_proxy
        ptype = (cp.get("type") or "").strip()
        host = (cp.get("host") or "").strip()
        try:
            port = int(cp.get("port", 0))
        except (ValueError, TypeError):
            port = 0
        if not ptype:
            fields["proxy"] = None
        elif not host or not (1 <= port <= 65535):
            raise HTTPException(400, "custom proxy needs host and port")
        elif ptype not in ("http", "https", "socks5", "socks4"):
            raise HTTPException(400, "bad proxy type '%s'" % ptype)
        else:
            fields["proxy"] = {
                "type": ptype, "host": host, "port": port,
                "username": cp.get("username") or None,
                "password": cp.get("password") or None,
                "ip_checker": cp.get("ip_checker") or None,
                "change_ip_url": cp.get("change_ip_url") or None}
    if body.group_name is not None:
        group_name = body.group_name.strip() or None
        try:
            manager.assign_group(name, group_name)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
    for key in ("timezone", "locale", "user_agent", "platform",
                "webgl_vendor", "webgl_renderer", "hardware_concurrency",
                "device_memory", "timezone_mode", "language_mode",
                "webrtc_mode", "location_mode", "location_perm",
                "display_lang_mode", "screen_mode", "fonts_mode",
                "webgl_mode", "webgpu_mode", "noise_canvas", "noise_webgl",
                "noise_audio", "noise_mediadevice", "noise_clientrects",
                "noise_speech", "ext_mode", "sync_mode", "bsettings_mode",
                "random_fingerprint"):
        val = getattr(body, key)
        if val is not None:
            fields[key] = val
    screen = {}
    if body.screen_width is not None:
        screen["width"] = body.screen_width
    if body.screen_height is not None:
        screen["height"] = body.screen_height
    if screen:
        merged = dict(persona.get("screen") or {})
        merged.update(screen)
        fields["screen"] = merged
        vp = dict(persona.get("viewport") or {})
        if body.screen_width is not None:
            vp["width"] = body.screen_width
        if body.screen_height is not None:
            vp["height"] = max(400, body.screen_height - 80)
        fields["viewport"] = vp
    if body.regenerate_fingerprint:
        try:
            from src.fingerprints.generator import generate_persona
            eng = fields.get("engine",
                             persona.get("engine") or "camoufox")
            gen_engine = {"camoufox": "firefox",
                          "patchright": "chromium"}.get(eng, "firefox")
            fresh = generate_persona(
                name,
                os=fields.get("os", persona.get("os", "windows")),
                engine=gen_engine)
            fp = dict(persona.get("fingerprint") or {})
            for key in ("user_agent", "platform", "timezone", "locale",
                        "screen", "viewport", "webgl_vendor",
                        "webgl_renderer", "hardware_concurrency",
                        "device_memory", "color_depth", "canvas_seed",
                        "fonts", "touch_points"):
                if key in fresh:
                    fp[key] = fresh[key]
            fields["fingerprint"] = fp
        except Exception as exc:
            raise HTTPException(
                500, "fingerprint regeneration failed: %s" % exc)
    try:
        persona = manager.update(name, **fields)
    except (KeyError, ValueError) as exc:
        raise HTTPException(400, str(exc))
    # Top-level columns the manager keeps outside the persona blob.
    if (body.platform_acct is not None or body.startup_urls is not None
            or body.remark is not None):
        import json as _json
        with manager._connect() as conn:
            if body.platform_acct is not None:
                conn.execute(
                    "UPDATE profiles SET platform_acct = ? WHERE name = ?",
                    (body.platform_acct or None, name))
            if body.startup_urls is not None:
                conn.execute(
                    "UPDATE profiles SET startup_urls = ? WHERE name = ?",
                    (_json.dumps(body.startup_urls), name))
            if body.remark is not None:
                conn.execute(
                    "UPDATE profiles SET remark = ? WHERE name = ?",
                    (body.remark or None, name))
        persona = manager.get(name)
    view = _view(persona)
    view["status"] = _status_of(name)
    return {"profile": view}


@router.delete("/profiles/{name}",
               dependencies=[Depends(require_bearer(_keys.SCOPE_WRITE))])
def v1_delete_profile(name: str):
    """Permanently delete a profile (refuses while running/driven)."""
    manager = _CTX.profile_manager
    if manager is None:
        raise HTTPException(500, "profile manager not configured")
    try:
        manager.get(name)
    except KeyError:
        raise HTTPException(404, "no profile named '%s'" % name)
    _refuse_if_busy(name)
    manager.delete(name, permanent=True)
    return {"profile": name, "deleted": True}


@router.post("/profiles/{name}/launch")
def v1_launch_profile(name: str,
                      api_key=Depends(require_bearer(_keys.SCOPE_LAUNCH))):
    """Launch a profile's browser (async — returns immediately).

    The webhook ``profile.launched`` / ``profile.failed`` events report the
    real outcome; poll ``GET /profiles/{name}/status`` meanwhile.
    """
    manager = _CTX.profile_manager
    if manager is None:
        raise HTTPException(500, "profile manager not configured")
    if _CTX.launch_profile is None:
        raise HTTPException(
            503, "profile launching is not wired in this build")
    try:
        manager.get(name)
    except KeyError:
        raise HTTPException(404, "no profile named '%s'" % name)
    try:
        result = _CTX.launch_profile(name)
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    except RuntimeError as exc:
        raise HTTPException(503, str(exc))
    return {"profile": name, "status": result or "starting"}


@router.post("/profiles/{name}/stop")
def v1_stop_profile(name: str,
                    api_key=Depends(require_bearer(_keys.SCOPE_LAUNCH))):
    """Stop a running profile's browser."""
    if _CTX.stop_profile is None:
        raise HTTPException(
            503, "profile stopping is not wired in this build")
    try:
        result = _CTX.stop_profile(name)
    except KeyError:
        raise HTTPException(404, "profile '%s' is not running" % name)
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    return {"profile": name, "status": result or "stopped"}


@router.get("/profiles/{name}/status")
def v1_profile_status(name: str,
                      api_key=Depends(require_bearer(_keys.SCOPE_READ))):
    """Current launch status of a profile: starting/running/stopped/..."""
    manager = _CTX.profile_manager
    if manager is None:
        raise HTTPException(500, "profile manager not configured")
    try:
        manager.get(name)
    except KeyError:
        raise HTTPException(404, "no profile named '%s'" % name)
    return {"profile": name, "status": _status_of(name)}


# ---------------------------------------------------------------------------
# Agent drive sessions (Bearer-auth, profiles:drive)
# ---------------------------------------------------------------------------

class DriveCommandBody(BaseModel):
    """Body for POST /api/v1/profiles/{name}/drive/cmd (see src/drive.py)."""

    action: str
    url: str | None = None
    selector: str | None = None
    text: str | None = None
    key: str | None = None
    script: str | None = None
    ms: int | None = None
    delay_ms: int | None = None
    timeout_ms: int | None = None
    full_page: bool | None = None


def get_drive_registry():
    """The shared DriveRegistry (lazily built, kept in ``_stores``)."""
    registry = _stores.get("drive")
    if registry is None:
        from src.drive import DriveRegistry
        registry = DriveRegistry()
        _stores["drive"] = registry
    return registry


def drive_session_active(name: str) -> bool:
    """True when an agent drive session owns this profile's browser.

    Used by the dashboard's own launch endpoint so a profile is never
    launched twice (dashboard + agent) on the same profile directory.
    """
    registry = _stores.get("drive")
    return registry is not None and registry.is_active(name)


def _drive_persona(name: str) -> dict:
    manager = _CTX.profile_manager
    if manager is None:
        raise HTTPException(500, "profile manager not configured")
    try:
        return manager.get(name)
    except KeyError:
        raise HTTPException(404, "no profile named '%s'" % name)


@router.post("/profiles/{name}/drive/open")
def v1_drive_open(name: str,
                  api_key=Depends(require_bearer(_keys.SCOPE_DRIVE))):
    """Open an agent drive session: launch the browser under agent control.

    Blocks (409) when the dashboard already has this profile running or a
    drive session is already active — one browser per profile directory.
    """
    from src.drive import DriveError
    persona = _drive_persona(name)
    if _CTX.browser_launcher is None:
        raise HTTPException(
            503, "agent drive is not wired in this build")
    if _status_of(name) in ("running", "starting", "downloading"):
        raise HTTPException(
            409, "profile '%s' is already running in the dashboard; "
                 "stop it before opening a drive session" % name)
    try:
        session = get_drive_registry().open(persona, _CTX.browser_launcher)
    except DriveError as exc:
        raise HTTPException(409, str(exc))
    return {"profile": name, "drive": "active",
            "url": session.execute({"action": "content"}).get("url")}


@router.post("/profiles/{name}/drive/cmd")
def v1_drive_cmd(name: str, body: DriveCommandBody,
                 api_key=Depends(require_bearer(_keys.SCOPE_DRIVE))):
    """Run one drive command (goto/click/fill/type/eval/screenshot/...)."""
    from src.drive import DriveError
    _drive_persona(name)
    cmd = {k: v for k, v in body.model_dump().items() if v is not None}
    try:
        result = get_drive_registry().get(name).execute(cmd)
    except DriveError as exc:
        raise HTTPException(409, str(exc))
    if not result.get("ok"):
        raise HTTPException(422, result.get("error") or "command failed")
    return {"profile": name, **result}


@router.get("/profiles/{name}/drive/status")
def v1_drive_status(name: str,
                    api_key=Depends(require_bearer(_keys.SCOPE_READ))):
    """Whether an agent drive session is active for this profile."""
    _drive_persona(name)
    # Only THIS profile's own session info — the old response listed
    # every active drive-session name to any read key (audit item 23).
    return {"profile": name,
            "drive": "active" if drive_session_active(name) else "none"}


@router.post("/profiles/{name}/drive/close")
def v1_drive_close(name: str,
                   api_key=Depends(require_bearer(_keys.SCOPE_DRIVE))):
    """Close the drive session and its browser."""
    _drive_persona(name)
    get_drive_registry().close(name)
    return {"profile": name, "drive": "closed"}


# ---------------------------------------------------------------------------
# Full Session Import from a live AdsPower app (shared service:
# src.migrate.full_session — the same code the dashboard uses)
# ---------------------------------------------------------------------------

class FullSessionImportBody(BaseModel):
    """Body for POST /api/v1/migrate/adspower/full-session."""

    profile_id: str | None = None
    profile_no: str | None = None


@router.get("/migrate/adspower/profiles")
def v1_list_adspower_profiles(
        api_key=Depends(require_bearer(_keys.SCOPE_READ))):
    """List the AdsPower profiles on this PC (id/no, name, group,
    running) so an agent can pick one for a full-session import.
    502 when AdsPower is unreachable on the dashboard's PC."""
    from src.migrate.full_session import (
        FullSessionError, list_adspower_profiles)
    manager = _CTX.profile_manager
    if manager is None:
        raise HTTPException(500, "profile manager not configured")
    try:
        profiles = list_adspower_profiles(profile_manager=manager)
    except FullSessionError as exc:
        raise HTTPException(502, str(exc))
    return {"profiles": profiles}


@router.post("/migrate/adspower/full-session")
def v1_full_session_import(
        body: FullSessionImportBody,
        api_key=Depends(require_bearer(_keys.SCOPE_WRITE))):
    """Import one live AdsPower profile — logins and open tabs
    included — as a new profile here. Counts-only result; 409 when
    the name already exists (never overwritten), 404 for an unknown
    AdsPower id/no, 502 when AdsPower is unreachable or a stage
    fails."""
    from src.migrate.full_session import (
        AdsPowerProfileNotFoundError, FullSessionError,
        ProfileExistsError, run_full_session_import)
    from src.proxy.manager import ProxyManager
    manager = _CTX.profile_manager
    if manager is None:
        raise HTTPException(500, "profile manager not configured")
    ref = body.profile_id or body.profile_no
    if not ref:
        raise HTTPException(400, "profile_id is required")
    try:
        result = run_full_session_import(
            ref, profile_manager=manager, proxy_manager=ProxyManager())
    except ProfileExistsError as exc:
        raise HTTPException(409, str(exc))
    except AdsPowerProfileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except FullSessionError as exc:
        raise HTTPException(502, str(exc))
    return result


# ---------------------------------------------------------------------------
# Key management (dashboard admin session)
# ---------------------------------------------------------------------------

@router.get("/keys")
def v1_list_keys(admin=Depends(require_dashboard_admin)):
    """List API keys (hashes never leave the server)."""
    return {"keys": get_key_store().list()}


@router.post("/keys", status_code=201)
def v1_issue_key(body: KeyCreateBody,
                 admin=Depends(require_dashboard_admin)):
    """Issue an API key. The raw key is returned exactly once."""
    try:
        raw, record = _keys.issue_api_key(
            get_key_store(), body.name, body.scopes,
            actor_role="admin")
    except (ValueError, PermissionError) as exc:
        raise HTTPException(400, str(exc))
    return {"key": raw, "record": record}


@router.delete("/keys/{key_id}")
def v1_revoke_key(key_id: int, admin=Depends(require_dashboard_admin)):
    """Revoke an API key by id."""
    try:
        revoked = _keys.revoke_api_key(
            get_key_store(), key_id, actor_role="admin")
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    if not revoked:
        raise HTTPException(404, "no API key with id %d" % key_id)
    return {"revoked": True}


# ---------------------------------------------------------------------------
# Webhook management (dashboard admin session)
# ---------------------------------------------------------------------------

@router.get("/webhooks")
def v1_list_webhooks(admin=Depends(require_dashboard_admin)):
    """List registered webhooks (secrets never returned)."""
    return {"webhooks": get_webhook_store().list()}


@router.post("/webhooks", status_code=201)
def v1_register_webhook(body: WebhookCreateBody,
                        admin=Depends(require_dashboard_admin)):
    """Register a webhook URL for one or more events."""
    try:
        record = get_webhook_store().register(
            body.url, events=body.events, secret=body.secret)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"webhook": record}


@router.delete("/webhooks/{webhook_id}")
def v1_unregister_webhook(webhook_id: int,
                          admin=Depends(require_dashboard_admin)):
    """Remove a webhook registration."""
    if not get_webhook_store().unregister(webhook_id):
        raise HTTPException(404, "no webhook with id %d" % webhook_id)
    return {"deleted": True}


@router.post("/webhooks/{webhook_id}/test")
def v1_test_webhook(webhook_id: int,
                    admin=Depends(require_dashboard_admin)):
    """Fire a synthetic ``profile.launched`` event at one webhook.

    Synchronous delivery so the dashboard can report success/failure
    immediately. Returns per-attempt result, never raises.
    """
    store = get_webhook_store()
    targets = [w for w in store.list() if w["id"] == webhook_id]
    if not targets:
        raise HTTPException(404, "no webhook with id %d" % webhook_id)
    # Re-read the secret server-side (list() deliberately omits it).
    row = store._conn.execute(
        "SELECT url, secret FROM webhooks WHERE id = ?",
        (webhook_id,)).fetchone()
    ok = _webhooks._deliver(row["url"], row["secret"], {
        "event": "webhook.test",
        "at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "note": "test delivery from the antidetect dashboard",
    })
    return {"delivered": ok}
