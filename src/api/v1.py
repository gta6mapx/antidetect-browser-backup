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
    GET    /api/v1/profiles/{name}/drive/human   profiles:drive
    POST   /api/v1/profiles/{name}/drive/human/answer  profiles:write
    POST   /api/v1/profiles/{name}/cookies/export  profiles:write
    POST   /api/v1/profiles/{name}/cookies/import  profiles:write
    POST   /api/v1/profiles/{name}/warmup/run    profiles:drive
    GET    /api/v1/profiles/{name}/warmup/status profiles:read
    POST   /api/v1/profiles/bulk                  profiles:write
    POST   /api/v1/profiles/{name}/clone          profiles:write
    POST   /api/v1/profiles/set-proxies           profiles:write
    GET    /api/v1/profiles/{name}/extensions     profiles:read
    POST   /api/v1/proxies/{proxy_name}/check     profiles:write (active probe)
    POST   /api/v1/profiles/{name}/ip/check       profiles:write (active probe)
    POST   /api/v1/profiles/{name}/fingerprint/check profiles:drive
    GET    /api/v1/migrate/adspower/profiles      profiles:write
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

import contextvars
import datetime
import re
import threading

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict

from src.api import keys as _keys
from src.api import webhooks as _webhooks

router = APIRouter(prefix="/api/v1")

_bearer_scheme = HTTPBearer(auto_error=False)


# ---------------------------------------------------------------------------
# Error-text hygiene (lane6): errors must never echo submitted secrets.
# ValidationError.__str__ embeds input_value (a proxy password / cookie /
# typed password rode MCP tool errors verbatim); downstream exception
# text can embed credential-shaped pairs or URL userinfo. These helpers
# are shared by the REST error handler, the compat facade and the
# hosted MCP server so every surface sanitises the same way.
# ---------------------------------------------------------------------------

_SECRET_KEYS = (r"password|passwd|pwd|token|secret|api[_-]?key"
                r"|authorization|cookie_json|cookies?|change_ip_url"
                r"|private[_-]?key|access[_-]?token")
_SECRET_QUOTED = re.compile(
    r"(?i)(['\"]?(?:" + _SECRET_KEYS + r")['\"]?\s*[:=]\s*)"
    r"(['\"])(?:(?!\2).)*\2")
_SECRET_PAIR = re.compile(
    r"(?i)\b(" + _SECRET_KEYS + r")\b(\s*[:=]\s*)(\S+)")
_BEARER_VALUE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+")
_URL_USERINFO = re.compile(r"(://)[^/@\s:]+:[^/@\s]+@")


def redact_error_text(text) -> str:
    """Mask credential-shaped values in an error message.

    Deliberately narrower than the log redactor: prose such as
    "current password is wrong" stays readable; only ``key=value`` /
    ``'key': 'value'`` pairs, Bearer/Basic values and URL userinfo
    are masked.
    """
    text = str(text)
    text = _BEARER_VALUE.sub(lambda m: m.group(1) + " ***", text)
    text = _SECRET_QUOTED.sub(
        lambda m: m.group(1) + m.group(2) + "***" + m.group(2), text)
    text = _SECRET_PAIR.sub(lambda m: m.group(1) + m.group(2) + "***",
                            text)
    return _URL_USERINFO.sub(r"\1***@", text)


def safe_validation_text(exc) -> str:
    """Field/loc/msg only from a pydantic ValidationError.

    Never includes the submitted input (``exc.errors()`` carries it
    under ``input``; ``str(exc)`` prints it) and redacts any
    credential-shaped text a validator message itself may carry.
    """
    parts = []
    for err in exc.errors():
        loc = ".".join(str(x) for x in err.get("loc", ()))
        # Redact the msg alone: joined "body.password: String ..."
        # would otherwise look like a credential pair to the masker.
        parts.append("%s: %s" % (
            loc, redact_error_text(err.get("msg", "invalid"))))
    return "; ".join(parts)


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
                 browser_launcher=None, warmup_runner_factory=None):
        self.profile_manager_getter = profile_manager_getter
        self.launch_profile = launch_profile
        self.stop_profile = stop_profile
        self.profile_status = profile_status
        self.profile_view = profile_view
        # fn(persona) -> LaunchedProfile for agent drive sessions
        # (src/drive.py); wired by mount_api from the server's engines.
        self.browser_launcher = browser_launcher
        # fn() -> WarmupRunner-like (tests); default builds the real one.
        self.warmup_runner_factory = warmup_runner_factory

    @property
    def profile_manager(self):
        return self.profile_manager_getter()


_CTX = ApiContext(lambda: None)  # replaced by mount_api()
#: Key record for direct handler calls (hosted MCP); REST sets it
#: via require_bearer. Used for human-handoff same-key refusal.
current_api_key: contextvars.ContextVar = contextvars.ContextVar(
    "v1_current_api_key", default=None)
_human_requesters: dict = {}
_human_lock = threading.Lock()
_ctx_lock = threading.Lock()

#: Lazily-built stores, shared across requests.
_stores: dict = {}


def configure(context: ApiContext) -> None:
    """Install the live context (called once by ``mount_api``)."""
    global _CTX
    with _ctx_lock:
        _CTX = context


def get_key_store() -> _keys.ApiKeyStore:
    wanted = _keys._api_db_path()
    store = _stores.get("keys")
    if store is None or store.db_path != wanted:
        store = _keys.ApiKeyStore(wanted)
        _stores["keys"] = store
    return store


def get_webhook_store() -> _webhooks.WebhookStore:
    wanted = _keys._api_db_path()
    store = _stores.get("webhooks")
    if store is None or store.db_path != wanted:
        store = _webhooks.WebhookStore(wanted)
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
        current_api_key.set(record)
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
    model_config = ConfigDict(extra="forbid")


    name: str
    os: str = "windows"
    proxy_name: str | None = None
    client_tag: str | None = None
    engine: str | None = None


class KeyCreateBody(BaseModel):
    """Body for POST /api/v1/keys (dashboard admin)."""
    model_config = ConfigDict(extra="forbid")


    name: str
    scopes: list[str] = ["profiles:read"]
    expires_days: float | None = None


class WebhookCreateBody(BaseModel):
    """Body for POST /api/v1/webhooks (dashboard admin)."""
    model_config = ConfigDict(extra="forbid")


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
_SECRET_KEY_PARTS = ("password", "passwd", "secret", "token",
                     "api_key", "apikey", "change_ip", "private_key",
                     "totp", "credential", "authorization")
_PROXY_PUBLIC_KEYS = ("name", "type", "host", "port", "username")


def _sanitize_view(value):
    """Deep-copy ``value`` dropping secret-bearing keys at any depth:
    ``password`` keys and stored-cookie payload fields; proxy dicts are
    whitelist-shaped (name/type/host/port/username — never password)."""
    if isinstance(value, dict):
        out = {}
        for key, val in value.items():
            lowered = str(key).lower()
            if lowered in _VIEW_SECRET_KEYS or any(
                    part in lowered for part in _SECRET_KEY_PARTS):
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


def _geo_launch_gate(persona: dict):
    """Opt-in refuse-launch geo gate (src/proxy/geo_check.py).

    No-op unless the operator enabled ``geo_refuse_launch``; then a
    definite timezone-vs-exit-country mismatch refuses with 409.
    """
    from src.proxy.geo_check import launch_geo_gate
    allowed, result = launch_geo_gate(persona, manager=_CTX.profile_manager)
    if not allowed:
        warnings = "; ".join((result or {}).get("warnings") or [])
        raise HTTPException(
            409, "geo check refused launch for '%s': %s"
                 % (persona.get("name"), warnings or "exit geo mismatch"))


def _status_of(name: str) -> str:
    if _CTX.profile_status is not None:
        try:
            return _CTX.profile_status(name)
        except Exception:
            pass
    return "unknown"


def _live_persona(name: str) -> dict:
    """Persona for a LIVE profile; trashed = 409 on every v1 surface
    (GUI already refused; v1/compat resurrecting trash was lane-1 #3)."""
    manager = _CTX.profile_manager
    if manager is None:
        raise HTTPException(500, "profile manager not configured")
    try:
        persona = manager.get(name)
    except KeyError:
        raise HTTPException(404, "no profile named '%s'" % name)
    if persona.get("deleted_at") is not None:
        raise HTTPException(
            409, "profile '%s' is in trash; restore it first" % name)
    return persona


def _pin_sync(name: str, proxy) -> None:
    """Sticky-pin follows every proxy assignment (lane-1 #4): a named
    store proxy pins, detach/custom unpins — display == launch exit.
    Never raises (pinning must not break the save)."""
    try:
        from src.proxy.manager import ProxyManager
        pm = ProxyManager()
        pname = proxy.get("name") if isinstance(proxy, dict) else None
        if pname:
            try:
                pm.get(pname)
            except KeyError:
                pm.sticky_pool.unpin(name)
                return
            pm.sticky_pool.pin(name, pname)
        else:
            pm.sticky_pool.unpin(name)
    except Exception:
        pass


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
    name = body.name or ""
    try:
        from src import paths as _paths
        _paths.validate_profile_name(name)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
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
    _pin_sync(name, proxy)
    return {"profile": _view(persona)}


@router.get("/profiles/{name}")
def v1_get_profile(name: str,
                   api_key=Depends(require_bearer(_keys.SCOPE_READ))):
    """Return one profile's public view."""
    persona = _live_persona(name)
    view = _view(persona)
    view["status"] = _status_of(name)
    return {"profile": view}


class ProfileEditBody(BaseModel):
    """Body for PATCH /api/v1/profiles/{name} (mirrors the dashboard's
    profile edit; every field optional, only given fields change)."""
    model_config = ConfigDict(extra="forbid")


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
    if _status_of(name) in ("running", "starting", "downloading",
                            "stopping", "exit_unconfirmed"):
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
    persona = _live_persona(name)
    _refuse_if_busy(name)
    given = body.model_fields_set
    if "proxy_name" in given and body.proxy_name is not None \
            and "custom_proxy" in given and body.custom_proxy is not None:
        raise HTTPException(
            400, "give proxy_name OR custom_proxy, not both")
    if body.startup_urls is not None:
        # Agent-set startup URLs get the same scheme guard as drive
        # goto: file:// etc. must not ride in via edit and open at
        # launch (src/agent_guard.py). Validated before any write.
        from src.agent_guard import GuardError, check_url
        try:
            body.startup_urls = [check_url(u) for u in body.startup_urls]
        except GuardError as exc:
            raise HTTPException(400, str(exc))

    fields: dict = {}
    if "client_tag" in given:
        fields["client_tag"] = body.client_tag  # explicit null clears
    if "os" in given:
        if body.os not in _VALID_OS:
            raise HTTPException(
                400, "os must be one of %s" % (list(_VALID_OS),))
        fields["os"] = body.os
    if "engine" in given:
        if not body.engine:
            raise HTTPException(400, "engine must be a non-empty string")
        try:
            from src.engines import normalize_engine_name
            fields["engine"] = normalize_engine_name(body.engine)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
    if "proxy_name" in given:
        if not body.proxy_name:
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
    group_given = "group_name" in given
    group_name = (body.group_name.strip() or None) \
        if body.group_name else None
    if group_given and group_name is not None:
        # Validate BEFORE any write; assign only after update succeeds
        # (a failed PATCH must not regroup — lane-1 #17).
        if group_name not in {g["name"] for g in manager.list_groups()}:
            raise HTTPException(400, "group '%s' not found" % group_name)
    for key in ("timezone", "locale", "user_agent", "platform",
                "webgl_vendor", "webgl_renderer", "hardware_concurrency",
                "device_memory", "timezone_mode", "language_mode",
                "webrtc_mode", "location_mode", "location_perm",
                "display_lang_mode", "screen_mode", "fonts_mode",
                "webgl_mode", "webgpu_mode", "noise_canvas", "noise_webgl",
                "noise_audio", "noise_mediadevice", "noise_clientrects",
                "noise_speech", "ext_mode", "sync_mode", "bsettings_mode",
                "random_fingerprint"):
        if key in given:
            fields[key] = getattr(body, key)  # explicit null clears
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
            from src.fingerprints.pinned import (
                regenerate_fingerprint_fields)
            from src import paths as _paths
            regen = regenerate_fingerprint_fields(
                dict(persona), profile_dir=_paths.profile_dir(name))
            explicit = dict(fields)
            fields = dict(regen)
            fields.update(explicit)  # explicit fields win over regen
        except Exception as exc:
            raise HTTPException(
                500, "fingerprint regeneration failed: %s" % exc)
    try:
        persona = manager.update(name, **fields)
    except (KeyError, ValueError) as exc:
        raise HTTPException(400, str(exc))
    if group_given:
        try:
            manager.assign_group(name, group_name)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
    # Top-level columns the manager keeps outside the persona blob.
    if given & {"platform_acct", "startup_urls", "remark"}:
        import json as _json
        with manager._connect() as conn:
            if "platform_acct" in given:
                conn.execute(
                    "UPDATE profiles SET platform_acct = ? WHERE name = ?",
                    (body.platform_acct or None, name))
            if "startup_urls" in given:
                conn.execute(
                    "UPDATE profiles SET startup_urls = ? WHERE name = ?",
                    (_json.dumps(body.startup_urls or []), name))
            if "remark" in given:
                conn.execute(
                    "UPDATE profiles SET remark = ? WHERE name = ?",
                    (body.remark or None, name))
        persona = manager.get(name)
    if "proxy" in fields:
        _pin_sync(name, fields["proxy"])
    view = _view(persona)
    view["status"] = _status_of(name)
    return {"profile": view}


@router.delete("/profiles/{name}",
               dependencies=[Depends(require_bearer(_keys.SCOPE_WRITE))])
def v1_delete_profile(name: str):
    """Permanently delete a profile (refuses while running/driven)."""
    manager = _CTX.profile_manager
    _live_persona(name)
    _refuse_if_busy(name)
    manager.delete(name, permanent=True)
    with _human_lock:
        _human_requesters.pop(name, None)
    _pin_sync(name, None)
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
    persona = _live_persona(name)
    _geo_launch_gate(persona)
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
    _live_persona(name)
    return {"profile": name, "status": _status_of(name)}


# ---------------------------------------------------------------------------
# Agent drive sessions (Bearer-auth, profiles:drive)
# ---------------------------------------------------------------------------

class DriveCommandBody(BaseModel):
    """Body for POST /api/v1/profiles/{name}/drive/cmd (see src/drive.py)."""
    model_config = ConfigDict(extra="forbid")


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
    # Improvement #11/#14 drive surface:
    humanize: bool | None = None   # per-command behavior opt-out
    value: str | None = None       # select by value
    label: str | None = None       # select by label
    index: int | None = None       # select/tab index
    files: list[str] | None = None  # upload paths (on the dashboard PC)
    dx: float | None = None        # scroll deltas
    dy: float | None = None
    reason: str | None = None      # request_human reason
    # Lane G drive surface:
    target: str | None = None      # drag target selector/ref
    x: float | None = None         # click_at coordinates
    y: float | None = None
    fields: list | dict | None = None   # fill_form fields
    kind: str | None = None        # storage kind: local|session
    items: dict | None = None      # set_storage items
    clear: bool | None = None      # set_storage clear-first
    limit: int | None = None       # console/network log limit
    changes: bool | None = None    # attach element changes-diff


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
    return _live_persona(name)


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
    _geo_launch_gate(persona)
    try:
        session = get_drive_registry().open(persona, _CTX.browser_launcher)
    except DriveError as exc:
        raise HTTPException(409, str(exc))
    return {"profile": name, "drive": "active",
            "url": session.execute({"action": "content"}).get("url")}


@router.post("/profiles/{name}/drive/cmd")
def v1_drive_cmd(name: str, body: DriveCommandBody,
                 api_key=Depends(require_bearer(_keys.SCOPE_DRIVE))):
    """Run one drive command (goto/click/fill/type/eval/screenshot/...).

    Phase 1 / D1: only the public drive action allowlist may run
    here. In particular ``cookies`` (full cookie values incl.
    httpOnly) is facade-only — a drive-only key must not exfiltrate
    credentials that cookie export deliberately write-scopes.
    """
    from src.drive import PUBLIC_DRIVE_ACTIONS, DriveError
    if body.action not in PUBLIC_DRIVE_ACTIONS:
        raise HTTPException(
            403, "drive action %r is not available via drive/cmd"
            % (body.action,))
    _drive_persona(name)
    cmd = {k: v for k, v in body.model_dump().items() if v is not None}
    try:
        result = get_drive_registry().get(name).execute(cmd)
    except DriveError as exc:
        raise HTTPException(409, str(exc))
    if not result.get("ok"):
        raise HTTPException(422, result.get("error") or "command failed")
    if body.action == "request_human":
        record = api_key if isinstance(api_key, dict) \
            else current_api_key.get()
        with _human_lock:
            _human_requesters[name] = (record or {}).get("id")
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
    """Close the drive session and its browser. Allowed even for a
    trashed profile: closing a browser is always safe."""
    get_drive_registry().close(name)
    with _human_lock:
        _human_requesters.pop(name, None)
    return {"profile": name, "drive": "closed"}


# ---------------------------------------------------------------------------
# Lane G agent surface: bulk create, clone, proxy pool, extensions,
# proxy/IP/fingerprint checks. Same handlers serve REST + both MCP
# surfaces; proxy passwords and cookie_json never leave in a response.
# ---------------------------------------------------------------------------

class BulkCreateBody(BaseModel):
    """Body for POST /api/v1/profiles/bulk (pattern + proxy pool)."""
    model_config = ConfigDict(extra="forbid")


    pattern: str = "profile-{n}"   # must contain {n}
    count: int = 1
    start: int = 1
    os: str = "windows"
    engine: str | None = None
    client_tag: str | None = None
    proxy_names: list[str] = []
    proxy_mode: str = "order"      # order | random | none


class CloneBody(BaseModel):
    """Body for POST /api/v1/profiles/{name}/clone."""
    model_config = ConfigDict(extra="forbid")


    new_name: str
    # None = no proxy on the clone (never silently share the source's
    # exit IP); pass a saved proxy name to attach one explicitly.
    proxy_name: str | None = None


class SetProxiesBody(BaseModel):
    """Body for POST /api/v1/profiles/set-proxies (pool assignment)."""
    model_config = ConfigDict(extra="forbid")


    profiles: list[str] = []
    proxy_names: list[str] = []
    mode: str = "order"            # order | random
    # Explicit pairs alternative: [{profile, proxy_name}] ("" detaches).
    assignments: list[dict] | None = None


def _resolve_proxy_pool(proxy_names, count, mode):
    """Resolve saved proxies for ``count`` profiles per ``mode``.

    ``order`` refuses fewer proxies than profiles (accounts must never
    share an exit IP by accident); ``random`` picks with replacement;
    ``none``/empty pool yields Nones. Raises HTTPException on bad
    input. Returned dicts are internal (contain passwords) — callers
    must never serialize them.
    """
    import random as _random
    if mode not in ("order", "random", "none"):
        raise HTTPException(400, "proxy_mode must be order|random|none")
    names = [n for n in (proxy_names or []) if n]
    if mode == "none" or not names:
        return [None] * count
    if mode == "order" and len(names) < count:
        raise HTTPException(
            400, "order mode needs at least %d proxies for %d profiles "
                 "(got %d); refusing to share exit IPs"
                 % (count, count, len(names)))
    from src.proxy.manager import ProxyManager
    pm = ProxyManager()
    resolved = {}
    for proxy_name in names:
        try:
            resolved[proxy_name] = pm.get(proxy_name)
        except KeyError:
            raise HTTPException(400, "unknown proxy_name '%s'" % proxy_name)
    if mode == "order":
        return [resolved[names[i]] for i in range(count)]
    return [resolved[_random.choice(names)] for _ in range(count)]


@router.post("/profiles/bulk", status_code=201)
def v1_create_profiles_bulk(
        body: BulkCreateBody,
        api_key=Depends(require_bearer(_keys.SCOPE_WRITE))):
    """Bulk-create profiles by name pattern with a proxy pool.

    ``pattern`` must contain ``{n}`` (e.g. ``fb-{n}``); names are
    ``start..start+count-1``. Order-mode proxy assignment refuses
    fewer proxies than profiles. Existing names are skipped, not
    overwritten. Result: created names + skipped + per-item errors.
    """
    manager = _CTX.profile_manager
    if manager is None:
        raise HTTPException(500, "profile manager not configured")
    if "{n}" not in (body.pattern or ""):
        raise HTTPException(400, "pattern must contain {n}, e.g. 'fb-{n}'")
    if not (1 <= body.count <= 100):
        raise HTTPException(400, "count must be between 1 and 100")
    if body.os not in _VALID_OS:
        raise HTTPException(400, "os must be one of %s" % (list(_VALID_OS),))
    try:
        from src.engines import normalize_engine_name
        engine = normalize_engine_name(body.engine or "camoufox")
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    proxies = _resolve_proxy_pool(body.proxy_names, body.count,
                                  body.proxy_mode)
    names = [body.pattern.replace("{n}", str(body.start + i))
             for i in range(body.count)]
    items = [{"name": name, "os": body.os, "engine": engine,
              "client_tag": body.client_tag, "proxy": proxies[i]}
             for i, name in enumerate(names)]
    result = manager.bulk_create(items)
    failed = set(result["skipped"]) | {e["name"] for e in result["errors"]}
    for i, name in enumerate(names):
        if name not in failed:
            _pin_sync(name, proxies[i])
    return {"created": [n for n in names if n not in failed],
            "created_count": result["created"],
            "skipped": result["skipped"], "errors": result["errors"]}


@router.post("/profiles/{name}/clone", status_code=201)
def v1_clone_profile(name: str, body: CloneBody,
                     api_key=Depends(require_bearer(_keys.SCOPE_WRITE))):
    """Clone a profile's configuration under a new name.

    Same semantics as dashboard copy (C7 unified): FRESH
    fingerprint identity, NO session state, source proxy not
    shared unless ``proxy_name`` explicitly attaches one.
    """
    manager = _CTX.profile_manager
    if manager is None:
        raise HTTPException(500, "profile manager not configured")
    proxy = None
    if body.proxy_name:
        try:
            from src.proxy.manager import ProxyManager
            proxy = ProxyManager().get(body.proxy_name)
        except KeyError:
            raise HTTPException(
                400, "unknown proxy_name '%s'" % body.proxy_name)
    _live_persona(name)
    from src.profiles.clone import clone_profile
    try:
        persona, notes = clone_profile(
            manager, name, body.new_name or "", proxy=proxy)
    except KeyError:
        raise HTTPException(404, "no profile named '%s'" % name)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    _pin_sync(body.new_name, proxy)
    view = _view(persona)
    view["status"] = _status_of(body.new_name)
    return {"profile": view, "cloned_from": name,
            "session_copied": False, "clone": notes}


@router.post("/profiles/set-proxies")
def v1_set_proxies(body: SetProxiesBody,
                   api_key=Depends(require_bearer(_keys.SCOPE_WRITE))):
    """Assign saved proxies to profiles from a pool (or explicit pairs).

    Pool form: ``profiles`` + ``proxy_names`` + ``mode`` (order
    refuses fewer proxies than profiles). Pairs form:
    ``assignments=[{profile, proxy_name}]`` (``""`` detaches). Busy
    (running/driven) profiles are reported per-item, not edited.
    """
    manager = _CTX.profile_manager
    if manager is None:
        raise HTTPException(500, "profile manager not configured")
    if body.assignments:
        pairs = []
        for item in body.assignments:
            if not isinstance(item, dict) or not item.get("profile"):
                raise HTTPException(
                    400, "assignments need {profile, proxy_name}")
            pairs.append((item["profile"], item.get("proxy_name") or ""))
        from src.proxy.manager import ProxyManager
        pm = ProxyManager()
        resolved = []
        for profile_name, proxy_name in pairs:
            if not proxy_name:
                resolved.append((profile_name, None, ""))
                continue
            try:
                resolved.append((profile_name, pm.get(proxy_name),
                                 proxy_name))
            except KeyError:
                raise HTTPException(
                    400, "unknown proxy_name '%s'" % proxy_name)
    else:
        if not body.profiles:
            raise HTTPException(
                400, "provide profiles+proxy_names or assignments")
        proxies = _resolve_proxy_pool(body.proxy_names,
                                      len(body.profiles), body.mode)
        names = [n for n in (body.proxy_names or []) if n]
        resolved = []
        for i, profile_name in enumerate(body.profiles):
            proxy = proxies[i]
            proxy_name = ""
            if proxy is not None:
                # Recover the pool name for the shaped result.
                proxy_name = next(
                    (n for n in names
                     if proxy.get("name") == n), proxy.get("name") or "")
            resolved.append((profile_name, proxy, proxy_name))
    updated, errors = [], []
    for profile_name, proxy, proxy_name in resolved:
        try:
            existing = manager.get(profile_name)
        except KeyError:
            errors.append({"profile": profile_name,
                           "error": "no such profile"})
            continue
        if existing.get("deleted_at") is not None:
            errors.append({"profile": profile_name,
                           "error": "profile is in trash; restore first"})
            continue
        try:
            _refuse_if_busy(profile_name)
        except HTTPException as exc:
            errors.append({"profile": profile_name,
                           "error": str(exc.detail)})
            continue
        manager.update(profile_name, proxy=proxy)
        _pin_sync(profile_name, proxy)
        updated.append({"profile": profile_name,
                        "proxy_name": proxy_name or None})
    return {"updated": updated, "errors": errors}


@router.get("/profiles/{name}/extensions")
def v1_list_extensions(name: str,
                       api_key=Depends(require_bearer(_keys.SCOPE_READ))):
    """List a profile's extensions (name/enabled/engine/version only —
    no local paths). Agents can read, never install, via this API."""
    _drive_persona(name)
    from src.extensions.manager import list_extensions
    items = []
    for item in list_extensions(name):
        items.append({k: item.get(k) for k in (
            "name", "enabled", "engine", "version", "manifest_version",
            "manifest_name")})
    return {"profile": name, "extensions": items, "total": len(items)}


@router.post("/proxies/{proxy_name}/check")
def v1_check_proxy(proxy_name: str,
                   api_key=Depends(require_bearer(_keys.SCOPE_WRITE))):
    """Health-check a saved proxy (protocol + exit IP + latency).

    The stored password is used for auth and never returned. Note:
    the underlying check self-heals a wrong stored proxy type.
    """
    from src.proxy.manager import ProxyManager
    pm = ProxyManager()
    try:
        pm.get(proxy_name)
    except KeyError:
        raise HTTPException(404, "no proxy named '%s'" % proxy_name)
    result = pm.test_with_latency(proxy_name)
    return {"proxy": proxy_name, "ok": bool(result.get("ok")),
            "latency_ms": result.get("latency_ms"),
            "exit_ip": result.get("exit_ip"),
            "error": result.get("error"),
            "detected_type": result.get("detected_type")}


@router.post("/profiles/{name}/ip/check")
def v1_check_profile_ip(name: str,
                        api_key=Depends(require_bearer(_keys.SCOPE_WRITE))):
    """Geo cross-check: proxy exit country vs persona timezone/locale.

    Returns ok/warn/fail (or no_proxy) with warnings. Read-only; the
    launch refusal is a separate opt-in operator setting.
    """
    persona = _drive_persona(name)
    from src.proxy.geo_check import check_profile_geo
    return {"profile": name, **check_profile_geo(persona)}


@router.post("/profiles/{name}/fingerprint/check")
def v1_check_fingerprint(name: str,
                         api_key=Depends(require_bearer(_keys.SCOPE_DRIVE))):
    """Live fingerprint leak probe on the profile's drive session.

    Requires an active drive session (409 otherwise): the probe runs
    in a background about:blank tab of the driven browser and is
    assessed against the persona (UA/platform/touch/timezone/
    language/WebGL/WebRTC)."""
    from src.drive import DriveError
    _drive_persona(name)
    try:
        result = get_drive_registry().get(name).execute(
            {"action": "check_fingerprint"})
    except DriveError as exc:
        raise HTTPException(
            409, "%s (open a drive session first)" % exc)
    if not result.get("ok"):
        raise HTTPException(422, result.get("error") or "probe failed")
    return {"profile": name, **result}


# ---------------------------------------------------------------------------
# Drive human handoff, cookie tools, warm-up (improvement #11)
# Cookie values are credentials: export writes a file on the dashboard PC
# and returns only its basename + format (never values); import accepts
# values inbound, writes them via a 0600 temp file that is deleted after,
# and returns counts only. Both need profiles:write (drive alone is not
# enough to exfiltrate httpOnly cookies) and refuse while the profile is
# running/driven (one browser per profile directory).
# ---------------------------------------------------------------------------

class HumanAnswerBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    answer: str


@router.get("/profiles/{name}/drive/human")
def v1_drive_human_status(name: str,
                          api_key=Depends(require_bearer(_keys.SCOPE_DRIVE))):
    """Pending operator-handoff request for the drive session, if any.

    Phase 1 / D6: drive scope, not read — the result carries the
    operator's pasted answer (2FA/captcha), which a read-only key
    must not see. The driving agent (drive scope) polls it; the
    answer endpoint stays write-scoped so the agent cannot answer
    its own request.
    """
    _drive_persona(name)
    from src.drive import DriveError
    try:
        session = get_drive_registry().get(name)
    except DriveError:
        return {"profile": name, "status": "none"}
    return {"profile": name, **session.human_status()}


@router.post("/profiles/{name}/drive/human/answer")
def v1_drive_human_answer(name: str, body: HumanAnswerBody,
                          api_key=Depends(require_bearer(_keys.SCOPE_WRITE))):
    """Operator answers a drive_request_human handoff (write scope AND
    a different key than the requester: a write+drive key must not
    answer its own captcha/2FA request — lane-7 M4)."""
    _drive_persona(name)
    record = api_key if isinstance(api_key, dict) \
        else current_api_key.get()
    with _human_lock:
        requester = _human_requesters.get(name)
    if requester is not None and (record or {}).get("id") == requester:
        raise HTTPException(
            403, "the requesting key cannot answer its own human "
                 "handoff; a dashboard admin or a different key must")
    from src.drive import DriveError
    try:
        session = get_drive_registry().get(name)
    except DriveError as exc:
        raise HTTPException(409, str(exc))
    if not session.answer_human(body.answer):
        raise HTTPException(409, "no pending human request for '%s'" % name)
    with _human_lock:
        _human_requesters.pop(name, None)
    return {"profile": name, "status": "answered"}


class CookieExportBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fmt: str = "cookie-editor"  # cookie-editor | netscape | playwright


class CookieImportBody(BaseModel):
    # Either structured cookies or raw file text (JSON/Netscape). Values
    # are written to the profile and never echoed back.
    model_config = ConfigDict(extra="forbid")

    cookies: list | None = None
    text: str | None = None
    clear: bool = False


@router.post("/profiles/{name}/cookies/export")
def v1_cookie_export(name: str, body: CookieExportBody,
                     api_key=Depends(require_bearer(_keys.SCOPE_WRITE))):
    """Export cookies to a file on the dashboard PC. Shaped result only:
    basename + format — cookie values never leave in the response."""
    _drive_persona(name)
    _refuse_if_busy(name)
    from src.cookies.manager import export_cookies
    import os as _os
    result = export_cookies(name, fmt=body.fmt or "cookie-editor",
                            profile_manager=_CTX.profile_manager)
    if isinstance(result, dict) and result.get("error"):
        raise HTTPException(422, result["error"])
    from src.cookies.manager import count_exported_cookies
    count = count_exported_cookies(result)
    return {"profile": name, "exported": True, "format": body.fmt,
            "file": _os.path.basename(str(result)),
            "cookie_count": count,
            "warning": ("export contains 0 cookies"
                        if count == 0 else None)}


@router.post("/profiles/{name}/cookies/import")
def v1_cookie_import(name: str, body: CookieImportBody,
                     api_key=Depends(require_bearer(_keys.SCOPE_WRITE))):
    """Import cookies (structured list or raw JSON/Netscape text).
    Returns the imported count only."""
    _drive_persona(name)
    _refuse_if_busy(name)
    import json as _json
    import os as _os
    import tempfile as _tempfile
    if body.cookies is not None:
        if len(body.cookies) > 5000:
            raise HTTPException(400, "cookie import capped at 5000 cookies")
        text = _json.dumps(body.cookies)
    elif body.text:
        if len(body.text) > 2_000_000:
            raise HTTPException(400, "cookie import capped at 2MB")
        text = body.text
    else:
        raise HTTPException(400, "provide cookies:[...] or text")
    from src.cookies.manager import import_cookies
    fd, path = _tempfile.mkstemp(prefix="cookie-import-", suffix=".txt")
    try:
        _os.chmod(path, 0o600)
        with _os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        result = import_cookies(name, path, clear=body.clear,
                                profile_manager=_CTX.profile_manager)
    finally:
        try:
            _os.unlink(path)
        except OSError:
            pass
    if isinstance(result, dict) and result.get("error"):
        raise HTTPException(422, result["error"])
    return {"profile": name, "imported": int(result.get("imported", 0))}


class WarmupRunBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario: str = "youtube"
    headless: bool = True
    seed_history: bool = True


def _warmup_runs() -> dict:
    runs = _stores.get("warmup_runs")
    if runs is None:
        runs = {}
        _stores["warmup_runs"] = runs
    return runs


@router.post("/profiles/{name}/warmup/run", status_code=202)
def v1_warmup_run(name: str, body: WarmupRunBody,
                  api_key=Depends(require_bearer(_keys.SCOPE_DRIVE))):
    """Start a warm-up scenario in the background; poll warmup/status."""
    _drive_persona(name)
    _refuse_if_busy(name)
    from src.warmup import list_scenarios
    from src.warmup.scenarios import SCENARIO_ALIASES
    scenario = (body.scenario or "").strip().lower()
    valid = set(SCENARIO_ALIASES) | {x["id"] for x in list_scenarios()}
    if scenario not in valid:
        raise HTTPException(
            400, "unknown scenario '%s'; expected one of %s"
            % (body.scenario, sorted(SCENARIO_ALIASES)))
    runs = _warmup_runs()
    lock = _stores.setdefault("warmup_lock", threading.Lock())
    with lock:
        current = runs.get(name)
        if current and current.get("status") == "running":
            raise HTTPException(
                409, "warm-up already running for '%s'" % name)
        runs[name] = {"status": "running", "scenario": scenario,
                      "result": None}
    from src.profiles.locks import (
        ProfileLockedError, acquire_profile_lock)
    try:
        profile_lock = acquire_profile_lock(name, owner="warmup")
    except ProfileLockedError as exc:
        with lock:
            runs.pop(name, None)
        raise HTTPException(409, str(exc))

    def _worker():
        try:
            if _CTX.warmup_runner_factory is not None:
                runner = _CTX.warmup_runner_factory()
            else:
                from src.warmup import WarmupRunner
                runner = WarmupRunner()
            result = runner.run(name, scenario=scenario,
                                headless=body.headless,
                                seed_history=body.seed_history)
            ok = bool(isinstance(result, dict)
                      and result.get("success"))
            runs[name] = {"status": "done" if ok else "error",
                          "scenario": scenario, "result": result}
        except Exception as exc:  # runner.run never raises; belt+braces
            runs[name] = {"status": "error", "scenario": scenario,
                          "result": {"success": False,
                                     "errors": [str(exc)[:300]]}}
        finally:
            try:
                profile_lock.release()
            except Exception:
                pass

    threading.Thread(target=_worker, name="v1-warmup-%s" % name,
                     daemon=True).start()
    return {"profile": name, "warmup": "running", "scenario": scenario}


@router.get("/profiles/{name}/warmup/status")
def v1_warmup_status(name: str,
                     api_key=Depends(require_bearer(_keys.SCOPE_READ))):
    """Warm-up state for a profile: none|running|done|error + result."""
    _drive_persona(name)
    run = _warmup_runs().get(name)
    if run is None:
        return {"profile": name, "warmup": "none", "result": None}
    return {"profile": name, "warmup": run["status"],
            "scenario": run.get("scenario"), "result": run.get("result")}


# ---------------------------------------------------------------------------
# Full Session Import from a live AdsPower app (shared service:
# src.migrate.full_session — the same code the dashboard uses)
# ---------------------------------------------------------------------------

class FullSessionImportBody(BaseModel):
    """Body for POST /api/v1/migrate/adspower/full-session."""
    model_config = ConfigDict(extra="forbid")


    profile_id: str | None = None
    profile_no: str | None = None


@router.get("/migrate/adspower/profiles")
def v1_list_adspower_profiles(
        api_key=Depends(require_bearer(_keys.SCOPE_WRITE))):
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
            actor_role="admin", expires_days=body.expires_days)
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
    from src.security.crypto import decrypt_value
    ok = _webhooks._deliver(row["url"], decrypt_value(row["secret"]), {
        "event": "webhook.test",
        "at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "note": "test delivery from the antidetect dashboard",
    })
    return {"delivered": ok}


# ---------------------------------------------------------------------------
# Canonical MCP tool table (improvement #11)
# One table drives both MCP surfaces: the hosted server (src/mcp_host.py)
# registers a tool per row, and agent/sync_mcp.py regenerates/verifies the
# local stdio server (agent/mcp_server.py) against the same rows — the two
# surfaces drifted before (20 vs 18) precisely because no table existed.
# ``scope`` is the API-key scope the tool enforces; cookie tools are
# write-scoped (values are credentials) and shaped counts/basename only.
# ---------------------------------------------------------------------------

MCP_TOOL_TABLE = [
    # read_only/destructive/open_world become MCP ToolAnnotations on
    # both surfaces (clients can gate destructive calls). open_world
    # = reaches the public internet / a live page.
    {"name": "list_profiles", "scope": "profiles:read", "read_only": True},
    {"name": "get_profile", "scope": "profiles:read", "read_only": True},
    {"name": "create_profile", "scope": "profiles:write"},
    {"name": "create_profiles_bulk", "scope": "profiles:write"},
    {"name": "clone_profile", "scope": "profiles:write"},
    {"name": "edit_profile", "scope": "profiles:write"},
    {"name": "delete_profile", "scope": "profiles:write", "destructive": True},
    {"name": "launch_profile", "scope": "profiles:launch", "open_world": True},
    {"name": "stop_profile", "scope": "profiles:launch"},
    {"name": "profile_status", "scope": "profiles:read", "read_only": True},
    {"name": "list_extensions", "scope": "profiles:read", "read_only": True},
    {"name": "set_proxies", "scope": "profiles:write"},
    {"name": "check_proxy", "scope": "profiles:write", "open_world": True},  # not read-only: self-heals/updates proxy state (D14)
    {"name": "check_profile_ip", "scope": "profiles:write", "open_world": True},
    {"name": "check_fingerprint", "scope": "profiles:drive", "read_only": True, "open_world": True},
    {"name": "list_adspower_profiles", "scope": "profiles:write"},
    {"name": "import_adspower_full_session", "scope": "profiles:write"},
    {"name": "drive_open", "scope": "profiles:drive", "open_world": True},
    {"name": "drive_close", "scope": "profiles:drive"},
    {"name": "drive_goto", "scope": "profiles:drive", "open_world": True},
    {"name": "drive_reload", "scope": "profiles:drive", "open_world": True},
    {"name": "drive_click", "scope": "profiles:drive", "open_world": True},
    {"name": "drive_click_at", "scope": "profiles:drive", "open_world": True},
    {"name": "drive_drag", "scope": "profiles:drive", "open_world": True},
    {"name": "drive_fill", "scope": "profiles:drive", "open_world": True},
    {"name": "drive_fill_form", "scope": "profiles:drive", "open_world": True},
    {"name": "drive_type", "scope": "profiles:drive", "open_world": True},
    {"name": "drive_keyboard_type", "scope": "profiles:drive", "open_world": True},
    {"name": "drive_press", "scope": "profiles:drive", "open_world": True},
    {"name": "drive_wait_for", "scope": "profiles:drive", "read_only": True, "open_world": True},
    {"name": "drive_content", "scope": "profiles:drive", "read_only": True, "open_world": True},
    {"name": "drive_screenshot", "scope": "profiles:drive", "open_world": True},  # writes a file when path given (D14)
    {"name": "drive_eval", "scope": "profiles:drive", "open_world": True},
    {"name": "drive_snapshot", "scope": "profiles:drive", "read_only": True, "open_world": True},
    {"name": "drive_back", "scope": "profiles:drive", "open_world": True},
    {"name": "drive_forward", "scope": "profiles:drive", "open_world": True},
    {"name": "drive_tabs", "scope": "profiles:drive", "read_only": True},
    {"name": "drive_tab_new", "scope": "profiles:drive", "open_world": True},
    {"name": "drive_tab_select", "scope": "profiles:drive"},
    {"name": "drive_tab_close", "scope": "profiles:drive", "destructive": True},
    {"name": "drive_scroll", "scope": "profiles:drive", "open_world": True},
    {"name": "drive_hover", "scope": "profiles:drive", "open_world": True},
    {"name": "drive_select", "scope": "profiles:drive", "open_world": True},
    {"name": "drive_upload", "scope": "profiles:drive", "open_world": True},
    {"name": "drive_console_logs", "scope": "profiles:drive", "read_only": True},
    {"name": "drive_network_log", "scope": "profiles:drive", "read_only": True},
    {"name": "drive_get_storage", "scope": "profiles:drive", "read_only": True, "open_world": True},
    {"name": "drive_set_storage", "scope": "profiles:drive", "open_world": True},
    {"name": "drive_request_human", "scope": "profiles:drive"},
    {"name": "drive_human_status", "scope": "profiles:drive", "read_only": True},
    {"name": "cookie_export", "scope": "profiles:write"},
    {"name": "cookie_import", "scope": "profiles:write", "destructive": True},
    {"name": "warmup_run", "scope": "profiles:drive", "open_world": True},
    {"name": "warmup_status", "scope": "profiles:read", "read_only": True},
]
