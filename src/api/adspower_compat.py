"""AdsPower Local API compatibility facade (opt-in, loopback only).

AdsPower-ecosystem tools (Puppeteer / Playwright ``connect_over_cdp`` /
Selenium scripts written against AdsPower's Local API) can drive this
browser through the familiar AdsPower shape. The operation surface is
the 14 operations documented by AliasMode's AdsPower-shaped Local API
(``docs/public/local-api.openapi.json`` in their repo; pattern-level
reimplementation, no code copied):

    GET  /status, GET /api/v1/status
    GET  /api/v1/browser/start?user_id=&launch_args=[]
    GET  /api/v1/browser/stop?user_id=
    GET  /api/v1/browser/active?user_id=
    GET  /api/v1/browser/cookies?user_id=&urls=a,b   (extension op)
    POST /api/v2/browser-profile/delete-cache        {profile_id, type}
    POST /api/v2/browser-profile/new-identity        {profile_id} (ext)
    GET  /api/v1/group/list, POST /api/v1/group/create
    GET  /api/v1/user/list
    POST /api/v1/user/create | delete | update

Every facade response is HTTP 200 with the AdsPower envelope
``{"code": 0|-1, "msg": str, "data": ...}`` — including unknown routes
under the compat namespaces (``code: -1``). The only non-200 answers
are the security gate's refusals (disabled / non-loopback / bad
Origin-Host), which are not facade operations at all.

Identity mapping: profiles are keyed by name in this product, so
``user_id`` IS the profile name (a numeric ``user_id`` that matches no
name falls back to the SQLite rowid exposed as ``serial_number``).
Renaming a profile therefore changes its ``user_id`` — documented,
not hidden. ``group_id`` is the group name; ``"0"`` (and ``""``) mean
ungrouped, matching AdsPower.

Browser start / CDP honesty (experiment 2026-12-12, this VM):
Patchright ``launch_persistent_context`` with
``--remote-debugging-port=<n> --remote-debugging-address=127.0.0.1``
exposes a real CDP endpoint: ``/json/version`` returns
``webSocketDebuggerUrl`` and a separate process attached with
Playwright ``connect_over_cdp``, shared the persistent context
(cookies set externally were visible to the owner), reported
``navigator.webdriver == False``, and its ``browser.close()`` merely
disconnected — the owner browser stayed alive. So Patchright profiles
return a real ``data.ws.puppeteer`` + ``data.debug_port``.
Camoufox (Firefox) can never serve CDP, and its Playwright-server
equivalent (``camoufox.server.launch_server``) explicitly rejects
persistent contexts ("Playwright cannot serve a persistent context
over a websocket endpoint"), so there is no honest ``ws.playwright``
for our persistent Camoufox profiles. ``browser/start`` on a Camoufox
profile still starts the browser (drive-backed) and returns
``code: -1`` with the reason plus honest session fields — it never
fabricates a ws endpoint. The same applies to a profile already
running in the dashboard (launched without a debug port): start
refuses with ``code: -1`` instead of inventing a ws URL.

Facade-started browsers are drive sessions (``src/drive.py``): they
share the profile lock and the dashboard's "running" overlay, and can
be driven through the Bearer-authenticated v1 drive endpoints too.

SECURITY — read before enabling. In AdsPower/AliasMode this API is
unauthenticated by design; any local process can start/stop/delete
profiles and read cookies, and the CDP ws endpoint is full browser
control. Ours is therefore:
  * OPT-IN: default OFF (setting ``adspower_compat_enabled``), toggled
    from the dashboard API modal (sidebar -> API, admin only);
  * loopback-only, DIRECT connections only: the client address must
    be loopback AND the Host header must strictly name a loopback
    host, AND no forwarding headers may be present
    (X-Forwarded-*/Forwarded/X-Real-IP/CF-*/Tailscale identity).
    DECISION (deep10 F1): behind Tailscale Serve / any tunnel or
    reverse proxy the proxy connects from loopback and Host is
    attacker-controlled, so a forwarded request is REFUSED outright
    — the facade is for tools running on this PC connecting
    directly to 127.0.0.1; remote AI uses the Bearer API/MCP. This
    keeps Husnain's local AdsPower-ecosystem tools working while
    closing the proxy+forged-Host unauthenticated path;
  * Origin/Referer/Sec-Fetch-Site checks: a web page on another origin
    cannot drive the facade (browser CSRF defence for the mutating
    GETs ``browser/start|stop``); non-browser tools send no Origin
    and are unaffected;
  * POSTs must carry ``Content-Type: application/json`` (a browser
    "simple request" cannot set that without a CORS preflight, which
    we never grant);
  * proxy passwords are never returned or logged; cookie VALUES are
    returned only by the cookies op, only to a loopback caller, only
    while the toggle is on — that is the AdsPower op's semantics and
    the risk the toggle label states.
Residual risk while enabled: any process running as any local user,
and any local web page served from a loopback origin, can use the
facade. Enable it only while AdsPower-ecosystem tooling needs it.

Ignored-field honesty: AdsPower payloads carry large
``fingerprint_config`` blocks and account credentials
(username/password/email/fakey). We honour name, group, platform
(``domain_name``), proxy and ``fingerprint_config.screen_resolution``
(plus our ``engine`` extension) and report everything else we did not
apply in ``data.ignored_fields`` — fingerprint fields are NEVER
silently pretended to be applied; the fingerprint comes from our own
pinned generator. Credentials are not stored at all (no credential
store exists yet), so they are reported ignored rather than kept in
the persona blob.
"""

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import datetime
import json
import os
import re
import secrets
import shutil
import socket
import threading
import time
import urllib.parse
import urllib.request

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

#: ProfileManager settings key for the opt-in toggle (default OFF).
SETTING_KEY = "adspower_compat_enabled"

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})
_ALL_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]

router = APIRouter()


# ---------------------------------------------------------------------------
# Context: supplied by src.api.mount_api()
# ---------------------------------------------------------------------------

class CompatContext:
    """Wiring between the facade and the running GUI server.

    Mirrors ``src.api.v1.ApiContext``: the same manager getter and
    launch/stop/status/browser-launcher callables, so facade browsers
    share the dashboard's registries instead of forking a lifecycle.
    ``drive_registry_getter`` returns the shared DriveRegistry.
    """

    def __init__(self, profile_manager_getter, *, launch_profile=None,
                 stop_profile=None, profile_status=None,
                 browser_launcher=None, drive_registry_getter=None):
        self.profile_manager_getter = profile_manager_getter
        self.launch_profile = launch_profile
        self.stop_profile = stop_profile
        self.profile_status = profile_status
        self.browser_launcher = browser_launcher
        self.drive_registry_getter = drive_registry_getter

    @property
    def profile_manager(self):
        return self.profile_manager_getter()

    def drive_registry(self):
        if self.drive_registry_getter is not None:
            return self.drive_registry_getter()
        from src.api.v1 import get_drive_registry
        return get_drive_registry()


_CTX = CompatContext(lambda: None)
_ctx_lock = threading.Lock()

#: Facade-started sessions: name -> {"port": int|None, "engine": str,
#: "started_at": float}. A name is present only while its drive
#: session is (believed) alive; liveness is re-checked per request.
_sessions: dict = {}
_sessions_lock = threading.Lock()


def configure(context: CompatContext) -> None:
    """Install the live context (called once by ``mount_api``)."""
    global _CTX
    with _ctx_lock:
        _CTX = context


def is_enabled(manager=None) -> bool:
    """True only when the operator opted in (default OFF)."""
    try:
        manager = manager or _CTX.profile_manager
        if manager is None:
            return False
        return str(manager.get_setting(SETTING_KEY, "0")).strip() in (
            "1", "true", "True", "yes", "on")
    except Exception:
        return False


def set_enabled(enabled: bool, manager=None) -> bool:
    manager = manager or _CTX.profile_manager
    if manager is None:
        raise RuntimeError("profile manager not configured")
    manager.set_setting(SETTING_KEY, "1" if enabled else "0")
    return is_enabled(manager)


# ---------------------------------------------------------------------------
# Envelope + security gate
# ---------------------------------------------------------------------------

def _ok(data=None, msg="success"):
    return JSONResponse({"code": 0, "msg": msg, "data": data or {}},
                        status_code=200)


def _err(msg, data=None):
    # Redact credential-shaped text: downstream str(exc) messages
    # must never echo a submitted secret back (lane6).
    from src.api.v1 import redact_error_text
    return JSONResponse(
        {"code": -1, "msg": redact_error_text(msg), "data": data or {}},
        status_code=200)


def _refuse(status, msg):
    """Gate refusal: envelope body, honest HTTP status (not a facade op)."""
    from src.api.v1 import redact_error_text
    return JSONResponse(
        {"code": -1, "msg": redact_error_text(msg), "data": {}},
        status_code=status)


_COMPAT_EXACT = frozenset({"/status", "/api/v1/status"})
_COMPAT_PREFIXES = ("/api/v1/browser/", "/api/v1/user/",
                    "/api/v1/group/", "/api/v2/browser-profile/")


def is_compat_path(path: str) -> bool:
    return path in _COMPAT_EXACT or path.startswith(_COMPAT_PREFIXES)


def _host_only(value: str) -> str:
    """Strict Host parse: ``host`` or ``host:port`` / ``[v6][:port]``
    only — trailing junk (``[::1]junk``) is NOT a loopback host."""
    value = (value or "").strip().lower()
    if not value or any(c in value for c in " /\\@#?"):
        return ""
    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            return ""
        host, rest = value[:end + 1], value[end + 1:]
        if rest and not (rest.startswith(":")
                         and rest[1:].isdigit()):
            return ""
        return host
    if value.count(":") > 1:
        return ""  # bare IPv6 without brackets is not a valid Host
    if ":" in value:
        host, port = value.rsplit(":", 1)
        if not port.isdigit():
            return ""
        return host
    return value


_FORWARDING_HEADERS = (
    "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto",
    "x-forwarded-port", "x-forwarded-server", "forwarded",
    "x-real-ip", "via", "true-client-ip", "x-original-host",
    "x-original-forwarded-for", "x-cluster-client-ip",
    "fastly-client-ip", "x-envoy-external-address",
    "x-envoy-original-dst-host", "cf-connecting-ip", "cf-ray",
    "tailscale-user-login", "tailscale-user-name",
    "x-tailscale-user", "ngrok-skip-browser-warning")


def _origin_is_loopback(value: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(value)
    except Exception:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    return (parsed.hostname or "").lower() in _LOOPBACK_HOSTS


def gate_check(request: Request):
    """Security gate for every compat request.

    Returns None when the request may proceed, else a refusal
    response: 404 while the toggle is off (the facade does not exist),
    403 for non-loopback clients, non-loopback Host (DNS rebinding),
    cross-origin browser requests (CSRF), or non-JSON POSTs.
    """
    if not is_enabled():
        return _refuse(404, "AdsPower Local API compatibility is "
                            "disabled (enable it in the dashboard: "
                            "sidebar -> API)")
    # Forwarded = arrived via a proxy/tunnel (Tailscale Serve,
    # Cloudflare, ...): client+Host are then forgeable. Refuse.
    for header in _FORWARDING_HEADERS:
        if request.headers.get(header):
            return _refuse(
                403, "AdsPower Local API compatibility refuses "
                     "forwarded/proxied requests; connect directly "
                     "to 127.0.0.1 on this PC (remote access uses "
                     "the Bearer API/MCP)")
    client_host = (request.client.host if request.client else "") or ""
    import ipaddress as _ip
    try:
        client_ok = _ip.ip_address(client_host).is_loopback
    except ValueError:
        client_ok = client_host.lower() in _LOOPBACK_HOSTS
    if not client_ok:
        return _refuse(403, "AdsPower Local API compatibility is "
                            "loopback-only")
    host = _host_only(request.headers.get("host", ""))
    if host not in _LOOPBACK_HOSTS:
        return _refuse(403, "AdsPower Local API compatibility requires "
                            "a loopback Host header")
    origin = request.headers.get("origin")
    if origin and not _origin_is_loopback(origin):
        return _refuse(403, "cross-origin requests are refused")
    referer = request.headers.get("referer")
    if referer and not _origin_is_loopback(referer):
        return _refuse(403, "cross-origin requests are refused")
    if (request.headers.get("sec-fetch-site") or "").lower() == "cross-site":
        return _refuse(403, "cross-site requests are refused")
    if request.method == "POST":
        ctype = (request.headers.get("content-type") or "").lower()
        if not ctype.startswith("application/json"):
            return _refuse(403, "POST requires Content-Type: "
                                "application/json")
    return None


def _gate_or_none(request: Request):
    return gate_check(request)


# ---------------------------------------------------------------------------
# Profile / identity helpers
# ---------------------------------------------------------------------------

def _manager():
    manager = _CTX.profile_manager
    if manager is None:
        raise RuntimeError("profile manager not configured")
    return manager


def _serial_map(manager) -> dict:
    """name -> (rowid, created_epoch) for live profiles."""
    out = {}
    try:
        with manager._connect() as conn:
            rows = conn.execute(
                "SELECT rowid, name, created_at FROM profiles "
                "WHERE deleted_at IS NULL").fetchall()
    except Exception:
        return out
    for row in rows:
        created = 0
        raw = row["created_at"]
        if raw:
            try:
                created = int(datetime.datetime.fromisoformat(
                    str(raw).replace("Z", "+00:00")).timestamp())
            except Exception:
                created = 0
        out[row["name"]] = (int(row["rowid"]), created)
    return out


def _resolve_name(manager, user_id, allow_trashed=False):
    """Map an AdsPower user_id to a profile name, or None.

    Name wins; a purely numeric id with no matching name falls back
    to the serial_number (SQLite rowid) we report in user/list.
    """
    uid = str(user_id or "").strip()
    if not uid:
        return None
    try:
        persona = manager.get(uid)
        if persona.get("deleted_at") is not None and not allow_trashed:
            return None  # trashed profiles are not facade-operable
        return uid
    except KeyError:
        pass
    if uid.isdigit():
        for name, (rowid, _created) in _serial_map(manager).items():
            if rowid == int(uid):
                return name
    return None


def _group_id_of(persona) -> str:
    return persona.get("group_name") or "0"


def _dashboard_status(name) -> str:
    if _CTX.profile_status is not None:
        try:
            return _CTX.profile_status(name) or "stopped"
        except Exception:
            pass
    return "stopped"


def _drive_active(name) -> bool:
    try:
        return _CTX.drive_registry().is_active(name)
    except Exception:
        return False


_LIVE_DASH = ("running", "starting", "downloading", "stopping",
              "exit_unconfirmed")


def _held(name) -> bool:
    """Any holder: drive, dashboard live/stopping, or a non-stale
    profile lock (sync/warmup/RPA/cookie launches hold it)."""
    if _drive_active(name):
        return True
    if _dashboard_status(name) in _LIVE_DASH:
        return True
    try:
        from src.profiles.locks import lock_file_state, lock_is_stale
        exists, info, _age, young = lock_file_state(name)
        if exists and young:
            return True  # F23/F3: competitor mid-acquisition
        if info and not lock_is_stale(info):
            return True
    except Exception:
        pass
    return False


def _session_record(name):
    with _sessions_lock:
        record = _sessions.get(name)
    if record is not None and not _drive_active(name):
        with _sessions_lock:
            _sessions.pop(name, None)
        return None
    return record


def _probe_ws(port):
    """Real CDP ws URL from the browser's /json/version, or None.

    Never fabricates: the URL is whatever the running Chromium
    reports, verified to be loopback before it is handed out.
    """
    if not port:
        return None
    try:
        with urllib.request.urlopen(
                "http://127.0.0.1:%d/json/version" % int(port),
                timeout=2) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None
    ws = payload.get("webSocketDebuggerUrl") or ""
    parsed = urllib.parse.urlparse(ws)
    if parsed.scheme not in ("ws", "wss"):
        return None
    if (parsed.hostname or "").lower() not in _LOOPBACK_HOSTS:
        return None
    return ws


def _free_loopback_port() -> int:
    sock = socket.socket()
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


def _touch_last_open(manager, name):
    try:
        manager.update(name, adspower_last_open=int(time.time()))
    except Exception:
        pass


def _last_open_of(persona) -> int:
    try:
        return int(persona.get("adspower_last_open") or 0)
    except (TypeError, ValueError):
        return 0


# ---------------------------------------------------------------------------
# Payload parsing (create/update): honoured vs honestly-ignored fields
# ---------------------------------------------------------------------------

_CREDENTIAL_FIELDS = ("username", "password", "email", "email_password",
                      "fakey")
_PROXY_TYPES = ("http", "https", "socks5", "socks4")


def _parse_proxy_config(body: dict):
    """Parse AdsPower ``user_proxy_config``.

    Returns ``(proxy_dict_or_None, present, error)``. ``present`` is
    False when the body carries no proxy config at all (leave the
    stored proxy alone on update); ``proxy_soft: "no_proxy"`` (or a
    ``proxy_type`` of ``no_proxy``) means explicitly no proxy.
    The password is stored in the persona like every other proxy in
    this product and is never returned by the facade.
    """
    cfg = body.get("user_proxy_config")
    if cfg is None:
        return None, False, None
    if not isinstance(cfg, dict):
        return None, True, "user_proxy_config must be an object"
    soft = str(cfg.get("proxy_soft") or "").strip().lower()
    ptype = str(cfg.get("proxy_type") or "").strip().lower()
    if soft == "no_proxy" or ptype in ("no_proxy", "noproxy", ""):
        if soft == "no_proxy" or ptype == "no_proxy":
            return None, True, None
        if not cfg.get("proxy_host"):
            return None, True, None
    if ptype not in _PROXY_TYPES:
        return None, True, "unsupported proxy_type %r" % ptype
    host = str(cfg.get("proxy_host") or "").strip()
    try:
        port = int(cfg.get("proxy_port") or 0)
    except (TypeError, ValueError):
        port = 0
    if not host or not (1 <= port <= 65535):
        return None, True, "user_proxy_config needs proxy_host and a valid proxy_port"
    return {
        "type": ptype, "host": host, "port": port,
        "username": cfg.get("proxy_user") or None,
        "password": cfg.get("proxy_password") or None,
    }, True, None


def _parse_screen(body: dict):
    """``fingerprint_config.screen_resolution`` ("1920_1080") -> (w, h)."""
    cfg = body.get("fingerprint_config")
    if not isinstance(cfg, dict):
        return None
    raw = str(cfg.get("screen_resolution") or "").strip()
    match = re.fullmatch(r"(\d{3,5})[_x](\d{3,5})", raw)
    if not match:
        return None
    width, height = int(match.group(1)), int(match.group(2))
    if not (320 <= width <= 7680 and 240 <= height <= 4320):
        return None
    return width, height


def _ignored_fields(body: dict) -> list:
    """Fields present in the payload that we do NOT apply.

    Reported back in ``data.ignored_fields`` so a client can see its
    fingerprint/credential settings were not silently pretended to
    take effect (see module docstring).
    """
    ignored = []
    for field in _CREDENTIAL_FIELDS:
        if body.get(field):
            ignored.append(field)
    cfg = body.get("fingerprint_config")
    if isinstance(cfg, dict):
        for key in cfg:
            if key == "screen_resolution" and _parse_screen(body):
                continue
            ignored.append("fingerprint_config." + str(key))
    for key in ("cookie", "cookies", "ip_checker", "country", "region",
                "city", "remark", "tabs", "open_urls"):
        if body.get(key):
            ignored.append(key)
    known = {"name", "group_id", "domain_name", "engine", "user_id",
             "user_proxy_config", "fingerprint_config",
             *_CREDENTIAL_FIELDS,
             "cookie", "cookies", "ip_checker", "country", "region",
             "city", "remark", "tabs", "open_urls"}
    for key in body:
        if key not in known and key not in ignored:
            ignored.append(str(key))
    return ignored


def _ensure_group(manager, group_id):
    """Resolve an AdsPower group_id to a group name (None=ungrouped),
    creating the group registry entry when missing (idempotent)."""
    gid = str(group_id or "").strip()
    if gid in ("", "0"):
        return None
    try:
        manager.create_group(gid)
    except ValueError:
        pass  # already exists
    return gid


async def _json_body(request: Request) -> dict:
    try:
        body = await request.json()
    except Exception:
        return {}
    return body if isinstance(body, dict) else {}


def _pagination(request: Request):
    try:
        page = max(1, int(request.query_params.get("page") or 1))
    except ValueError:
        page = 1
    try:
        size = int(request.query_params.get("page_size") or 100)
    except ValueError:
        size = 100
    return page, max(1, min(size, 1000))


def _page_slice(items, page, size):
    start = (page - 1) * size
    return items[start:start + size]


# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------

@router.api_route("/status", methods=_ALL_METHODS)
@router.api_route("/api/v1/status", methods=_ALL_METHODS)
def compat_status(request: Request):
    refused = _gate_or_none(request)
    if refused is not None:
        return refused
    try:
        manager = _manager()
        total = len(manager.list())
    except Exception:
        total = 0
    with _sessions_lock:
        facade_active = sum(1 for n in list(_sessions)
                            if _drive_active(n))
    return _ok({
        "status": "running",
        "profiles": total,
        "admission": {"facade_sessions": facade_active},
    })


# ---------------------------------------------------------------------------
# Browser start / stop / active / cookies
# ---------------------------------------------------------------------------

def _start_data(name, persona, record):
    """Honest start/active payload for a facade session.

    Returns ``(code, msg, data)``: code 0 only when a real CDP ws
    endpoint was probed from the running browser.
    """
    engine = record.get("engine") or persona.get("engine") or "camoufox"
    data = {
        "user_id": name,
        "status": "Active",
        "lifecycle": "running",
        "engine": engine,
        "webdriver": "",
        "debug_port": "",
        "ws": {},
    }
    if engine == "patchright":
        ws = _probe_ws(record.get("port"))
        if ws:
            data["ws"] = {"puppeteer": ws}
            data["debug_port"] = str(record["port"])
            return 0, "success", data
        return -1, ("browser is running but its CDP endpoint did not "
                    "answer on loopback; no ws endpoint to hand out"), data
    data["drive"] = {
        "hint": "drive this profile via POST /api/v1/profiles/%s/drive/open|cmd "
                "with a Bearer API key (profiles:drive scope)" % name,
    }
    return -1, ("browser started, but the Camoufox (Firefox) engine has "
                "no CDP or Playwright-server ws endpoint for persistent "
                "profiles; ws fields are intentionally empty"), data


def _apply_launch_args(name, raw_args):
    """Honour http(s) URL launch_args; ignore everything else.

    Returns a warning string for ignored args (never passes raw flags
    to the browser — an AdsPower client must not inject Chromium
    switches through the facade).
    """
    if not raw_args:
        return None
    try:
        args = json.loads(raw_args)
    except Exception:
        return "launch_args was not a JSON list and was ignored"
    if not isinstance(args, list):
        return "launch_args was not a JSON list and was ignored"
    urls = [a for a in args if isinstance(a, str)
            and a.lower().startswith(("http://", "https://"))]
    ignored = [a for a in args if a not in urls]
    warnings = []
    if len(urls) > 5:
        warnings.append(
            "%d launch URL(s) past the first 5 were not opened"
            % (len(urls) - 5))
    if urls:
        try:
            session = _CTX.drive_registry().get(name)
            result = session.execute(
                {"action": "goto", "url": urls[0]})
            if isinstance(result, dict) and result.get("ok") is False:
                warnings.append("launch URL navigation failed: %s"
                                % str(result.get("error"))[:160])
            for url in urls[1:5]:
                result = session.execute(
                    {"action": "tab_new", "url": url})
                if isinstance(result, dict) \
                        and result.get("ok") is False:
                    warnings.append(
                        "launch tab navigation failed: %s"
                        % str(result.get("error"))[:160])
        except Exception as exc:
            warnings.append("launch URL navigation failed: %s"
                            % str(exc)[:160])
    if ignored:
        warnings.append(
            "ignored launch_args (only http(s) URLs are honoured): "
            + ", ".join(str(a)[:60] for a in ignored[:5]))
    return "; ".join(warnings) or None


@router.api_route("/api/v1/browser/start", methods=_ALL_METHODS)
def compat_browser_start(request: Request):
    """Synchronous start (AdsPower semantics): blocks until the
    browser is up, then returns the CDP ws for Patchright profiles."""
    refused = _gate_or_none(request)
    if refused is not None:
        return refused
    try:
        manager = _manager()
    except RuntimeError as exc:
        return _err(exc)
    name = _resolve_name(manager, request.query_params.get("user_id"))
    if name is None:
        return _err("user_id is required and must name an existing profile")
    persona = manager.get(name)
    engine = (persona.get("engine") or "camoufox").strip().lower()

    record = _session_record(name)
    if record is not None:
        code, msg, data = _start_data(name, persona, record)
        warning = _apply_launch_args(
            name, request.query_params.get("launch_args"))
        if warning:
            data["warning"] = warning
        return _ok(data, msg) if code == 0 else _err(msg, data)
    if _drive_active(name):
        return _err("profile '%s' already has an agent drive session "
                    "without a CDP debug port; stop it first" % name,
                    {"user_id": name, "status": "Active",
                     "lifecycle": "running", "engine": engine,
                     "ws": {}, "debug_port": ""})
    dash = _dashboard_status(name)
    if dash in ("running", "starting", "downloading"):
        return _err("profile '%s' is already %s in the dashboard, "
                    "launched without a CDP debug port; stop it and "
                    "start it through the Local API to get a ws "
                    "endpoint" % (name, dash),
                    {"user_id": name, "status": "Active",
                     "lifecycle": "starting" if dash != "running"
                     else "running",
                     "engine": engine, "ws": {}, "debug_port": ""})
    if _CTX.browser_launcher is None:
        return _err("browser launching is not wired in this build")

    launch_persona = dict(persona)
    port = None
    if engine == "patchright":
        port = _free_loopback_port()
        # Consumed (popped) by PatchrightEngine.launch_profile; the
        # stored persona is never mutated with the transient port.
        launch_persona["adspower_debug_port"] = port
    try:
        _CTX.drive_registry().open(launch_persona, _CTX.browser_launcher)
    except Exception as exc:
        return _err("browser start failed: %s" % str(exc)[:300])
    record = {"port": port, "engine": engine, "started_at": time.time()}
    with _sessions_lock:
        _sessions[name] = record
    _touch_last_open(manager, name)
    code, msg, data = _start_data(name, persona, record)
    warning = _apply_launch_args(name, request.query_params.get("launch_args"))
    if warning:
        data["warning"] = warning
    return _ok(data, msg) if code == 0 else _err(msg, data)


def _stop_browser(name) -> str:
    """Stop a profile's browser whoever owns it.

    Returns "stopped" / "inactive" / "close_pending" /
    "exit_unconfirmed" (F23: never report stopped while closing
    or exit-unconfirmed) / raises on failure.
    """
    stopped = False
    if _drive_active(name):
        if _CTX.drive_registry().close(name) is False:
            return "close_pending"
        stopped = True
    with _sessions_lock:
        _sessions.pop(name, None)
    dash = _dashboard_status(name)
    if dash in ("running", "starting", "downloading",
                "stopping", "exit_unconfirmed"):
        if _CTX.stop_profile is None:
            raise RuntimeError("profile stopping is not wired in this build")
        result = _CTX.stop_profile(name)
        status = (result or {}).get("status") \
            if isinstance(result, dict) else result
        if status in ("stopping", "exit_unconfirmed"):
            return status
        stopped = True
    return "stopped" if stopped else "inactive"


@router.api_route("/api/v1/browser/stop", methods=_ALL_METHODS)
def compat_browser_stop(request: Request):
    refused = _gate_or_none(request)
    if refused is not None:
        return refused
    try:
        manager = _manager()
    except RuntimeError as exc:
        return _err(exc)
    name = _resolve_name(manager, request.query_params.get("user_id"),
                         allow_trashed=True)
    if name is None:
        return _err("user_id is required and must name an existing profile")
    try:
        result = _stop_browser(name)
    except Exception as exc:
        return _err("browser stop failed: %s" % str(exc)[:300],
                    {"user_id": name, "status": "Active"})
    if result in ("close_pending", "stopping", "exit_unconfirmed"):
        # F23: honest pending state, retry stop to confirm.
        return _ok({"user_id": name, "status": "Active",
                    "lifecycle": result,
                    "already_inactive": False})
    # Idempotent: stopping an inactive browser is success (ecosystem
    # tools call stop defensively); data says it was already inactive.
    return _ok({"user_id": name, "status": "Inactive",
                "already_inactive": result == "inactive"})


@router.api_route("/api/v1/browser/active", methods=_ALL_METHODS)
def compat_browser_active(request: Request):
    refused = _gate_or_none(request)
    if refused is not None:
        return refused
    try:
        manager = _manager()
    except RuntimeError as exc:
        return _err(exc)
    name = _resolve_name(manager, request.query_params.get("user_id"))
    if name is None:
        return _err("user_id is required and must name an existing profile")
    persona = manager.get(name)
    record = _session_record(name)
    if record is not None:
        _code, _msg, data = _start_data(name, persona, record)
        # active reports state, not ws availability: always code 0,
        # ws present only when a real endpoint probed alive.
        return _ok(data)
    if _drive_active(name):
        return _ok({"user_id": name, "status": "Active",
                    "lifecycle": "running",
                    "engine": persona.get("engine") or "camoufox",
                    "ws": {}, "debug_port": ""})
    dash = _dashboard_status(name)
    if dash in ("running", "starting", "downloading",
                "stopping", "exit_unconfirmed"):
        return _ok({"user_id": name, "status": "Active",
                    "lifecycle": dash if dash in (
                        "stopping", "exit_unconfirmed")
                    else "running" if dash == "running"
                    else "starting",
                    "engine": persona.get("engine") or "camoufox",
                    "ws": {}, "debug_port": ""})
    return _ok({"user_id": name, "status": "Inactive",
                "lifecycle": "inactive",
                "engine": persona.get("engine") or "camoufox",
                "ws": {}, "debug_port": ""})


@router.api_route("/api/v1/browser/cookies", methods=_ALL_METHODS)
def compat_browser_cookies(request: Request):
    """Extension op: cookies from the RUNNING browser.

    Cookie values are credentials: they are returned only here, only
    to a loopback caller, only while the opt-in toggle is on (the
    gate above), and are never logged.
    """
    refused = _gate_or_none(request)
    if refused is not None:
        return refused
    try:
        manager = _manager()
    except RuntimeError as exc:
        return _err(exc)
    name = _resolve_name(manager, request.query_params.get("user_id"))
    if name is None:
        return _err("user_id is required and must name an existing profile")
    if not _drive_active(name):
        if _dashboard_status(name) in ("running", "starting", "downloading"):
            return _err("profile '%s' is running in the dashboard; "
                        "cookies can only be read from a browser "
                        "started through the Local API / drive" % name)
        return _err("profile '%s' is not running; start it first" % name)
    urls = [u.strip() for u in
            (request.query_params.get("urls") or "").split(",") if u.strip()]
    try:
        result = _CTX.drive_registry().get(name).execute(
            {"action": "cookies", "urls": urls or None},
            caller="facade")
    except Exception as exc:
        return _err("cookie read failed: %s" % str(exc)[:200])
    if not result.get("ok"):
        return _err("cookie read failed: %s" % result.get("error"))
    cookies = result.get("cookies") or []
    return _ok({"user_id": name, "list": cookies, "count": len(cookies)})


# ---------------------------------------------------------------------------
# Delete-cache / new-identity (AdsPower V2 + extension)
# ---------------------------------------------------------------------------

#: Cache-like subdirectories of a profile dir (Chromium + Firefox).
#: Only these are ever removed by delete-cache — never cookies,
#: storage, extensions or the pinned-identity file.
_CACHE_SUBDIRS = ("cache", "Cache", "cache2", "startupCache",
                  "shader-cache", "blob_storage", "GPUCache",
                  "Code Cache", "DawnCache", "GrShaderCache",
                  "Service Worker/CacheStorage")


def _profile_dir_guarded(name):
    """Profile dir path, or None when it would escape profiles_dir."""
    from src import paths as _paths
    base = os.path.realpath(_paths.profiles_dir())
    target = os.path.realpath(_paths.profile_dir(name))
    if os.path.commonpath([base, target]) != base or target == base:
        return None
    return target


def _clear_cache_dirs(name) -> int:
    """Remove cache subdirs; returns approximate bytes freed."""
    pdir = _profile_dir_guarded(name)
    if pdir is None or not os.path.isdir(pdir):
        return 0
    freed = 0
    for sub in _CACHE_SUBDIRS:
        path = os.path.join(pdir, sub)
        # Never follow a symlinked cache dir out of the profile.
        if os.path.islink(path) or not os.path.isdir(path):
            continue
        for root, _dirs, files in os.walk(path):
            for fname in files:
                try:
                    freed += os.path.getsize(os.path.join(root, fname))
                except OSError:
                    pass
        shutil.rmtree(path, ignore_errors=True)
    return freed


@router.api_route("/api/v2/browser-profile/delete-cache",
                  methods=_ALL_METHODS)
async def compat_delete_cache(request: Request):
    """AdsPower V2 cache trim. ``type`` is accepted and ignored
    (same as AliasMode); only cache subdirs are removed, running
    profiles are skipped and reported, cookies/storage survive."""
    refused = _gate_or_none(request)
    if refused is not None:
        return refused
    if request.method != "POST":
        return _err("delete-cache requires POST")
    try:
        manager = _manager()
    except RuntimeError as exc:
        return _err(exc)
    body = await _json_body(request)
    ids = body.get("profile_id") or body.get("user_ids") or []
    if isinstance(ids, (str, int)):
        ids = [ids]
    cleared, skipped_running, not_found = [], [], []
    freed = 0
    for uid in ids:
        name = _resolve_name(manager, uid)
        if name is None:
            not_found.append(str(uid))
            continue
        if _held(name):
            skipped_running.append(name)
            continue
        import anyio
        freed += await anyio.to_thread.run_sync(_clear_cache_dirs, name)
        cleared.append(name)
    return _ok({"cleared": cleared, "skipped_running": skipped_running,
                "not_found": not_found, "freed_bytes": freed})


@router.api_route("/api/v2/browser-profile/new-identity",
                  methods=_ALL_METHODS)
async def compat_new_identity(request: Request):
    """Extension op: wipe browser data + fresh fingerprint, reopen if
    it was open. Name/group/proxy/platform/engine/startup URLs and
    installed extensions survive; cookies and site data do not.

    The wiped profile dir is MOVED to a timestamped trash folder
    under the data dir (recoverable by hand), not deleted outright.
    """
    refused = _gate_or_none(request)
    if refused is not None:
        return refused
    if request.method != "POST":
        return _err("new-identity requires POST")
    try:
        manager = _manager()
    except RuntimeError as exc:
        return _err(exc)
    body = await _json_body(request)
    name = _resolve_name(manager, body.get("profile_id")
                         or body.get("user_id"))
    if name is None:
        return _err("profile_id is required and must name an existing profile")
    persona = manager.get(name)
    was_open = _drive_active(name) or _dashboard_status(name) in _LIVE_DASH
    if was_open:
        try:
            import anyio
            await anyio.to_thread.run_sync(_stop_browser, name)
        except Exception as exc:
            return _err("could not stop the browser for new-identity: %s"
                        % str(exc)[:200])
        # Wait (without blocking the event loop) for every holder —
        # incl. stopping/exit_unconfirmed — to release the dir.
        import asyncio
        for _ in range(50):
            if not _held(name):
                break
            await asyncio.sleep(0.1)
        if _held(name):
            return _err("profile '%s' is still held (stopping or "
                        "locked); retry new-identity shortly" % name)
    elif _held(name):
        return _err("profile '%s' is held by another surface "
                    "(sync/warmup/RPA/lock); stop it first" % name)
    # Hold the profile lock across the dir move so no surface can
    # launch into a half-moved directory.
    from src.profiles.locks import (
        ProfileLockedError, acquire_profile_lock)
    try:
        identity_lock = acquire_profile_lock(name, owner="new-identity")
    except ProfileLockedError as exc:
        return _err(str(exc))
    try:
        return await _new_identity_locked(
            request, manager, name, persona, was_open, identity_lock)
    finally:
        try:
            identity_lock.release()
        except Exception:
            pass


async def _new_identity_locked(request, manager, name, persona, was_open, identity_lock=None):
    import anyio

    pdir = _profile_dir_guarded(name)
    trash_path = None
    if pdir is not None and os.path.isdir(pdir):
        from src import paths as _paths
        trash_root = os.path.join(_paths.data_dir(),
                                  "adspower-new-identity-trash")
        os.makedirs(trash_root, exist_ok=True)
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        trash_path = os.path.join(
            trash_root, "%s-%s-%s" % (name, stamp, secrets.token_hex(3)))
        # Extensions survive a new identity (AliasMode semantics):
        # park them, move the rest to trash, put them back.
        ext_dir = os.path.join(pdir, "extensions")
        parked = None
        if os.path.isdir(ext_dir) and not os.path.islink(ext_dir):
            parked = trash_path + "-extensions"
            shutil.move(ext_dir, parked)
        try:
            shutil.move(pdir, trash_path)
        except OSError as exc:
            if parked and os.path.isdir(parked):
                os.makedirs(pdir, exist_ok=True)
                shutil.move(parked, ext_dir)
            return _err("could not move profile data to trash: %s" % exc)
        os.makedirs(pdir, exist_ok=True)
        if parked and os.path.isdir(parked):
            shutil.move(parked, ext_dir)

    # Stored cookies are identity too: clear the column. Failure
    # must not report wiped:true (lane1/lane7 F8).
    try:
        with manager._connect() as conn:
            conn.execute(
                "UPDATE profiles SET cookie_json = NULL WHERE name = ?",
                (name,))
            conn.commit()
    except Exception as exc:
        return _err("cookie clear failed; identity NOT fully wiped: "
                    "%s" % str(exc)[:200],
                    {"user_id": name, "wiped": False,
                     "partial": True})
    if pdir is None:
        # Symlink escaping profiles_dir: folder wipe skipped, so
        # do not claim a full wipe.
        return _err("profile folder is a symlink outside the "
                    "profiles folder; folder wipe skipped, "
                    "identity NOT fully wiped",
                    {"user_id": name, "wiped": False,
                     "partial": True})
    # Fresh pinned fingerprint (flat schema; proxy/timezone preserved
    # by the regeneration helper when a proxy is attached).
    try:
        from src.fingerprints.pinned import regenerate_fingerprint_fields
        fields = regenerate_fingerprint_fields(persona, profile_dir=pdir)
        manager.update(name, **fields)
    except Exception as exc:
        return _err("browser data wiped but fingerprint regeneration "
                    "failed: %s" % str(exc)[:200],
                    {"user_id": name, "wiped": True,
                     "trash_name": os.path.basename(trash_path)
                     if trash_path else None})

    # Basename only: absolute filesystem paths do not belong in
    # an unauthenticated loopback response (lane7 F8).
    data = {"user_id": name, "wiped": True,
            "trash_name": os.path.basename(trash_path)
            if trash_path else None,
            "reopened": False}
    if identity_lock is not None:
        # Release before reopen: drive open takes its own lock.
        try:
            identity_lock.release()
        except Exception:
            pass
    if was_open:
        # Reopen through the facade start path (drive-backed; ws for
        # Patchright, honest code:-1 fields for Camoufox — the wipe
        # itself succeeded, so this op still returns code 0 and the
        # reopen detail rides in data).
        persona = manager.get(name)
        engine = (persona.get("engine") or "camoufox").strip().lower()
        launch_persona = dict(persona)
        port = None
        if engine == "patchright":
            port = _free_loopback_port()
            launch_persona["adspower_debug_port"] = port
        try:
            _CTX.drive_registry().open(launch_persona,
                                       _CTX.browser_launcher)
            record = {"port": port, "engine": engine,
                      "started_at": time.time()}
            with _sessions_lock:
                _sessions[name] = record
            _touch_last_open(manager, name)
            _code, msg, start_data = _start_data(name, persona, record)
            data["reopened"] = True
            data["start"] = start_data
            if _code != 0:
                data["warning"] = msg
        except Exception as exc:
            data["warning"] = ("identity renewed but reopen failed: %s"
                               % str(exc)[:200])
    return _ok(data)


# ---------------------------------------------------------------------------
# Groups
# ---------------------------------------------------------------------------

@router.api_route("/api/v1/group/list", methods=_ALL_METHODS)
def compat_group_list(request: Request):
    refused = _gate_or_none(request)
    if refused is not None:
        return refused
    if request.method != "GET":
        return _err("group/list requires GET")
    try:
        manager = _manager()
    except RuntimeError as exc:
        return _err(exc)
    groups = [{"group_id": "0", "group_name": "Ungrouped"}]
    for group in manager.list_groups():
        groups.append({"group_id": group["name"],
                       "group_name": group["name"]})
    page, size = _pagination(request)
    return _ok({"list": _page_slice(groups, page, size),
                # total counts real groups; the synthetic Ungrouped
                # row rides in list but is not a group.
                "total": len(groups) - 1})


@router.api_route("/api/v1/group/create", methods=_ALL_METHODS)
async def compat_group_create(request: Request):
    """Idempotent: creating an existing group succeeds."""
    refused = _gate_or_none(request)
    if refused is not None:
        return refused
    if request.method != "POST":
        return _err("group/create requires POST")
    try:
        manager = _manager()
    except RuntimeError as exc:
        return _err(exc)
    body = await _json_body(request)
    name = str(body.get("group_name") or "").strip()
    if not name:
        return _err("group_name is required")
    if name == "0":
        return _err("group_name '0' is reserved for ungrouped profiles")
    try:
        manager.create_group(name)
    except ValueError:
        pass  # already exists: idempotent success
    return _ok({"id": name, "group_id": name, "group_name": name})


# ---------------------------------------------------------------------------
# Users (profiles)
# ---------------------------------------------------------------------------

def _user_row(persona, serial, created):
    return {
        "user_id": persona.get("name"),
        "name": persona.get("name"),
        "group_id": _group_id_of(persona),
        "serial_number": str(serial) if serial else "",
        "created_time": created or 0,
        "last_open_time": _last_open_of(persona),
        # Additive, honest extras (never proxy password / cookies):
        "engine": persona.get("engine") or "camoufox",
        "domain_name": persona.get("platform_acct") or "",
    }


@router.api_route("/api/v1/user/list", methods=_ALL_METHODS)
def compat_user_list(request: Request):
    refused = _gate_or_none(request)
    if refused is not None:
        return refused
    if request.method != "GET":
        return _err("user/list requires GET")
    try:
        manager = _manager()
    except RuntimeError as exc:
        return _err(exc)
    serials = _serial_map(manager)
    personas = manager.list()
    group_filter = request.query_params.get("group_id")
    if group_filter is not None and str(group_filter).strip() != "":
        wanted = str(group_filter).strip()
        personas = [p for p in personas if _group_id_of(p) == wanted]
    user_filter = request.query_params.get("user_id")
    if user_filter:
        name = _resolve_name(manager, user_filter)
        personas = [p for p in personas if p.get("name") == name]
    # user_sort is accepted; ordering is by serial_number (creation
    # order), the stable order AdsPower clients paginate against.
    personas.sort(key=lambda p: serials.get(p.get("name"), (0, 0))[0])
    rows = [_user_row(p, *serials.get(p.get("name"), (0, 0)))
            for p in personas]
    page, size = _pagination(request)
    return _ok({"list": _page_slice(rows, page, size),
                "total": len(rows)})


@router.api_route("/api/v1/user/create", methods=_ALL_METHODS)
async def compat_user_create(request: Request):
    """Honours name/group/platform(domain_name)/proxy/screen/engine;
    everything else is reported in data.ignored_fields (see module
    docstring). Default engine is Patchright so facade-created
    profiles can serve the CDP contract; pass engine:"camoufox" for
    the Firefox engine."""
    refused = _gate_or_none(request)
    if refused is not None:
        return refused
    if request.method != "POST":
        return _err("user/create requires POST")
    try:
        manager = _manager()
    except RuntimeError as exc:
        return _err(exc)
    body = await _json_body(request)
    name = str(body.get("name") or "").strip()
    if not name:
        name = "adspower-" + secrets.token_hex(4)
    proxy, _present, error = _parse_proxy_config(body)
    if error:
        return _err(error)
    engine_raw = str(body.get("engine") or "patchright").strip().lower()
    engine = {"chromium": "patchright", "firefox": "camoufox"}.get(
        engine_raw, engine_raw)
    if engine not in ("patchright", "camoufox"):
        return _err("unknown engine %r (patchright|camoufox)" % engine_raw)
    overrides = {}
    screen = _parse_screen(body)
    if screen:
        width, height = screen
        overrides["screen"] = {"width": width, "height": height}
        overrides["viewport"] = {"width": width,
                                 "height": max(400, height - 80)}
    group_name = _ensure_group(manager, body.get("group_id"))
    domain = str(body.get("domain_name") or "").strip()
    try:
        persona = manager.create(name, os="windows", proxy=proxy,
                                 engine=engine, **overrides)
    except ValueError as exc:
        return _err(str(exc))
    try:
        if group_name:
            manager.assign_group(name, group_name)
        if domain:
            with manager._connect() as conn:
                conn.execute(
                    "UPDATE profiles SET platform_acct = ? WHERE name = ?",
                    (domain, name))
    except Exception as exc:
        # No half-created profiles: roll the create back.
        try:
            manager.delete(name, permanent=True)
        except Exception:
            pass
        return _err(str(exc))
    from src.api.v1 import _pin_sync
    _pin_sync(name, proxy)
    ignored = _ignored_fields(body)
    data = {"id": name, "user_id": name, "engine": engine,
            "group_id": group_name or "0", "ignored_fields": ignored}
    if ignored:
        data["warning"] = ("these fields were NOT applied (fingerprint "
                           "comes from our pinned generator; credentials "
                           "are not stored): " + ", ".join(ignored))
    return _ok(data)


@router.api_route("/api/v1/user/delete", methods=_ALL_METHODS)
async def compat_user_delete(request: Request):
    """Stop first, then soft-delete (trash). Profile data on disk is
    retained for recovery from the dashboard trash — the profile
    disappears from every list immediately. Profiles whose browser
    cannot be stopped are reported in data.locked, not deleted."""
    refused = _gate_or_none(request)
    if refused is not None:
        return refused
    if request.method != "POST":
        return _err("user/delete requires POST")
    try:
        manager = _manager()
    except RuntimeError as exc:
        return _err(exc)
    body = await _json_body(request)
    ids = body.get("user_ids") or []
    if isinstance(ids, (str, int)):
        ids = [ids]
    if not ids:
        return _err("user_ids is required")
    deleted, locked, not_found = [], [], []
    for uid in ids:
        name = _resolve_name(manager, uid)
        if name is None:
            not_found.append(str(uid))
            continue
        try:
            import anyio
            await anyio.to_thread.run_sync(_stop_browser, name)
        except Exception:
            locked.append(name)
            continue
        if _held(name):
            locked.append(name)
            continue
        manager.delete(name, permanent=False)
        from src.api.v1 import _pin_sync
        _pin_sync(name, None)
        deleted.append(name)
    data = {"deleted": deleted, "locked": locked, "not_found": not_found}
    if locked and not deleted:
        return _err("no profiles deleted; browsers could not be stopped",
                    data)
    return _ok(data)


def _rename_profile(manager, old, new):
    """Rename via ProfileManager.rename (row+tags+TOTP+session dir,
    encrypted secrets stay encrypted — the old hand-rolled rename
    wrote plaintext proxy password + cookie_json into
    fingerprint_json, lane-7 M2). Pin follows the rename."""
    manager.rename(old, new)
    try:
        from src.proxy.manager import ProxyManager
        pool = ProxyManager().sticky_pool
        pinned = pool.pinned_name(old)
        if pinned:
            pool.unpin(old)
            pool.pin(new, pinned)
    except Exception:
        pass


@router.api_route("/api/v1/user/update", methods=_ALL_METHODS)
async def compat_user_update(request: Request):
    """Honours name (rename — user_id changes with it, see module
    docstring), proxy (``proxy_soft:"no_proxy"`` removes it), and
    also group_id / domain_name / screen when present. Credentials
    and other fingerprint fields are reported ignored."""
    refused = _gate_or_none(request)
    if refused is not None:
        return refused
    if request.method != "POST":
        return _err("user/update requires POST")
    try:
        manager = _manager()
    except RuntimeError as exc:
        return _err(exc)
    body = await _json_body(request)
    name = _resolve_name(manager, body.get("user_id"))
    if name is None:
        return _err("user_id is required and must name an existing profile")
    if _held(name):
        return _err("profile '%s' is running/held; stop it before "
                    "updating" % name)
    proxy, proxy_present, error = _parse_proxy_config(body)
    if error:
        return _err(error)

    fields = {}
    if proxy_present:
        fields["proxy"] = proxy
    screen = _parse_screen(body)
    if screen:
        width, height = screen
        fields["screen"] = {"width": width, "height": height}
        fields["viewport"] = {"width": width,
                              "height": max(400, height - 80)}
    if fields:
        manager.update(name, **fields)
        if proxy_present:
            from src.api.v1 import _pin_sync
            _pin_sync(name, proxy)
    if body.get("group_id") is not None:
        group_name = _ensure_group(manager, body.get("group_id"))
        try:
            manager.assign_group(name, group_name)
        except ValueError as exc:
            return _err(str(exc))
    if body.get("domain_name") is not None:
        domain = str(body.get("domain_name") or "").strip()
        with manager._connect() as conn:
            conn.execute(
                "UPDATE profiles SET platform_acct = ? WHERE name = ?",
                (domain or None, name))
    new_name = str(body.get("name") or "").strip()
    if new_name and new_name != name:
        try:
            manager.get(new_name)
            return _err("profile '%s' already exists" % new_name)
        except KeyError:
            pass
        try:
            _rename_profile(manager, name, new_name)
        except ValueError as exc:
            return _err(str(exc))
        name = new_name
    ignored = _ignored_fields(body)
    data = {"id": name, "user_id": name, "ignored_fields": ignored}
    if ignored:
        data["warning"] = ("these fields were NOT applied: "
                           + ", ".join(ignored))
    return _ok(data)


# ---------------------------------------------------------------------------
# Unknown compat routes + dashboard toggle
# ---------------------------------------------------------------------------

@router.api_route("/api/v1/browser/{rest:path}", methods=_ALL_METHODS)
@router.api_route("/api/v1/user/{rest:path}", methods=_ALL_METHODS)
@router.api_route("/api/v1/group/{rest:path}", methods=_ALL_METHODS)
@router.api_route("/api/v2/browser-profile/{rest:path}",
                  methods=_ALL_METHODS)
def compat_unknown_route(request: Request, rest: str):
    refused = _gate_or_none(request)
    if refused is not None:
        return refused
    return _err("unknown route: %s %s (only the 14 documented "
                "AdsPower-compat operations exist)"
                % (request.method, request.url.path))


def _require_admin():
    from src.api.v1 import require_dashboard_admin
    return Depends(require_dashboard_admin)


def _base_url(request: Request) -> str:
    # Derive from the request ONLY when Host is a strict loopback
    # host[:port]; never reflect an arbitrary Host header back.
    raw = (request.headers.get("host") or "").strip().lower()
    if _host_only(raw) in _LOOPBACK_HOSTS:
        return "http://%s" % raw
    return "http://127.0.0.1:8765"


@router.get("/api/adspower-compat", dependencies=[_require_admin()])
def compat_toggle_state(request: Request):
    """Dashboard (admin session) read of the opt-in toggle."""
    return {"enabled": is_enabled(), "base_url": _base_url(request),
            "warning": "while enabled, ANY local process or "
                       "loopback page can control profiles through "
                       "this facade (no auth by AdsPower-ecosystem "
                       "design); keep it off when not in use"}


@router.post("/api/adspower-compat", dependencies=[_require_admin()])
async def compat_toggle_set(request: Request):
    """Dashboard (admin session) write of the opt-in toggle.

    Deliberately NOT a compat path: it requires the dashboard admin
    session and is never reachable through the unauthenticated facade.
    """
    body = await _json_body(request)
    if "enabled" not in body:
        return JSONResponse({"error": "enabled is required"},
                            status_code=400)
    if not isinstance(body["enabled"], bool):
        return JSONResponse(
            {"error": "enabled must be a JSON boolean"},
            status_code=422)
    try:
        enabled = set_enabled(body["enabled"])
    except RuntimeError as exc:
        from src.api.v1 import redact_error_text
        return JSONResponse({"error": redact_error_text(exc)},
                            status_code=500)
    return {"enabled": enabled, "base_url": _base_url(request)}
