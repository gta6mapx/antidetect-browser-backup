import src._vendor  # noqa: F401  -- makes vendored deps importable; must stay first

"""Local HTTP control server for the anti-detect browser GUI.

Exposes profile management, launching, health checks, proxies and bulk
import over a JSON REST API, and serves the frontend static bundle at ``/``.

Run from the repo root with::

    python -m src.gui.server

which starts uvicorn on ``127.0.0.1:8765``.
"""

import datetime
import logging
import os
import queue
import re
import secrets
import shutil
import string
import threading
import time

from fastapi import BackgroundTasks, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware

from src.build_info import get_build_commit
from src.bulk.importer import bulk_import
from src.health.checker import HealthChecker
from src import paths as _paths
from src.profiles.manager import MODE_FIELD_SCOPES, ProfileManager
from src.proxy.manager import ProxyManager
from src.security.session import (
    COOKIE_NAME, SESSION_TTL_HOURS, create_session_token,
    verify_session_token,
)
from src.security.users import ROLES, UserStore
from src.sync import SyncManager

logger = logging.getLogger(__name__)

_VALID_OS = ("windows", "macos", "linux")

# Admin seed file location, honoring ANTIDETECT_HOME (see src.paths).
def _admin_seed_file() -> str:
    return _paths.admin_seed_path()

# RBAC (Phase 4 / D4+D8 safe defaults; Husnain is sole admin):
#   admin  = everything, incl. reading secrets.
#   member = operator: profiles/proxies/launch/edit WITHOUT reading
#            stored secrets (detail is shaped, export carries no
#            cookies, TOTP/backup-password/cookie-export are
#            admin-only).
#   viewer = read-only AND trimmed: no users/activity/backups/
#            preferences/analytics/relays/trash/storage/spares.
# Decision point for Husnain: if a team member must operate
# accounts end-to-end (TOTP codes, cookie export), promote that
# person to admin — there is no middle "trusted member" tier.
_ADMIN_ONLY_PREFIXES = ("/api/users",)
_ADMIN_ONLY_ROUTES = (
    ("POST", "/api/backups/password"),
    ("POST", "/api/backups/restore"),
    ("POST", "/api/backups/scheduler"),
    ("POST", "/api/backups/run-due"),
    ("POST", "/api/backups/checkpoint"),
    ("POST", "/api/cookies/export"),
    ("POST", "/api/cookies/import"),
    ("DELETE", "/api/activity"),
)
_ADMIN_ONLY_SUFFIXES = ("/totp", "/totp/code", "/backup")
_VIEWER_DENIED_PREFIXES = (
    "/api/users", "/api/activity", "/api/backups",
    "/api/analytics", "/api/relays",
    "/api/trash", "/api/profiles/storage-diagnostic",
    "/api/proxy-tools/spares", "/api/sync/status",
    "/api/rpa/jobs", "/api/migrate", "/api/rpa/recipes",
    "/api/rpa/engine", "/api/proxies/pins", "/api/proxies/pool-stats",
    "/api/update-check", "/api/geoip", "/api/scraper",
    "/api/proxy-tools", "/api/browsers", "/api/warmup",
    "/openapi.json", "/docs", "/redoc",
)
_VIEWER_DENIED_SUFFIXES = ("/totp", "/totp/code", "/relay-status",
                           "/cache", "/session-status", "/backup",
                           "/health")
# Member = operator, NOT code-exec/session-import (lane-7 M3):
# extension install (arbitrary code in a logged-in browser), RPA
# recipe/run, session migration imports, trash purge, activity of
# all users and browser-binary download are admin-only.
_MEMBER_ADMIN_PREFIXES = ("/api/migrate", "/api/browsers/download")
_MEMBER_ADMIN_ROUTES = (
    ("GET", "/api/activity"),
    ("POST", "/api/trash/purge"),
    ("POST", "/api/rpa/recipes"),
    ("POST", "/api/rpa/run"),
    ("POST", "/api/rpa/data-upload"),
    ("POST", "/api/rpa/inspect"),
)


def _role_allows(role, method, path):
    """(allowed, reason) for the dashboard role matrix."""
    if role == "admin":
        return True, ""
    if role == "viewer":
        # Own-account self-service is the one write a viewer gets:
        # otherwise its password is forever the admin-set one (M5).
        if path in ("/api/me/password", "/api/me/revoke-sessions"):
            return True, ""
        if method != "GET":
            return False, "the viewer role is read-only"
        if path.startswith(_VIEWER_DENIED_PREFIXES):
            return False, "not available to the viewer role"
        if path.startswith("/api/profiles/") and path.endswith(
                _VIEWER_DENIED_SUFFIXES):
            return False, "not available to the viewer role"
        return True, ""
    if role == "member":
        if path in ("/openapi.json", "/docs", "/redoc"):
            return False, "administrators only"
        if path.startswith(_ADMIN_ONLY_PREFIXES):
            return False, "administrators only"
        if path.startswith(_MEMBER_ADMIN_PREFIXES):
            return False, "administrators only"
        if (method, path) in _ADMIN_ONLY_ROUTES + _MEMBER_ADMIN_ROUTES:
            return False, "administrators only"
        if path.startswith("/api/profiles/") and path.endswith(
                _ADMIN_ONLY_SUFFIXES):
            return False, "administrators only"
        if method == "DELETE" and path.startswith("/api/trash/"):
            return False, "administrators only"
        # Full recipe GET carries step payloads (typed passwords /
        # secrets); the metadata list and version numbers do not.
        if method == "GET" and path.startswith("/api/rpa/recipes/") \
                and not path.endswith("/versions"):
            return False, "administrators only"
        if "/extensions" in path and method != "GET":
            return False, "administrators only"
        if path.startswith("/api/rpa/") and method != "GET":
            return False, "administrators only"
        return True, ""
    return False, "unknown role"


# Login throttling (D7): per (ip, username) failure budget.
_login_failures = {}
_login_lock = threading.Lock()
_LOGIN_MAX_FAILURES = 5
_LOGIN_LOCKOUT_S = 60


def _login_throttled(key):
    now = time.time()
    with _login_lock:
        entry = _login_failures.get(key)
        if entry and entry["locked_until"] > now:
            return int(entry["locked_until"] - now) + 1
    return 0


def _login_failed(key):
    now = time.time()
    with _login_lock:
        # Prune expired/idle entries + hard cap (lane1: unbounded
        # dict growth per (ip, username)).
        if len(_login_failures) > 4096:
            for stale in [k for k, v in _login_failures.items()
                          if v["locked_until"] <= now
                          and now - v.get("at", 0) > 3600]:
                _login_failures.pop(stale, None)
            if len(_login_failures) > 8192:
                _login_failures.clear()
        entry = _login_failures.setdefault(
            key, {"count": 0, "locked_until": 0, "at": now})
        entry["at"] = now
        entry["count"] += 1
        if entry["count"] >= _LOGIN_MAX_FAILURES:
            entry["locked_until"] = now + _LOGIN_LOCKOUT_S
            entry["count"] = 0


def _login_succeeded(key):
    with _login_lock:
        _login_failures.pop(key, None)


def _browser_evidence(name, info=None):
    """True when a browser for ``name`` is provably alive: a recorded
    browser identity still lives, or a live process pins the exact
    profile dir (orphan window whose recorded identities are dead).
    A lock owner PID being alive is NOT browser evidence."""
    try:
        from src.profiles.locks import (
            browser_processes_alive, live_browser_processes, read_lock)
        if info is None:
            info = read_lock(name)
        if info and browser_processes_alive(info):
            return True
        return bool(live_browser_processes(_paths.profile_dir(name)))
    except Exception:
        return False


def _recover_stranded_lock(name):
    """Clear a lock that no live surface actually holds.

    Dec 12: Husnain's profile auto-closed, then Delete refused
    forever with "locked by gui; wait for it to finish" — this
    check treated ANY lock file as busy, with no staleness test
    and no recovery, and Stop returned 404 because the entry was
    already stopped. A lock is stranded when its owner+browser
    are dead (stale), or when THIS process's gui surface holds it
    but no live entry exists and no recorded browser survives
    (release failed/stranded after auto-close). Clearing is
    atomic + token-checked under the mutation guard
    (clear_lock_if re-reads current contents), so a successor's
    fresh lock is never deleted. Returns True when cleared.
    Caller must already know _is_running(name) is False.
    """
    try:
        from src.profiles.locks import (
            browser_processes_alive, clear_lock_if, lock_is_stale,
            read_lock)
        info = read_lock(name)
        if not info:
            return False

        def _stranded(current):
            # A live orphan window (exact-dir evidence) keeps its
            # lock even when recorded identities are dead and the
            # owner is this pid: never clear under a live browser.
            if _browser_evidence(name, current):
                return False
            if lock_is_stale(current):
                return True
            if current.get("pid") != os.getpid() \
                    or browser_processes_alive(current):
                return False
            # F9: any own-pid owner (sync/warmup/rpa/health/…)
            # with no live surface and no live recorded browser is
            # stranded, not just gui. Non-gui owners get an age
            # guard so a just-acquired launching lock (browser not
            # yet recorded) is never cleared under its launcher.
            owner = current.get("owner")
            if owner == "gui":
                return True
            if name in _drive_active_names() \
                    or name in _sync_held_names() \
                    or name in _warmup_held_names():
                return False
            acquired = current.get("acquired_at") or 0
            return time.time() - acquired > 60.0

        cleared = clear_lock_if(name, _stranded)
        if cleared is not None:
            print("[LOCK] profile '%s': cleared stranded lock "
                  "(owner=%s pid=%s) — no live surface held it"
                  % (name, cleared.get("owner"), cleared.get("pid")),
                  flush=True)
            return True
    except Exception as exc:
        print("[LOCK] profile '%s': stranded-lock recovery failed: "
              "%s" % (name, exc), flush=True)
    return False


def _profile_busy(name):
    """One busy check for every mutating route (C10).

    GUI live statuses + drive + sync + warmup (via _is_running)
    plus the on-disk profile lock (cookie/backup/migrate launches
    hold it). Returns a reason string or None. Stale/stranded
    locks are recovered, never a forever-refusal; a genuinely
    held lock names the recovery action.
    """
    if _is_running(name):
        return "profile '%s' is running/held; stop it first" % name
    if _browser_evidence(name):
        return ("profile '%s' browser window is still open "
                "outside this dashboard; close its window "
                "first, then retry" % name)
    try:
        from src.profiles.locks import (
            browser_processes_alive, lock_file_state, read_lock)
        exists, info, _age, young = lock_file_state(name)
        if exists and young:
            return ("profile '%s' is being opened by another "
                    "surface right now; retry in a moment" % name)
        if info:
            if _recover_stranded_lock(name):
                return None
            info = read_lock(name) or info
            if browser_processes_alive(info):
                return ("profile '%s' browser window is still open "
                        "outside this dashboard; close its window "
                        "first, then retry" % name)
            return ("profile '%s' is locked by %s (pid %s); stop it "
                    "there first" % (name,
                                     info.get("owner") or "another "
                                     "operation", info.get("pid")))
    except Exception:
        pass
    return None


def _require_not_busy(name):
    reason = _profile_busy(name)
    if reason:
        raise HTTPException(409, reason)


import contextlib as _contextlib


@_contextlib.contextmanager
def _mutation_lock(name):
    """Hold the profile lock across a mutating route (F6 TOCTOU).

    Busy-check-then-delete raced launch lock acquisition: a launch
    could start a browser between the check and the delete. Holding
    the same on-disk lock launch acquires makes them atomic; a live
    holder (GUI/drive/sync/…) refuses with its busy reason.
    """
    _require_not_busy(name)
    from src.profiles.locks import (
        ProfileLockedError, acquire_profile_lock)
    try:
        lock = acquire_profile_lock(name, owner="mutation")
    except ProfileLockedError as exc:
        raise HTTPException(409, str(exc))
    try:
        # Re-check registry surfaces that may not hold the lock yet
        # (entry published, worker not started is impossible — lock
        # precedes entry — but drive/sync registries are cheap).
        if _is_running(name):
            raise HTTPException(
                409, "profile '%s' is running/held; stop it first"
                % name)
        yield lock
    finally:
        lock.release()


def _require_live_profile(name):
    """Persona for a live profile; trashed = 404-ish refusal (C20)."""
    try:
        persona = _profile_manager.get(name)
    except KeyError:
        raise HTTPException(404, "no profile named '%s'" % name)
    if persona.get("deleted_at") is not None:
        raise HTTPException(
            409, "profile '%s' is in trash; restore it first" % name)
    return persona

def _refuse_private_probe(request, host):
    """Member probing of loopback/private host:port is an internal
    port-scan primitive (lane-7 M3); admin keeps full local use."""
    if _request_role(request) == "admin":
        return
    from src.agent_guard import is_private_host
    if host and is_private_host(str(host)):
        raise HTTPException(
            403, "probing loopback/private hosts is administrators only")


def _check_startup_urls(urls, role):
    """Startup URLs get the agent guard on dashboard paths too
    (lane1: member planted file:///loopback URLs). Admin (owner)
    may use private http(s) targets but never file:/internal
    schemes; everyone else gets full check_url."""
    from src.agent_guard import GuardError, check_url
    out = []
    for url in urls or []:
        if role == "admin":
            text = str(url).strip()
            lowered = text.lower()
            if not (lowered.startswith(("http://", "https://"))
                    or lowered == "about:blank"):
                raise HTTPException(
                    400, "startup_urls must be http(s) URLs")
            out.append(text)
        else:
            try:
                out.append(check_url(url))
            except GuardError as exc:
                raise HTTPException(400, str(exc))
    return out


# Paths that never require a session.
_AUTH_PUBLIC = {"/login", "/api/login", "/api/logout", "/favicon.ico", "/health"}

# ---------------------------------------------------------------------------
# Shared (module-level) state
# ---------------------------------------------------------------------------
_profile_manager = ProfileManager()
_proxy_manager = ProxyManager()
from src.team.activity import ActivityLog
_activity_log = ActivityLog()


def _validate_dns_fields(dns_mode, dns_doh_url):
    """Reject a DNS mode/endpoint that would brick or leak at launch
    (adversarial re-test: an invalid stored dns_doh_url made every
    connection fail-closed with no hint at save time)."""
    if dns_mode is not None and str(dns_mode).lower() not in (
            "auto", "doh", "proxy"):
        raise HTTPException(400, "dns_mode must be auto|doh|proxy")
    if dns_doh_url:
        from src.proxy.dns_doh import validate_doh_url
        error = validate_doh_url(str(dns_doh_url))
        if error:
            raise HTTPException(400, error)


def _actor(request) -> str:
    """Return the username for the current request (for activity log)."""
    user = getattr(request.state, "user", None)
    if isinstance(user, dict):
        return user.get("username", "unknown")
    return getattr(user, "username", "unknown") or "unknown"


# -- static asset versioning (Dec 20 stale-app.js fix) -------------
_STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "static")
_asset_version_cache = {"key": None, "version": "dev"}


def _static_asset_version() -> str:
    """Content hash of the dashboard assets.

    index.html used to pin app.js?v=20261215a forever, so after an
    update the browser could keep running the CACHED old app.js
    (bulk-launch waves without confirm/cancel) while the backend
    was new — Husnain: "1 open karta hon, bake kud launch ho jate
    han" with only one [LAUNCH] requested in the log. The version
    now follows the file contents automatically.
    """
    import hashlib
    key = []
    for name in ("app.js", "style.css", "index.html"):
        try:
            st = os.stat(os.path.join(_STATIC_DIR, name))
            key.append((name, st.st_mtime_ns, st.st_size))
        except OSError:
            key.append((name, 0, 0))
    key = tuple(key)
    if _asset_version_cache["key"] != key:
        digest = hashlib.sha256()
        for name, _mtime, _size in key:
            try:
                with open(os.path.join(_STATIC_DIR, name),
                          "rb") as fh:
                    digest.update(fh.read())
            except OSError:
                pass
        _asset_version_cache.update(
            {"key": key, "version": digest.hexdigest()[:12]})
    return _asset_version_cache["version"]


def _index_html() -> str:
    """index.html with asset URLs stamped with the content hash."""
    with open(os.path.join(_STATIC_DIR, "index.html"),
              encoding="utf-8") as fh:
        html = fh.read()
    version = _static_asset_version()
    html = re.sub(r'(app\.js|style\.css)\?v=[^"\']*',
                  r"\1?v=" + version, html)
    return html


# -- bulk-launch confirm tokens (Dec 20) ---------------------------
# A dashboard bulk launch must present a token the server issued
# for the exact confirmed names; a stray/cached bulk wave without
# one is refused instead of starting profiles 1 by 1.
_bulk_confirm_tokens = {}
_bulk_confirm_lock = threading.Lock()
_BULK_CONFIRM_TTL_S = 600


def _issue_bulk_confirm(names, actor) -> str:
    token = secrets.token_urlsafe(24)
    now = time.time()
    with _bulk_confirm_lock:
        for old in [t for t, v in _bulk_confirm_tokens.items()
                    if v["expires"] < now]:
            del _bulk_confirm_tokens[old]
        _bulk_confirm_tokens[token] = {
            "names": set(names), "actor": actor,
            "expires": now + _BULK_CONFIRM_TTL_S}
    return token


def _bulk_confirm_ok(token, name, actor=None) -> bool:
    if not token:
        return False
    with _bulk_confirm_lock:
        entry = _bulk_confirm_tokens.get(token)
        return bool(entry and entry["expires"] >= time.time()
                    and name in entry["names"]
                    and (actor is None
                         or entry.get("actor") == actor))


def _bulk_confirm_consume(token, name) -> None:
    """Spend one confirmed name: a token launches each confirmed
    profile at most once (Dec 20 late: tokens were replayable for
    the whole 10-minute TTL, so a stray wave could relaunch the
    same names without a fresh confirm)."""
    if not token:
        return
    with _bulk_confirm_lock:
        entry = _bulk_confirm_tokens.get(token)
        if entry is not None:
            entry["names"].discard(name)
            if not entry["names"]:
                del _bulk_confirm_tokens[token]


#: Launch sources only in-process callers may claim. They bypass
#: the bulk confirm token / burst guard, so a dashboard request
#: must never be able to assert them via a header (spoofing
#: X-Launch-Source: api ran bulk waves with no token at all).
_INTERNAL_LAUNCH_SOURCES = ("api", "bulk-api", "queue")


def _launch_source(request) -> str:
    # Internal sources are carried on request.state by
    # _request_with_source / _v1_request — server-side only, a
    # remote caller cannot set state attributes.
    internal = getattr(getattr(request, "state", None),
                       "_internal_launch_source", None)
    if internal in _INTERNAL_LAUNCH_SOURCES:
        return internal
    headers = getattr(request, "headers", None) or {}
    try:
        source = headers.get("x-launch-source") or ""
    except Exception:
        source = ""
    source = str(source).strip().lower()
    # Dec 20 late: a missing/unknown source used to default to
    # "single", so a stale cached dashboard tab (pre-guard app.js
    # sends no header) ran its bulk waves straight past the
    # confirm-token guard. Unknown is now refused with a refresh
    # remedy; the current dashboard always tags its launches.
    # Header-claimed internal sources are unknown (spoof), refused
    # the same way.
    return source if source in ("single", "bulk") else "unknown"


def _request_with_source(request, source):
    """Copy of ``request`` with the launch source forced, so an
    internal bulk/API call is attributed truthfully in the log
    instead of masquerading as a dashboard single Open. The source
    rides on the copied state (internal-only), never a header."""
    import types
    headers = {}
    try:
        for key, value in dict(
                getattr(request, "headers", None) or {}).items():
            headers[str(key).lower()] = value
    except Exception:
        pass
    headers.pop("x-launch-source", None)
    state = getattr(request, "state", None)
    try:
        state_copy = types.SimpleNamespace(**vars(state))
    except Exception:
        state_copy = types.SimpleNamespace(
            user=getattr(state, "user", None))
    state_copy._internal_launch_source = source
    return types.SimpleNamespace(
        state=state_copy,
        headers=headers,
        client=getattr(request, "client", None))


# Burst guard for dashboard "single" launches (Dec 20 late): a
# human clicking Open cannot start 4 different profiles inside
# 5 seconds, but a bulk wave / script / second tab can. Confirmed
# bulk (token) and API-key launches are exempt — they are explicit.
_SINGLE_BURST_WINDOW_S = 5.0
_SINGLE_BURST_MAX_DISTINCT = 3
_single_launch_burst = {}  # actor -> [(ts, name), ...]
_single_burst_lock = threading.Lock()


def _single_burst_refused(actor, name) -> bool:
    """True when this single launch would exceed the burst cap.
    Records the launch when allowed; call only once the launch is
    actually being published."""
    now = time.time()
    with _single_burst_lock:
        recent = [(ts, n) for ts, n
                  in _single_launch_burst.get(actor, [])
                  if now - ts < _SINGLE_BURST_WINDOW_S]
        distinct = {n for _ts, n in recent}
        if name not in distinct \
                and len(distinct) >= _SINGLE_BURST_MAX_DISTINCT:
            _single_launch_burst[actor] = recent
            return True
        recent.append((now, name))
        _single_launch_burst[actor] = recent
        return False

# running[name] = {"status": "starting"|"running"|"stopped"|"failed"|...,
#                  "launched": LaunchedProfile|None,
#                  "error": str|None,
#                  "cancel": threading.Event (set by stop / the launch
#                            watchdog; the launch worker checks it
#                            between startup stages),
#                  "done": threading.Event (set when the launch worker
#                          leaves the launch call),
#                  "cmds": queue.Queue (commands for the session-owner
#                          loop in _launch_worker, e.g. "stop"; the
#                          owner thread is the only thread that may
#                          touch the launched browser after launch),
#                  "starting_since": float|None}
_running = {}
_running_lock = threading.Lock()

# Session-owner loop timing (seconds). Module-level so tests can shrink
# them instead of sleeping in real time.
WATCH_POLL_TIMEOUT_S = 2.0
WATCH_REPROBE_DELAY_S = 0.5

# A launch stuck in "starting" longer than this (seconds) is declared
# failed by the launch watchdog: a profile must never sit in "starting"
# forever with no way out. Generous on purpose — a slow first start on
# a loaded machine is still a start.
LAUNCH_START_TIMEOUT = 180

# last_used[name] = ISO-8601 UTC timestamp of the last successful launch.
# Phase 5 / E7: persisted to <data home>/last_used.json (was in-memory
# only, so restarts and drive/sync/RPA/warmup launches left "Last
# opened" blank). Loaded lazily; written on each recorded launch.
_last_used = {}
_last_used_loaded_for = None


def _last_used_path():
    return os.path.join(_paths.data_dir(), "last_used.json")


def _load_last_used():
    global _last_used_loaded_for
    path = _last_used_path()
    if _last_used_loaded_for == path:
        return
    _last_used_loaded_for = path
    try:
        import json as _json
        with open(path, encoding="utf-8") as fh:
            data = _json.load(fh)
        if isinstance(data, dict):
            _last_used.clear()
            _last_used.update(
                {str(k): str(v) for k, v in data.items() if v})
    except Exception:
        pass


def _record_last_used(name):
    """Record + persist a successful launch/open of ``name``."""
    _load_last_used()
    _last_used[name] = _now_iso()
    try:
        import json as _json
        os.makedirs(_paths.data_dir(), exist_ok=True)
        tmp = _last_used_path() + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            _json.dump(_last_used, fh)
        os.replace(tmp, _last_used_path())
    except Exception:
        pass

# Sync sessions live here so the endpoints stay thin; the manager owns its
# threads and closes session browsers on stop.
_sync_manager = SyncManager(persona_getter=_profile_manager.get)

# Warmup run registry (defined here so list overlays can read it).

# User accounts for the local dashboard (RBAC).
_user_store = UserStore()


# -- Lane H: bulk proxy tools / backups / TOTP shared state -------------
_bulk_tools = None
_bulk_tools_key = None
_direct_ip_cache = {"at": 0.0, "ip": None}


def _is_running(name):
    """True when any surface holds the profile (Phase 3 / B8).

    Covers every LIVE status (downloading/exit_unconfirmed were
    missed), drive sessions, sync participants and warm-up runs —
    bulk proxy apply must never re-proxy a held profile. The
    per-row profile lock in bulk apply is the final guard.
    """
    with _running_lock:
        entry = _running.get(name)
    if entry is not None and entry.get("status") in LIVE_STATUSES:
        return True
    if name in _drive_active_names():
        return True
    try:
        for session in _sync_manager.status().get("sessions", []):
            held = [session.get("master")] + list(
                session.get("followers", {}).keys())
            if name in held:
                return True
    except Exception:
        pass
    try:
        with _warmup_lock:
            if any(profile == name and run.get("status") == "running"
                   for (profile, _scenario), run
                   in _warmup_runs.items()):
                return True
    except Exception:
        pass
    return False


def _direct_ip():
    """This machine's direct exit IP (cached 10 min) for bypass checks."""
    if time.time() - _direct_ip_cache["at"] < 600:
        return _direct_ip_cache["ip"]
    ip = None
    try:
        import urllib.request
        with urllib.request.urlopen("https://api.ipify.org",
                                    timeout=5) as resp:
            ip = resp.read().decode().strip() or None
    except Exception:
        ip = None
    _direct_ip_cache.update({"at": time.time(), "ip": ip})
    return ip


def _get_bulk_tools():
    global _bulk_tools, _bulk_tools_key
    key = (getattr(_proxy_manager, "_db_path", None),
           getattr(_profile_manager, "db_path", None))
    if _bulk_tools is None or _bulk_tools_key != key:
        from src.proxy.bulk_tools import BulkProxyTools
        _bulk_tools = BulkProxyTools(
            _proxy_manager, _profile_manager, running_fn=_is_running,
            direct_ip_fn=_direct_ip)
        _bulk_tools_key = key
    return _bulk_tools


def _totp_store():
    from src.security.totp import TotpStore
    return TotpStore(db_path=getattr(_profile_manager, "db_path", None))


_totp_names_cache = {"at": 0.0, "names": set()}


def _totp_names():
    # No cache (C14): a 2s-stale has_totp lied right after set/delete.
    try:
        return _totp_store().names_with_totp()
    except Exception:
        return set()


def _backup_scheduler_loop():
    """Hourly 24h-due backup check (first run after 60s)."""
    time.sleep(60)
    while True:
        try:
            from src.sessions.profile_backup import (
                get_backup_password, run_due_backups)
            if _profile_manager.get_setting("backups_enabled", "1") != "0":
                run_due_backups(
                    _profile_manager, running_fn=_is_running,
                    password=get_backup_password(_profile_manager))
        except Exception as exc:
            # Surface (C4): an undecryptable backup password must
            # be visible, not a silent plaintext downgrade. The
            # scheduler itself never takes the dashboard down.
            print("[BACKUP] scheduled backup failed: %s" % exc,
                  flush=True)
            try:
                _activity_log.record(
                    "system", "backups.scheduler_error",
                    detail=str(exc)[:200])
            except Exception:
                pass
        time.sleep(3600)



def _seed_admin_if_empty():
    """First-boot seeding: create the ``admin`` user with a random password.

    Runs once per server start, and only when the users table is empty.
    The password is printed to the console ONCE with a CHANGE THIS
    warning. ``<data>/.admin_seed`` is a MARKER ONLY (no password,
    D7) driving must_change_password until the password is changed;
    a legacy plaintext seed file is scrubbed to the marker on sight.
    """
    if _user_store.count() > 0:
        # Scrub a legacy plaintext seed (pre-Phase-4 installs).
        try:
            with open(_admin_seed_file()) as fh:
                content = fh.read()
            if "password:" in content:
                fd = os.open(_admin_seed_file(),
                             os.O_WRONLY | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w") as fh:
                    fh.write("admin password must be changed\n")
                os.chmod(_admin_seed_file(), 0o600)
        except OSError:
            pass
        return
    alphabet = string.ascii_letters + string.digits
    password = "".join(secrets.choice(alphabet) for _ in range(16))
    try:
        _user_store.create_user("admin", password, role="admin")
    except KeyError:
        return  # lost first-boot race: other dashboard seeded it
    os.makedirs(os.path.dirname(_admin_seed_file()), exist_ok=True)
    try:
        fd = os.open(_admin_seed_file(),
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        fd = None  # marker already there; still print the password
    if fd is None:
        print("=" * 64)
        print("FIRST RUN: admin user created for the dashboard.")
        print("  username: admin")
        print("  password: %s" % password)
        print("CHANGE THIS password after first login.")
        print("=" * 64, flush=True)
        return
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write("admin password must be changed\n")
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    os.chmod(_admin_seed_file(), 0o600)
    print("=" * 64)
    print("FIRST RUN: admin user created for the dashboard.")
    print("  username: admin")
    print("  password: %s" % password)
    print("CHANGE THIS password after first login. It is NOT saved")
    print("to disk; this console line is the only copy.")
    print("=" * 64, flush=True)


# ---------------------------------------------------------------------------
# Body-size limit + security headers (lane6)
# ---------------------------------------------------------------------------

_BODY_LIMIT_BYTES = 16 * 1024 * 1024
# Upload routes keep their own (larger) file caps; the body cap is the
# file cap + 1 MiB of multipart overhead. These are enforced by
# counting the stream (never buffering: an extension package may be
# 200 MiB and must spool to disk, not RAM).
_UPLOAD_BODY_LIMITS = {
    "/api/bulk/import": 11 * 1024 * 1024,          # 10 MiB CSV
    "/api/migrate/adspower": 21 * 1024 * 1024,     # 20 MiB export
    "/api/migrate/competitor/dry-run": 21 * 1024 * 1024,
    "/api/migrate/competitor/apply": 21 * 1024 * 1024,
    "/api/cookies/import": 21 * 1024 * 1024,        # 20 MiB cookie file
    "/api/rpa/data-upload": 21 * 1024 * 1024,       # 20 MiB data file
}
_EXTENSION_BODY_LIMIT = 201 * 1024 * 1024          # 200 MiB package


def _body_limit_for(path):
    """(limit_bytes, stream_count_only) for a request path."""
    if path in _UPLOAD_BODY_LIMITS:
        return _UPLOAD_BODY_LIMITS[path], True
    if path.endswith("/extensions"):
        return _EXTENSION_BODY_LIMIT, True
    return _BODY_LIMIT_BYTES, False


class _BodyTooLarge(Exception):
    """Raised into a streaming upload consumer past its body cap."""


class _BodyLimitMiddleware:
    """Enforce the request-body cap on the actual byte stream.

    The old check trusted Content-Length only, so a chunked
    (``Transfer-Encoding: chunked``, no Content-Length) body of any
    size reached the JSON parser — an unauthenticated memory DoS on
    the public login route and every authenticated/MCP route.

    Non-upload routes: the body is read here, counting as it arrives,
    and refused with 413 the moment it passes the cap, before any
    handler runs (a handler that swallows body-parse errors, e.g.
    the compat facade's ``_json_body``, therefore never executes on
    an oversized body). Within the cap the buffered body is replayed
    downstream; those handlers buffer it anyway.
    Upload routes: bytes are counted as the multipart parser pulls
    them and the parse is aborted past the cap, so spooling stays
    bounded without buffering the upload in RAM.

    Placement: inside the Bearer/session auth middlewares, so a
    request auth rejects never has its body read at all.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        headers = scope.get("headers") or []
        lengths = [v for k, v in headers
                   if k.lower() == b"content-length"]
        if len(set(lengths)) > 1:
            await JSONResponse({"error": "bad Content-Length"},
                               status_code=400)(scope, receive, send)
            return
        declared = None
        if lengths:
            try:
                declared = int(lengths[0])
                if declared < 0:
                    raise ValueError
            except ValueError:
                await JSONResponse({"error": "bad Content-Length"},
                                   status_code=400)(
                                       scope, receive, send)
                return
        limit, stream_only = _body_limit_for(scope.get("path") or "")
        if declared is not None and declared > limit:
            await JSONResponse({"error": "request body too large"},
                               status_code=413)(scope, receive, send)
            return
        has_body = (
            declared is not None
            or any(k.lower() == b"transfer-encoding" for k, _ in headers)
            or scope.get("method") in ("POST", "PUT", "PATCH", "DELETE"))
        if not has_body:
            await self.app(scope, receive, send)
            return
        if stream_only:
            total = 0
            started = False
            exceeded = False
            replaced = False

            async def counting_receive():
                nonlocal total, exceeded
                message = await receive()
                if message.get("type") == "http.request":
                    total += len(message.get("body") or b"")
                    if total > limit:
                        exceeded = True
                        raise _BodyTooLarge
                return message

            async def tracking_send(message):
                nonlocal started, replaced
                if replaced:
                    return  # swallow the downstream response
                if message.get("type") == "http.response.start":
                    if exceeded and not started:
                        # FastAPI converts a body-parse abort into a
                        # generic 400; the honest answer is 413.
                        # Replace the not-yet-started response.
                        replaced = True
                        started = True
                        body = b'{"error": "request body too large"}'
                        await send({
                            "type": "http.response.start",
                            "status": 413,
                            "headers": [
                                (b"content-type", b"application/json"),
                                (b"content-length",
                                 str(len(body)).encode()),
                            ],
                        })
                        await send({"type": "http.response.body",
                                    "body": body})
                        return
                    started = True
                await send(message)

            try:
                await self.app(scope, counting_receive, tracking_send)
            except Exception:
                if not exceeded or started:
                    raise
                await JSONResponse(
                    {"error": "request body too large"},
                    status_code=413)(scope, receive, send)
            return
        chunks = []
        total = 0
        while True:
            message = await receive()
            if message.get("type") == "http.disconnect":
                return  # client gone; no handler, no response
            if message.get("type") != "http.request":
                continue
            chunk = message.get("body") or b""
            total += len(chunk)
            if total > limit:
                await JSONResponse(
                    {"error": "request body too large"},
                    status_code=413)(scope, receive, send)
                return
            chunks.append(chunk)
            if not message.get("more_body"):
                break
        payload = b"".join(chunks)
        replayed = False

        async def replay_receive():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": payload,
                        "more_body": False}
            # Later reads (disconnect watchers) go to the real
            # channel — never fabricate a disconnect.
            return await receive()

        await self.app(scope, replay_receive, send)


_SECURITY_HEADERS = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    # Deliberately not a script/style CSP: the dashboard ships an
    # inline theme script, so script-src would break the UI (and UI
    # changes are out of scope). These directives still stop
    # framing/clickjacking, <base> hijacking and plugin embedding.
    (b"content-security-policy",
     b"frame-ancestors 'none'; base-uri 'self'; object-src 'none'"),
    (b"permissions-policy",
     b"camera=(), microphone=(), geolocation=()"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"x-permitted-cross-domain-policies", b"none"),
)


def _security_header_list(scope):
    """Security headers for a response, honouring scheme/path."""
    headers = list(_SECURITY_HEADERS)
    if scope.get("scheme") == "https":
        # HSTS only over HTTPS: sending it on loopback HTTP is at
        # best ignored and must never pin the local dashboard.
        headers.append((b"strict-transport-security",
                        b"max-age=31536000"))
    path = scope.get("path") or ""
    if path.startswith("/api/") or path == "/mcp" \
            or path.startswith("/mcp/") or path in (
                "/login", "/", "/index.html", "/app.js",
                "/style.css"):
        # Dec 20: the shell/assets must never be cached — a stale
        # app.js (old bulk-launch waves) kept running after updates
        # because index.html pinned ?v=20261215a forever.
        headers.append((b"cache-control", b"no-store"))
    return headers


class _SecurityHeadersMiddleware:
    """Add standard security headers to every HTTP response.

    Pure ASGI and added LAST in create_app (outermost), so early
    rejections from the Bearer/session/body-limit layers, redirects,
    static files and MCP responses all carry them. Existing headers
    are never overridden (setdefault semantics). The one response
    this cannot reach is the generic-500 handler, which
    ServerErrorMiddleware sends outside user middleware — that
    handler sets the same headers itself.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message):
            if message.get("type") == "http.response.start":
                present = {k.lower()
                           for k, _ in message.get("headers") or []}
                extra = [(k, v) for k, v in _security_header_list(scope)
                         if k not in present]
                if extra:
                    message = dict(message)
                    message["headers"] = list(
                        message.get("headers") or []) + extra
            await send(message)

        await self.app(scope, receive, send_with_headers)


async def _auth_middleware(request: Request, call_next):
    """Session check + RBAC for every request.

    - Public paths (/login, /api/login, /api/logout, favicon) pass through.
    - Missing/invalid session: 401 JSON for /api/*, 302 to /login for pages.
    - viewer role: GET requests only (any POST/PUT/DELETE -> 403).
    - member role: everything except admin-only prefixes (user management,
      key rotation).
    - admin role: everything.
    """
    path = request.url.path
    if path in _AUTH_PUBLIC:
        return await call_next(request)
    # D9: Bearer/compat requests carry an INTERNAL auth context set
    # by the API middleware (request.state.auth_via) — no borrowed
    # admin session cookie. Recognised ONLY on the API surfaces it
    # was minted for; scope checks live in the v1 router / compat
    # gate. A marker on any other path is ignored.
    auth_via = getattr(request.state, "auth_via", None)
    if auth_via in ("api_key", "compat"):
        allowed = path.startswith("/api/v1/") or path == "/mcp" \
            or path.startswith("/mcp/")
        if not allowed and auth_via == "compat":
            try:
                from src.api.adspower_compat import is_compat_path
                allowed = is_compat_path(path)
            except Exception:
                allowed = False
        if allowed:
            record = getattr(request.state, "api_key", None) or {}
            request.state.user = {
                "username": ("api-key:%s" % record.get("id")
                             if auth_via == "api_key"
                             else "adspower-compat"),
                "role": "api",
            }
            return await call_next(request)
    payload = verify_session_token(request.cookies.get(COOKIE_NAME))
    user = None
    if payload:
        try:
            user = _user_store.get_user(payload.get("u"))
            # Session revocation (D7): password change / revoke-all
            # bumps the version; old tokens stop working at once.
            if int(payload.get("v") or 0) != _user_store.session_version(
                    payload.get("u")):
                user = None
        except KeyError:
            user = None
    if user is None:
        if path.startswith("/api/"):
            return JSONResponse({"error": "authentication required"},
                                status_code=401)
        return RedirectResponse("/login", status_code=302)
    request.state.user = user
    # D16 CSRF: cookie-authenticated mutations must come from our
    # own origin. Browsers always send Origin on POST/PUT/DELETE;
    # a cross-site form/fetch carries the attacker's Origin (or a
    # mismatched one) and is refused. Non-browser clients without
    # Origin are unaffected (they hold no ambient cookie authority
    # beyond what they present explicitly). SameSite=lax stays.
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("origin")
        if origin:
            from urllib.parse import urlsplit as _split
            origin_host = _split(origin).netloc.lower()
            host = (request.headers.get("host") or "").lower()
            # Present-but-opaque Origin ("null" from sandboxed
            # iframes) is cross-origin, not absent (lane1).
            if not origin_host or (host and origin_host != host):
                return JSONResponse(
                    {"error": "cross-origin request refused"},
                    status_code=403)
    if path.startswith("/api/") or path in (
            "/openapi.json", "/docs", "/redoc"):
        allowed, reason = _role_allows(
            user["role"], request.method, path)
        if not allowed:
            return JSONResponse(
                {"error": "forbidden: %s" % reason}, status_code=403)
    # Seeded-admin rotation is enforced, not advisory (lane-7 M5):
    # until the seed password changes, only self-service endpoints.
    if user.get("username") == "admin" \
            and os.path.exists(_admin_seed_file()) \
            and path.startswith("/api/") \
            and path not in ("/api/me", "/api/me/password",
                             "/api/logout"):
        return JSONResponse(
            {"error": "must_change_password: change the seeded "
                      "admin password first"}, status_code=403)
    return await call_next(request)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _now_iso():
    """Current UTC time as an ISO-8601 string."""
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _sync_held_names():
    """{name: role} for profiles in a live sync session (E9)."""
    out = {}
    try:
        for session in _sync_manager.status().get("sessions", []):
            if session.get("master"):
                out[session["master"]] = "sync master"
            for follower in (session.get("followers") or {}):
                out[follower] = "sync follower"
    except Exception:
        pass
    return out


def _warmup_held_names():
    out = set()
    try:
        with _warmup_lock:
            for (profile, _scenario), run in _warmup_runs.items():
                if run.get("status") == "running":
                    out.add(profile)
    except Exception:
        pass
    return out


def _external_lock_info(name):
    """Lock info when ANOTHER process holds ``name``'s profile lock.

    The orphan case (Dec 12 regression): the previous dashboard died
    or was killed while its browser window stayed open. The lock file
    correctly survives (owner dead, browser alive = not stale), but
    the list only consulted this process's registries, so the open
    profile read "stopped" — "profile on ho gai, dashboard may show
    nahi ho raha". Running/Close requires BROWSER evidence (a live
    recorded browser identity, or a live process pinning the exact
    profile dir): an external lock whose owner PID merely lives —
    another surface mid-operation, browser not yet recorded or
    already gone — is not a running browser and must not show
    Close (Stop could only 409). The lock still blocks launch /
    mutation via _profile_busy, which names the holder. An orphan
    window with no lock file at all still shows running.
    """
    try:
        from src.profiles.locks import read_lock
        info = read_lock(name)
        evidence = _browser_evidence(name, info)
        if not info:
            return ({"owner": "external", "pid": None}
                    if evidence else None)
        if info.get("pid") == os.getpid():
            if evidence:
                # A gui lock with a live browser but (per the
                # caller) no live entry is an orphan window, not
                # this dashboard holding it.
                if info.get("owner") == "gui":
                    return {**info, "owner": "external"}
                return info
            # F4: own-pid holders with no live entry explaining
            # them (RPA/health/cookie/backup launch) must not read
            # "stopped" while the operation runs. Drive/sync/
            # warmup overlays run before this in views; a gui /
            # drive / sync / warmup lock with no live browser is
            # stranded or overlay-explained, not held.
            if info.get("owner") in ("gui", "drive", "sync",
                                     "warmup"):
                return None
            return info
        # Another process: owner alive alone is not running.
        return info if evidence else None
    except Exception:
        return None


def _profile_view(persona, totp_names=None):
    """Shape a persona dict for the public /api/profiles contract."""
    with _running_lock:
        entry = _running.get(persona["name"])
        status = entry["status"] if entry is not None else "stopped"
        _load_last_used()
        last_used = _last_used.get(persona["name"])
        error = entry.get("error") if entry is not None else None
        identity_health = entry.get("identity_health") \
            if entry is not None else None
        proxy_status = entry.get("proxy_status") \
            if entry is not None else None
        proxy_error = entry.get("proxy_error") \
            if entry is not None else None
        stop_reason = entry.get("stop_reason") \
            if entry is not None else None
        exit_verified = entry.get("exit_verified") \
            if entry is not None else None
        phase = entry.get("phase") if entry is not None else None
    if status in ("stopped", "failed") \
            and persona["name"] in _drive_active_names():
        status = "running"  # drive-session overlay (#5)
        error = None
        try:
            from src.api import v1 as _v1
            registry = _v1._stores.get("drive")
            drive_status = registry.status(persona["name"]) \
                if registry is not None else None
        except Exception:
            drive_status = None
        if drive_status:
            proxy_status = drive_status.get("proxy_status")
            proxy_error = drive_status.get("proxy_error")
            if drive_status.get("close_pending"):
                status = "stopping"
    # E9/E14: sync/warmup participants must not read "stopped" in
    # the list while their browsers are live.
    held_by = None
    if status in ("stopped", "failed"):
        sync_role = _sync_held_names().get(persona["name"])
        if sync_role:
            status = "running"
            held_by = sync_role
            error = None
        elif persona["name"] in _warmup_held_names():
            status = "running"
            held_by = "warmup"
            error = None
        else:
            # Orphan/external holder: a browser window from a previous
            # dashboard (or another instance) still holds the profile.
            # Never claim "stopped" while its window is open.
            lock_info = _external_lock_info(persona["name"])
            if lock_info:
                status = "running"
                held_by = (lock_info.get("owner") or "external") \
                    if lock_info.get("pid") == os.getpid() \
                    else "external"
                error = ("browser open outside this dashboard "
                         "(previous session?) — close its window to "
                         "free the profile")
    # Upstream death surfaces in the list error slot while running
    # (Phase 3 / B3): status stays running, reason is visible.
    if status == "running" and proxy_status == "proxy dead" \
            and not error:
        error = proxy_error or "proxy upstream dead"
    proxy = persona.get("proxy") or {}
    if proxy.get("name"):
        proxy_label = proxy["name"]
    elif proxy.get("host") and proxy.get("port") is not None:
        proxy_label = "%s:%s" % (proxy["host"], proxy["port"])
    else:
        proxy_label = None
    return {
        "name": persona.get("name"),
        "os": persona.get("os"),
        "engine": persona.get("engine") or "camoufox",
        "client_tag": persona.get("client_tag"),
        "tags": persona.get("tags") or [],
        # Phase 1 / E1: group_name + remark were missing here, which
        # broke the Group/Remark columns, the group filter (server
        # returned the rows, the client hid them all) and the edit
        # dialog's group pre-fill.
        "group_name": persona.get("group_name"),
        "remark": persona.get("remark"),
        "platform_acct": persona.get("platform_acct"),
        "proxy_label": proxy_label,
        "has_totp": persona.get("name") in (
            _totp_names() if totp_names is None else totp_names),
        "status": status,
        "phase": phase,
        "held_by": held_by,
        "last_used": last_used,
        "error": error,
        "proxy_status": proxy_status,
        "proxy_error": proxy_error,
        "stop_reason": stop_reason,
        "exit_verified": exit_verified,
        # Phase 2 / A7: launch identity readback verdict, surfaced
        # in the list instead of log-only. None = not launched
        # (or launched before this build) in this server session.
        "identity_health": (
            {"status": identity_health.get("status"),
             "drift_fields": sorted(
                 (identity_health.get("drift") or {}).keys())}
            if isinstance(identity_health, dict) else None),
    }


# ---------------------------------------------------------------------------
# Public (secret-free) profile view — Phase 3 credential-leak fix
# ---------------------------------------------------------------------------
# Persona keys that carry stored secrets and must never appear in a
# public view (v1 REST / hosted MCP / viewer-role GUI detail / export):
# the proxy password (handled separately, see _sanitize_proxy) and any
# stored-cookie payload (``cookie_json`` is the persona's cookie column;
# the others are stripped defensively wherever they might nest).
_PERSONA_SECRET_KEYS = frozenset({
    "cookie_json", "cookies", "cookie", "storage_state",
    "session_storage", "local_storage",
})

# Proxy keys a public view may expose — mirrors what the GUI's shaped
# views already expose (/api/proxies list: name/host/port/type; the
# profile views add the username, never the password).
_PROXY_PUBLIC_KEYS = ("name", "type", "host", "port", "username")


def _sanitize_proxy(proxy):
    """Whitelist-shape a proxy dict for public output: host/port/type/
    username/name only — the password (and any other credential
    material, e.g. a change-IP URL) is dropped. None in -> None out."""
    if not isinstance(proxy, dict):
        return None
    clean = {k: proxy[k] for k in _PROXY_PUBLIC_KEYS
             if proxy.get(k) is not None}
    return clean or None


#: Allowlist for the public persona view (improvement #27). The old
#: serializer was a BLOCKLIST (drop known secret keys, pass everything
#: else), so any future persona field leaked by default. Now only
#: these known flat-persona keys are serialized; a new field is
#: private until it is deliberately added here. ``proxy`` is
#: whitelist-shaped separately; ``cookie_json`` and every other
#: stored-session/secret field are simply not on the list.
_PERSONA_PUBLIC_KEYS = (
    "name", "os", "engine", "client_tag", "template", "group_name",
    "platform_acct", "remark", "startup_urls", "tags", "deleted_at",
    "user_agent", "platform", "screen", "viewport", "timezone",
    "locale", "geolocation", "webgl_vendor", "webgl_renderer",
    "hardware_concurrency", "device_memory", "touch_points",
    "color_depth", "fonts", "canvas_seed", "humanize",
    "validator_override",
    *MODE_FIELD_SCOPES.keys(),
)

#: Nested dicts and the sub-keys allowed inside each.
_PERSONA_NESTED_KEYS = {
    "screen": ("width", "height"),
    "viewport": ("width", "height"),
    "geolocation": ("latitude", "longitude", "accuracy"),
}


def _allowlist_persona(persona):
    """Serialize ``persona`` through the public allowlist (#27).

    Only :data:`_PERSONA_PUBLIC_KEYS` survive; nested screen/viewport/
    geolocation dicts keep only their allowed sub-keys; a legacy
    nested ``fingerprint`` dict is allowlisted recursively (its proxy
    whitelist-shaped); the top-level proxy is whitelist-shaped.
    Unknown/future fields — secret or not — never appear.
    """
    if not isinstance(persona, dict):
        return {}
    out = {}
    for key in _PERSONA_PUBLIC_KEYS:
        if key not in persona:
            continue
        value = persona[key]
        if key in _PERSONA_NESTED_KEYS and isinstance(value, dict):
            out[key] = {k: value[k] for k in _PERSONA_NESTED_KEYS[key]
                        if k in value}
        elif isinstance(value, (list, tuple)):
            out[key] = [v for v in value
                        if isinstance(v, (str, int, float, bool))
                        or v is None]
        elif isinstance(value, (str, int, float, bool)) or value is None:
            out[key] = value
        # Any other shape (unexpected nested dict/object) is dropped:
        # allowlist means unknown structure does not pass.
    fingerprint = persona.get("fingerprint")
    if isinstance(fingerprint, dict) and fingerprint:
        nested = _allowlist_persona(fingerprint)
        nested["proxy"] = _sanitize_proxy(fingerprint.get("proxy"))
        out["fingerprint"] = nested
    out["proxy"] = _sanitize_proxy(persona.get("proxy"))
    return out


def _public_profile_view(persona):
    """The ONE shaped public view for a persona (v1 REST + hosted MCP).

    Allowlist-serialized (see :func:`_allowlist_persona`): no proxy
    password (the proxy is whitelist-shaped), no ``cookie_json`` or
    other stored-cookie payload, and no unknown future field. The GUI
    list view's summary fields (``proxy_label``/``status``/
    ``last_used``/``error``) are overlaid so v1 consumers get the
    same status surface.
    """
    view = _allowlist_persona(persona)
    base = _profile_view(persona)
    view["proxy"] = _sanitize_proxy(persona.get("proxy"))
    view["proxy_label"] = base["proxy_label"]
    view["status"] = base["status"]
    view["last_used"] = base["last_used"]
    view["error"] = base["error"]
    view["proxy_status"] = base.get("proxy_status")
    view["proxy_error"] = base.get("proxy_error")
    view["stop_reason"] = base.get("stop_reason")
    return view


# ---------------------------------------------------------------------------
# Flat-persona schema helpers — Phase 4 (audit §C items 5, 8, 9)
# ---------------------------------------------------------------------------
# Personas are FLAT dicts (see src/profiles/manager.py): every fingerprint
# field (``user_agent``, ``platform``, ``screen``, ``canvas_seed``, ...)
# and the ``proxy`` dict live at the TOP level. A stored persona has no
# nested ``fingerprint`` sub-dict — code reading
# ``persona["fingerprint"]["proxy"]`` or ``persona.get("fingerprint")``
# silently sees nothing. The accessors below are the ONE place that knows
# the real shape; the copy / import / proxy-delete paths use them.

#: Persona keys backed by dedicated DB columns (see manager._row_to_persona).
#: ``ProfileManager.update()`` would bury them in ``fingerprint_json``,
#: where the column value wins on the next read — so they are written via
#: direct column updates (the convention the PUT profile handler uses).
_PERSONA_COLUMN_KEYS = ("platform_acct", "remark", "startup_urls",
                       "group_name", "cookie_json")

#: Keys never carried over by copy/import field cloning: identity and
#: ``ProfileManager.create()`` parameters (passed explicitly by the
#: caller), the proxy (attached separately), column-backed keys (applied
#: separately via :func:`_apply_persona_columns`), trash state, the
#: legacy nested-``fingerprint`` artefact, and stored secrets/sessions
#: (see :data:`_PERSONA_SECRET_KEYS`).
_PERSONA_CLONE_SKIP = frozenset({
    "name", "os", "proxy", "client_tag", "template", "engine", "tags",
    "generator", "deleted_at", "fingerprint",
    *_PERSONA_COLUMN_KEYS, *_PERSONA_SECRET_KEYS,
})


def _persona_proxy(persona):
    """Return the persona's proxy dict, or None.

    The proxy lives at the persona TOP level. A legacy nested
    ``fingerprint.proxy`` (never written by this app's own personas or
    exports, but present in some foreign files) is honoured as a
    fallback so old imports still resolve.
    """
    if not isinstance(persona, dict):
        return None
    proxy = persona.get("proxy")
    if isinstance(proxy, dict) and proxy:
        return proxy
    fp = persona.get("fingerprint")
    if isinstance(fp, dict):
        nested = fp.get("proxy")
        if isinstance(nested, dict) and nested:
            return nested
    return None


def _persona_proxy_name(persona):
    """Name of the proxy a persona uses (None when direct/unnamed)."""
    proxy = _persona_proxy(persona)
    return proxy.get("name") if proxy else None


def _pin_proxy_for_profile(name, proxy):
    """Sticky-pin assignment (Phase 3 / B5): assigning a named store
    proxy pins it for launches; detaching/custom unnamed unpins.
    Never raises (pinning must not break profile save)."""
    try:
        pool = _proxy_manager.sticky_pool
        pname = proxy.get("name") if isinstance(proxy, dict) else None
        if pname:
            try:
                _proxy_manager.get(pname)
            except KeyError:
                pool.unpin(name)
                return
            pool.pin(name, pname)
        else:
            pool.unpin(name)
    except Exception:
        pass


def _persona_flat_fields(persona):
    """The clonable flat fingerprint/settings fields of a persona:
    every top-level key except identity/create() params, the proxy,
    column-backed keys and secrets (see :data:`_PERSONA_CLONE_SKIP`).
    Used as ``**overrides`` for ``ProfileManager.create`` by the copy
    and import paths."""
    if not isinstance(persona, dict):
        return {}
    return {k: v for k, v in persona.items()
            if k not in _PERSONA_CLONE_SKIP}


def _apply_persona_columns(name, source, include_cookies=False):
    """Copy column-backed keys from ``source`` onto profile ``name``.

    Mirrors the PUT handler's direct column updates. ``cookie_json``
    (the stored session) is only copied when ``include_cookies`` —
    profile COPY passes False (a clone must not inherit the source's
    logged-in session); backup IMPORT passes True.
    """
    cols = {}
    for key in ("platform_acct", "remark", "group_name"):
        if source.get(key) is not None:
            cols[key] = source[key]
    if source.get("startup_urls") is not None:
        cols["startup_urls"] = list(source["startup_urls"])
    if include_cookies and source.get("cookie_json"):
        cols["cookie_json"] = source["cookie_json"]
    if cols.get("group_name"):
        try:
            _profile_manager.create_group(cols["group_name"])
        except ValueError:
            pass
    if not cols:
        return
    _profile_manager.update(name, **cols)


def _resolve_import_proxy(item, profile_name):
    """Rebuild the proxy for an imported profile dict.

    Reads the TOP-LEVEL ``proxy`` of the export shape (with the legacy
    nested fallback). A usable proxy (host + valid port) is registered
    in the proxy manager — under its exported name when it has one,
    else ``import-<profile>`` (the AdsPower import pattern) — and the
    stored dict is returned for ``ProfileManager.create``. Passwords
    are absent from current exports by design, so a re-registered
    proxy has none until the user re-enters it; when the named proxy
    already exists locally, the stored definition (with any saved
    password) wins. Returns None for a direct profile.
    """
    proxy = _persona_proxy(item)
    if not proxy:
        return None, None
    host = (proxy.get("host") or "").strip()
    try:
        port = int(proxy.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    if not host or not (1 <= port <= 65535):
        return None, None
    ptype = (proxy.get("type") or "http").strip().lower()
    if ptype not in ("http", "https", "socks5", "socks4"):
        ptype = "http"
    pname = (proxy.get("name") or "").strip() or ("import-%s" % profile_name)
    try:
        existing = _proxy_manager.get(pname)
    except KeyError:
        existing = None
    if existing is not None:
        # Phase 3 / B8: same name, different endpoint/credentials
        # must not silently attach the existing proxy.
        from src.proxy.bulk_tools import identity_hash
        candidate = {"name": pname, "type": ptype, "host": host,
                     "port": port,
                     "username": proxy.get("username") or None,
                     "password": proxy.get("password") or None}
        if identity_hash(existing) == identity_hash(candidate):
            return existing, None
        if candidate["password"] is None \
                and existing.get("host") == candidate["host"] \
                and int(existing.get("port") or 0) == candidate["port"] \
                and (existing.get("type") or "http") == candidate["type"] \
                and (existing.get("username") or None) \
                == candidate["username"]:
            # Export shaping strips passwords: absent = unknown,
            # not a different credential (round-trip keeps px-de).
            return existing, None
        pname = "%s-import-%s" % (pname, (identity_hash(candidate)
                                         or "")[:8])
        try:
            existing2 = _proxy_manager.get(pname)
            if identity_hash(existing2) == identity_hash(candidate):
                return existing2, pname
        except KeyError:
            pass
    try:
        _proxy_manager.add(pname, host, port,
                           username=proxy.get("username") or None,
                           password=proxy.get("password") or None,
                           ptype=ptype)
    except ValueError:
        pass  # name taken in a race — fall through to the stored dict
    renamed = pname if pname != (
        (proxy.get("name") or "").strip()
        or ("import-%s" % profile_name)) else None
    try:
        return _proxy_manager.get(pname), renamed
    except KeyError:
        return ({"name": pname, "type": ptype, "host": host,
                 "port": port,
                 "username": proxy.get("username") or None,
                 "password": proxy.get("password") or None}, renamed)


def _request_role(request):
    """Role string for a request (``""`` when unknown), following the
    pattern used by the other role checks in this module."""
    user = getattr(getattr(request, "state", None), "user", None)
    if isinstance(user, dict):
        return user.get("role") or ""
    return getattr(user, "role", "") or ""


def _engine_for(persona):
    """Return the Engine for a persona dict (dispatch on its engine field)."""
    from src.engines import get_engine
    engine_name = (persona.get("engine") or "camoufox"
                   if isinstance(persona, dict) else "camoufox")
    return get_engine(engine_name)


def _v1_request():
    """Request stand-in for v1 adapters carrying the API-key actor
    (activity log must name the key, not "unknown")."""
    import types
    actor = "api-key"
    try:
        from src.api.v1 import current_api_key
        record = current_api_key.get()
        if record:
            actor = "api-key:%s" % (record.get("name")
                                    or record.get("id"))
    except Exception:
        pass
    return types.SimpleNamespace(
        state=types.SimpleNamespace(
            user={"username": actor, "role": "api"},
            _internal_launch_source="api"),
        headers={}, client=None)


def _v1_status(name):
    """Status for agents: GUI registry overlaid with drive/sync/
    warmup holders (D11 — a drive-held profile used to report
    "stopped" to agents while the dashboard showed running)."""
    with _running_lock:
        entry = _running.get(name)
        status = entry["status"] if entry is not None else "stopped"
    if status in ("stopped", "failed"):
        live = _live_status_map([name]).get(name)
        if live:
            return live["status"]
    return status


# ---------------------------------------------------------------------------
# Live status overlay (improvement #5) + launch bookkeeping helpers
# ---------------------------------------------------------------------------
def _drive_active_names():
    """Names with an active agent drive session (empty when none).

    Reads the v1 drive registry only when it already exists, so a
    plain dashboard boot never constructs drive machinery.
    """
    try:
        from src.api import v1 as _v1
        registry = _v1._stores.get("drive")
        return set(registry.names()) if registry is not None else set()
    except Exception:
        return set()



def _status_buckets(names, live):
    """Honest status buckets (D11): starting/failed/stopping are
    NOT stopped."""
    buckets = {"running": 0, "starting": 0, "failed": 0,
               "stopping": 0, "stopped": 0, "other": 0}
    for n in names:
        st = (live.get(n) or {}).get("status") or "stopped"
        if st in ("running", "starting", "stopping"):
            buckets[st] += 1
        elif st in ("failed", "error", "exit_unconfirmed"):
            buckets["failed"] += 1
        elif st == "stopped":
            buckets["stopped"] += 1
        else:
            buckets["other"] += 1
    return buckets


def _reconcile_dead_entries():
    """Clear stale live entries whose browser is proven dead.

    Dec 17: browsers closed by themselves but dashboard still
    showed Close (stale running). On every status read, an entry
    whose pinned process tree is dead — or whose owner thread
    already returned — is finalized stopped so the dashboard
    shows Launch again. Uncertain trees are never guessed dead.
    """
    with _running_lock:
        items = [(n, e) for n, e in _running.items()
                 if e.get("status") in LIVE_STATUSES]
    for name, entry in items:
        tree = entry.get("process_tree")
        owner_done = entry.get("owner_done")
        proven_dead = False
        try:
            proven_dead = bool(
                tree is not None and not tree.uncertain
                and tree.is_dead())
        except Exception:
            proven_dead = False
        if not proven_dead and owner_done is not None \
                and owner_done.is_set():
            # Owner thread returned: no browser can still be
            # starting/running under this entry (Dec 20 stale
            # Close on queued/starting profiles).
            proven_dead = True
        if not proven_dead and entry.get("status") == "running" \
                and entry.get("launched") is not None:
            # Uncertain process tree (Windows capture) must not
            # pin Close forever: if the lock recorded browser
            # pids and every one is dead, exit is proven.
            try:
                from src.profiles.locks import (
                    browser_processes_alive, read_lock)
                info = read_lock(name)
                if info and info.get("browser_processes") \
                        and not browser_processes_alive(info):
                    proven_dead = True
            except Exception:
                pass
        if proven_dead:
            with _running_lock:
                if _running.get(name) is entry and \
                        not entry.get("stop_reason"):
                    entry["stop_reason"] = "window_closed"
                entry["exit_verified"] = True
            print("[WATCH] profile '%s': browser proven dead; "
                  "reconciling stale %s -> stopped"
                  % (name, entry.get("status")), flush=True)
            _finalize_stop(name, entry)


def _live_status_map(names=None):
    """``{name: {"status": ..., "error": ...}}`` from the _running
    registry, overlaid with drive sessions (#5).

    ``names`` (optional): profile names to also check for an
    external/orphan lock holder, so fleet counts never claim a
    profile stopped while its browser window is open outside this
    dashboard process.

    Raw personas never carry status/error — analytics (and any other
    fleet view) must read them from here, not from the persona dict.
    A drive-held profile counts as running even though it has no
    _running entry.
    """
    _reconcile_dead_entries()
    with _running_lock:
        out = {name: {"status": entry.get("status", "stopped"),
                      "error": entry.get("error"),
                      "proxy_status": entry.get("proxy_status"),
                      "proxy_error": entry.get("proxy_error"),
                      "stop_reason": entry.get("stop_reason")}
               for name, entry in _running.items()}
    for name in _drive_active_names():
        if name not in out or out[name]["status"] in (
                "stopped", "failed"):
            drive_status = None
            try:
                from src.api import v1 as _v1
                registry = _v1._stores.get("drive")
                drive_status = registry.status(name) \
                    if registry is not None else None
            except Exception:
                pass
            out[name] = {
                "status": ("stopping" if drive_status
                           and drive_status.get("close_pending")
                           else "running"),
                "error": (drive_status or {}).get("proxy_error"),
                "proxy_status": (drive_status or {}).get(
                    "proxy_status"),
                "proxy_error": (drive_status or {}).get("proxy_error"),
                "drive": True}
    for name, role in _sync_held_names().items():
        if name not in out or out[name]["status"] in (
                "stopped", "failed"):
            out[name] = {"status": "running", "error": None,
                         "held_by": role}
    for name in _warmup_held_names():
        if name not in out or out[name]["status"] in (
                "stopped", "failed"):
            out[name] = {"status": "running", "error": None,
                         "held_by": "warmup"}
    for name in names or ():
        if name not in out or out[name]["status"] in (
                "stopped", "failed"):
            if _external_lock_info(name):
                out[name] = {
                    "status": "running",
                    "error": ("browser open outside this dashboard "
                              "(previous session?)"),
                    "held_by": "external"}
    return out


def _record_launch_outcome(persona, ok):
    """Launch bookkeeping hook — deliberately NOT sticky health.

    Phase 3 / B5: browser-launch success used to reset a dead
    proxy's failure streak (a dead proxy launches fine), and
    binary/validator failures benched healthy proxies. Sticky
    health is now fed only by real proxy evidence: protocol probes
    (ProxyManager.test_with_latency / sticky probe) and relay
    traffic at close/upstream-death (record_relay_traffic).
    """
    return None


# Launch throttle (#28: LaunchPool revived as a launch throttle,
# pairing with bulk launch #17). Caps how many browsers may be
# STARTING at once — bulk launch queues here instead of thrashing
# the machine; already-running browsers do not hold a slot.
MAX_CONCURRENT_LAUNCHES = max(
    1, int(os.environ.get("ANTIDETECT_MAX_CONCURRENT_LAUNCHES", "5")
           or 5))
_launch_semaphore = threading.BoundedSemaphore(MAX_CONCURRENT_LAUNCHES)
_launch_throttle_state = {"starting": 0, "queued": 0}
_launch_throttle_lock = threading.Lock()


def launch_throttle_status():
    with _launch_throttle_lock:
        state = dict(_launch_throttle_state)
    return {"max_concurrent": MAX_CONCURRENT_LAUNCHES,
            "profiles_starting": _starting_count(), **state}


def _acquire_launch_slot(cancel):
    """Wait for a launch slot; False when cancelled while queued."""
    with _launch_throttle_lock:
        _launch_throttle_state["queued"] += 1
    try:
        while not cancel.is_set():
            if _launch_semaphore.acquire(timeout=0.25):
                with _launch_throttle_lock:
                    _launch_throttle_state["starting"] += 1
                return True
        return False
    finally:
        with _launch_throttle_lock:
            _launch_throttle_state["queued"] -= 1


def _release_launch_slot():
    with _launch_throttle_lock:
        _launch_throttle_state["starting"] = max(
            0, _launch_throttle_state["starting"] - 1)
    try:
        _launch_semaphore.release()
    except ValueError:
        pass


def _release_entry_lock(entry):
    """Release the per-profile on-disk lock held by a _running entry."""
    lock = entry.pop("profile_lock", None) if entry else None
    if lock is not None:
        try:
            lock.release()
        except Exception:
            pass


def _release_lock_unless_stopping(name, entry):
    """Worker-side lock release that defers to the stop confirmer.

    While an entry is stopping/exit_unconfirmed the confirmer owns
    lock release (only after exit is proven); the worker releasing
    early would reopen the double-open window Lane F closes.
    """
    with _running_lock:
        defer = (_running.get(name) is entry
                 and entry.get("status") in ("stopping",
                                             "exit_unconfirmed",
                                             # F2: never release
                                             # under a live browser
                                             "running"))
    if not defer:
        _release_entry_lock(entry)


# ---------------------------------------------------------------------------
# Browser lifecycle safety (round 2, Lane F)
# ---------------------------------------------------------------------------
# Statuses in which a profile still owns its browser/dir: relaunch,
# edit, delete and sync participation are refused in all of them.
# "stopping" = stop requested, exit not yet proven. "exit_unconfirmed"
# = teardown finished its attempts without proof; session + lock are
# retained and Stop may be retried (CPM/AliasMode semantics).
LIVE_STATUSES = ("downloading", "starting", "running",
                 "stopping", "exit_unconfirmed")
STARTING_STATUSES = ("downloading", "starting")


def _starting_count():
    """Profiles currently starting (derived refcount; cannot drift)."""
    with _running_lock:
        return sum(1 for e in _running.values()
                   if e.get("status") in STARTING_STATUSES)


def _browser_death_watcher(name, entry, tree):
    """Flip a running entry to stopping when its tree is proven dead.

    The owner loop's probe can wedge inside Playwright when the
    driver process is killed externally (experiment-proven: status
    stayed "running" 30s+ after the whole tree was SIGKILLed).
    This watcher only observes pinned PIDs; the confirmer still
    owns proof/finalize/lock-release.
    """
    while True:
        time.sleep(2.0)
        with _running_lock:
            if _running.get(name) is not entry \
                    or entry.get("status") != "running":
                return
        try:
            if tree.is_dead():
                print("[WATCH] profile '%s': browser process tree "
                      "proven dead (external kill/crash); "
                      "confirming exit" % name, flush=True)
                _begin_stop(name, entry, reason="window_closed")
                return
        except Exception as exc:
            print("[WATCH] profile '%s': death watcher failed: %s"
                  % (name, exc), flush=True)
            return


def _capture_process_tree(entry, launched, name=None):
    """Pin the owned browser tree for an entry + record it in the lock.

    Private-attribute PID resolution + ancestry verification +
    birth-identity pinning (src/profiles/lifecycle.py). The old
    name-diff snapshot is gone: it could attribute — and later signal
    — an unrelated firefox/chrome process. An unresolved/uncertain
    tree is recorded honestly; nothing will ever be signalled for it.
    """
    from src.profiles.lifecycle import capture_process_tree
    tree = getattr(launched, "_process_tree", None)
    if tree is None:
        try:
            tree = capture_process_tree(launched)
        except Exception:
            tree = None
    else:
        try:
            tree.refresh()
        except Exception:
            pass
    entry["process_tree"] = tree
    entry["browser_pids"] = ([i["pid"] for i in tree.identities()]
                             if tree is not None else [])
    lock = entry.get("profile_lock")
    if tree is not None and lock is not None:
        try:
            lock.record_browser_processes(tree.identities())
        except Exception:
            pass
    if tree is not None and tree.uncertain:
        print("[LAUNCH] profile browser pid unresolved/uncertain (%s); "
              "force-kill fallback unavailable for this session"
              % tree.uncertain_reason, flush=True)
    if name and tree is not None and not tree.uncertain \
            and not entry.get("_death_watcher"):
        entry["_death_watcher"] = True
        threading.Thread(target=_browser_death_watcher,
                         args=(name, entry, tree),
                         daemon=True).start()
    return tree


# Grace for the owner thread to close the browser after Stop before
# graduated termination kicks in. Module-level so tests can shrink it.
STOP_GRACE_S = 10.0
# Per-phase grace inside tree finish(): wait -> terminate -> wait ->
# kill -> wait.
STOP_TREE_GRACE_S = 5.0
# How long the stop endpoint waits for exit confirmation before
# returning "stopping" (the confirmer keeps working in background).
STOP_CONFIRM_WAIT_S = 12.0


def _terminate_pids(pids, grace_s=5.0):
    """Refuse raw-PID termination (Lane F safety shim).

    Raw PIDs carry no birth identity: signalling one can kill an
    unrelated process after PID recycling. Termination only happens
    through an OwnedProcessTree (see _confirm_stop). Kept so any
    stale caller fails safe instead of signalling blindly.
    """
    if pids:
        print("[STOP] refusing to signal raw pid(s) %s without pinned "
              "birth identity" % (list(pids),), flush=True)
    return []


def _finalize_stop(name, entry):
    """Mark stopped + release lock — only after exit is proven."""
    with _running_lock:
        if _running.get(name) is not entry:
            return False
        if entry.get("status") == "stopped":
            return True
        reason = entry.get("stop_reason") or "manual"
        entry["status"] = "stopped"
        entry["launched"] = None
        # Phase 3 / B10: do not erase why it stopped. Relay-death /
        # window-close / unverified-exit reasons stay visible in
        # the list instead of a plain unexplained "stopped".
        if reason == "manual" and entry.get("exit_verified") is not False:
            entry["error"] = None
        elif not entry.get("error"):
            entry["error"] = {
                "relay_died": "proxy relay died; browser closed "
                              "to avoid direct browsing",
                "window_closed": "browser window closed",
            }.get(reason)
        entry["last_launch_at"] = 0  # Allow immediate relaunch.
    _release_entry_lock(entry)
    # Activity recorded before stop_confirmed is set below, so
    # waiters observing "stopped" can rely on the event existing.
    try:
        _activity_log.record(
            "system",
            "profile.window_closed" if reason == "window_closed"
            else "profile.stop", name)
    except Exception:
        pass
    try:
        from src.api import on_profile_stopped
        on_profile_stopped(name)
    except Exception:
        pass
    confirmed = entry.get("stop_confirmed")
    if confirmed is not None:
        confirmed.set()
    return True


def _mark_exit_unconfirmed(name, entry, detail):
    """Retain session + lock; surface retry-Stop state honestly."""
    with _running_lock:
        if _running.get(name) is not entry:
            return
        if entry.get("status") in ("stopping", "exit_unconfirmed"):
            entry["status"] = "exit_unconfirmed"
            entry["error"] = detail
    print("[STOP] profile '%s': exit unconfirmed — %s"
          % (name, detail), flush=True)
    # If the owner thread eventually returns, proof may arrive without
    # the user retrying: watch for it (daemon, one per entry).
    if not entry.get("_unconfirmed_watcher"):
        entry["_unconfirmed_watcher"] = True
        threading.Thread(target=_unconfirmed_watcher,
                         args=(name, entry), daemon=True).start()


def _unconfirmed_watcher(name, entry):
    done = entry.get("owner_done")
    if done is not None:
        done.wait()
    entry["_unconfirmed_watcher"] = False
    with _running_lock:
        retry = (_running.get(name) is entry
                 and entry.get("status") == "exit_unconfirmed")
    if retry:
        _confirm_stop(name, entry)


def _confirm_stop(name, entry):
    """Confirmer thread: prove browser exit, then finalize stopped.

    Proof = owner thread returned (its close() completed) AND no
    pinned tree process survives; or, with a wedged owner, a verified
    tree graduated-terminated to death AND the owner then returning.
    Anything else -> exit_unconfirmed (lock + session retained,
    relaunch refused, Stop retryable). One confirmer per entry.
    """
    with _running_lock:
        if entry.get("_confirming"):
            # Lost-wakeup guard: a retry/watcher arriving while a
            # confirmer is finishing must not be dropped — the
            # running confirmer re-runs once before clearing.
            entry["_confirm_again"] = True
            return
        entry["_confirming"] = True
    try:
        _confirm_stop_once(name, entry)
    finally:
        with _running_lock:
            entry["_confirming"] = False
            again = entry.pop("_confirm_again", False)
            retry = (again and _running.get(name) is entry
                     and entry.get("status") in ("stopping",
                                                 "exit_unconfirmed"))
        if retry:
            _confirm_stop(name, entry)


def _confirm_stop_once(name, entry):
    """One confirmation pass; see _confirm_stop."""
    try:
        from src.profiles.lifecycle import (
            EXIT_UNCONFIRMED_MESSAGE, BrowserTerminationError)
        done = entry.get("owner_done")
        tree = entry.get("process_tree")
        owner_done = done.wait(STOP_GRACE_S) if done is not None else True
        if not owner_done and tree is not None and not tree.uncertain:
            print("[STOP] profile '%s': owner thread did not close in "
                  "%.0fs; terminating owned browser tree (root pid %s)"
                  % (name, STOP_GRACE_S, tree.root_pid), flush=True)
            try:
                tree.finish(grace_s=STOP_TREE_GRACE_S)
            except BrowserTerminationError:
                pass
            # Killing the browser should unblock the owner's close /
            # probe; give it one more grace to return.
            owner_done = done.wait(STOP_TREE_GRACE_S) \
                if done is not None else True
            tree = entry.get("process_tree") or tree
        if owner_done:
            tree = entry.get("process_tree")
            if tree is None or tree.uncertain:
                # Owner close() returning is the available proof; an
                # uncertain tree was never signalled. Phase 3 / B10:
                # label it exit-unverified instead of plain stopped.
                with _running_lock:
                    entry["exit_verified"] = False
                    if not entry.get("error"):
                        entry["error"] = (
                            "stopped (exit unverified: browser "
                            "process tree could not be pinned)")
                _finalize_stop(name, entry)
                return
            if tree.is_dead():
                with _running_lock:
                    entry["exit_verified"] = True
                _finalize_stop(name, entry)
                return
            try:
                tree.finish(grace_s=STOP_TREE_GRACE_S)
            except BrowserTerminationError:
                _mark_exit_unconfirmed(name, entry,
                                       EXIT_UNCONFIRMED_MESSAGE)
                return
            _finalize_stop(name, entry)
            return
        # Owner thread wedged (e.g. Playwright close() hung after
        # the driver was killed externally — proven in experiment):
        # if the pinned browser tree is dead, exit IS proven. The
        # wedged daemon thread must not strand the entry/lock
        # forever (delete refused, relaunch refused). Finalize;
        # the owner returning later is a no-op (entry identity +
        # status checks everywhere it could act).
        tree = entry.get("process_tree") or tree
        if tree is not None and not tree.uncertain and tree.is_dead():
            print("[STOP] profile '%s': owner thread wedged but "
                  "browser tree proven dead; finalizing stopped "
                  "and releasing lock" % name, flush=True)
            with _running_lock:
                entry["exit_verified"] = True
                if not entry.get("error"):
                    entry["error"] = (
                        "stopped (browser proven dead; owner "
                        "thread wedged in close)")
            _finalize_stop(name, entry)
            return
        # Stop during launch, before any browser exists: owner
        # wedged in a pre-browser phase (binary/GeoIP download,
        # slot queue) with no launched handle and no pinned tree.
        # There is no browser to prove dead, so exit-unconfirmed
        # would strand the lock for the whole download (Dec 14
        # 2026: GeoIP AIO ~54MB at ~70KB/s). Finalize stopped and
        # release the lock; cancel is set, so if the owner ever
        # returns with a browser it is closed as late-arriving
        # (worker still_wanted check) and never leaked.
        # F1: ONLY a proven pre-browser phase (slot queue) may
        # finalize here. During engine.launch_profile / binary
        # download launched/tree are also None while a browser may
        # be opening — finalizing released the lock under it.
        if (entry.get("phase") == "queued"
                and entry.get("launched") is None and tree is None
                and entry.get("cancel") is not None
                and entry["cancel"].is_set()):
            print("[STOP] profile '%s': stop during launch before "
                  "browser start; owner wedged in launch phase, "
                  "finalizing stopped and releasing lock" % name,
                  flush=True)
            with _running_lock:
                entry["exit_verified"] = False
                entry["error"] = (
                    "launch cancelled before browser start "
                    "(stop during launch)")
            _finalize_stop(name, entry)
            return
        _mark_exit_unconfirmed(
            name, entry,
            EXIT_UNCONFIRMED_MESSAGE
            + " (owner thread still wedged; browser tree "
              "not proven dead)")
    except Exception as exc:
        # A confirmer crash must never leave the entry silently
        # stopping forever: surface it as exit-unconfirmed.
        _mark_exit_unconfirmed(name, entry,
                               "exit confirmation failed: %s" % exc)


def _begin_stop(name, entry, reason="manual"):
    """Transition a live entry to stopping + start the confirmer.

    Caller holds no lock; returns the entry's current status. The
    owner thread is told via its cmds queue (never closed cross-
    thread); starting/downloading entries are cancelled and their
    worker's cleanup is what the confirmer waits on.
    """
    with _running_lock:
        if entry.get("status") == "stopped":
            return "stopped"
        entry["status"] = "stopping"
        entry["stop_reason"] = reason
        entry.setdefault("stop_confirmed", threading.Event())
        cancel = entry.get("cancel")
        if cancel is not None:
            cancel.set()
        cmds = entry.get("cmds")
    if cmds is not None:
        try:
            cmds.put("stop")
        except Exception:
            pass
    threading.Thread(target=_confirm_stop, args=(name, entry),
                     daemon=True).start()
    return "stopping"


# Drive sessions whose browser exit could not be confirmed on close:
# name -> (OwnedProcessTree, ProfileLock). The lock stays held (and
# relaunch refused) until a retry Stop proves the tree dead.
_drive_exit_unconfirmed = {}
_drive_exit_lock = threading.Lock()


def _retry_drive_exit(name):
    """Retry exit confirmation for a drive-held profile.

    Returns True when there was an unconfirmed drive exit and it is
    now proven dead (lock released); False when none was pending or
    it is still unconfirmed.
    """
    with _drive_exit_lock:
        pending = _drive_exit_unconfirmed.get(name)
    if pending is None:
        return False
    tree, lock = pending
    from src.profiles.lifecycle import BrowserTerminationError
    try:
        if tree is not None and not tree.is_dead():
            tree.finish(grace_s=STOP_TREE_GRACE_S)
    except BrowserTerminationError:
        return False
    with _drive_exit_lock:
        _drive_exit_unconfirmed.pop(name, None)
    try:
        lock.release()
    except Exception:
        pass
    return True


def _relay_status_for(entry):
    """Relay observability snapshot for a _running entry (#6), or None."""
    launched = (entry or {}).get("launched")
    relay = getattr(launched, "_relay", None)
    if relay is None:
        return None
    try:
        return relay.status()
    except Exception:
        return None


def _launch_watchdog(name, entry):
    """Daemon-thread body: surface a launch stuck in "starting".

    Phase 3 / B10: the old watchdog flipped status to "failed" +
    allowed immediate relaunch while the worker was still launching
    on the profile dir (relaunch then died on the lock with a
    misleading message). Now the entry stays honestly "starting"
    (relaunch refused, Stop cancels) and the error says it timed
    out and is still starting. Dec 17: the watchdog no longer
    CANCELS the launch — a slow proxy launch (geo + DNS + tab
    restore) crossed 180s, the browser opened, then was closed
    as "late-arriving" by itself. Only the user's Stop cancels.
    Status leaves "starting" only when the worker actually exits.
    """
    if entry["done"].wait(LAUNCH_START_TIMEOUT):
        return
    with _running_lock:
        if _running.get(name) is not entry or entry["status"] != "starting":
            return
        error = ("launch taking over %ds — still starting; "
                 "Stop to cancel" % LAUNCH_START_TIMEOUT)
        entry["error"] = error
        entry["launch_timed_out"] = True
    print("[LAUNCH TIMEOUT] profile '%s': %s" % (name, error))


def _launch_worker(name, persona):
    """Daemon-thread body: launch the browser, then record the outcome.

    Stages: (1) make sure the browser binary exists (status
    "downloading"), (2) launch the browser (status "starting"). The
    stop endpoint can cancel at either stage via ``entry["cancel"]``
    and :func:`_launch_watchdog` cancels a stage-2 launch that overruns
    LAUNCH_START_TIMEOUT. Every exit path converges on the finish logic
    below: a browser that arrives after its launch was cancelled,
    timed out or superseded is closed immediately, never leaked, and
    only the entry this worker created is ever mutated.
    """
    with _running_lock:
        entry = _running.get(name)
    if entry is None:
        return
    cancel = entry["cancel"]
    entry.setdefault("owner_done", threading.Event())
    entry["phase"] = "downloading"
    # F10: engines record browser identities into this lock the
    # moment the browser exists.
    persona = dict(persona)
    if entry.get("profile_lock") is not None:
        persona["_profile_lock"] = entry["profile_lock"]
    try:
        engine = _engine_for(persona)
        # Auto-download the browser binary (and fpgen model) if missing.
        if not engine.binary_present():
            print("[DOWNLOAD] browser binary missing for '%s'; downloading..."
                  % name)
            if not engine.ensure_binary():
                raise RuntimeError(
                    "browser binary download failed; check your internet "
                    "connection and try again")
            print("[DOWNLOAD] browser binary ready for '%s'" % name)
            # Trust anchor for SHA-256 verification (#22): hash the
            # just-installed executable into the manifest.
            try:
                from src.security.binary_integrity import record_binary
                record_binary(getattr(engine, "name", None)
                              or persona.get("engine")
                              or "camoufox")
            except Exception as exc:
                logger.warning("binary record failed: %s", exc)
        # Stage boundary: bail out if the launch was cancelled (or this
        # entry was superseded by a newer launch) while downloading.
        with _running_lock:
            aborted = cancel.is_set() or _running.get(name) is not entry
            if not aborted:
                entry["status"] = "starting"
                entry["starting_since"] = time.time()
        if aborted:
            entry["done"].set()
            with _running_lock:
                if _running.get(name) is entry and entry["status"] \
                        in ("starting", "downloading"):
                    entry["status"] = "stopped"
                    entry["error"] = entry.get("error") or \
                        "launch cancelled before browser start"
            _release_lock_unless_stopping(name, entry)
            entry["owner_done"].set()
            return
        # SHA-256 verify the executable before launch (#22). A
        # mismatch fails loudly with the re-download remedy; an
        # unresolvable path does not brick the launch.
        try:
            from src.security.binary_integrity import verify_binary
            verdict = verify_binary(
                    getattr(engine, "name", None)
                    or persona.get("engine") or "camoufox")
        except Exception as exc:
            # D13: never silently treat a verify crash as ok.
            logger.warning("binary verify failed to run: %s", exc)
            verdict = {"ok": False, "status": "verify_error",
                       "error": str(exc)[:200]}
        if verdict.get("status") in ("mismatch", "verify_error"):
            raise RuntimeError(
                "browser executable failed SHA-256 verification "
                "(%s); re-download the browser "
                "(Browsers -> download) before launching"
                % verdict.get("status"))
        threading.Thread(target=_launch_watchdog, args=(name, entry),
                         daemon=True).start()
        # Launch throttle (#28/#17): queue when too many browsers are
        # already starting (bulk launch); cancel-aware.
        entry["phase"] = "queued"
        if not _acquire_launch_slot(cancel):
            # F5: watchdog/stop cancel while queued must not strand
            # the entry in "starting" with the lock released.
            entry["done"].set()
            with _running_lock:
                if _running.get(name) is entry and entry["status"] \
                        in ("starting", "downloading"):
                    entry["status"] = "stopped"
                    entry["error"] = entry.get("error") or \
                        "launch cancelled while queued"
            _release_lock_unless_stopping(name, entry)
            entry["owner_done"].set()
            return
        entry["phase"] = "launching"
        # Name the egress this launch will use (host:port only,
        # never credentials): a whoer PK-IP window must be
        # attributable to proxy-vs-direct from the log alone.
        _px = persona.get("proxy") or {}
        print("[LAUNCH] profile '%s': engine=%s proxy=%s"
              % (name, persona.get("engine") or "camoufox",
                 ("%s %s:%s" % (_px.get("type"), _px.get("host"),
                                _px.get("port"))) if _px.get("host")
                 else "DIRECT (no proxy on persona)"), flush=True)
        try:
            launched = engine.launch_profile(persona, headless=False)
        finally:
            _release_launch_slot()
    except Exception as exc:
        entry["done"].set()
        if not cancel.is_set():
            _record_launch_outcome(persona, ok=False)
        _release_lock_unless_stopping(name, entry)
        entry["owner_done"].set()
        with _running_lock:
            if (_running.get(name) is entry
                    and entry["status"] in ("starting", "downloading")):
                # Worker exited: launch really is over (incl. the
                # launch-watchdog timeout path, B10).
                entry["status"] = "stopped"
                entry["launched"] = None
                if not entry.get("launch_timed_out"):
                    entry["error"] = str(exc)[:500]
        print("[LAUNCH ERROR] profile '%s': %s" % (name, exc))
        logger.warning("launch failed for %s: %s", name, exc)
        _activity_log.record("system", "profile.launch_failed", name,
                             detail=str(exc)[:200])
        try:
            from src.api import on_profile_failed
            on_profile_failed(name, str(exc)[:500])
        except Exception:
            pass
        return
    entry["done"].set()
    with _running_lock:
        if _running.get(name) is not entry \
                or entry["status"] != "starting" or cancel.is_set():
            # The profile was stopped, timed out or superseded while the
            # browser was launching; do not leak a window the user
            # cannot see in the GUI.
            still_wanted = False
        else:
            still_wanted = True
            entry["status"] = "running"
            if entry.get("launch_timed_out"):
                entry["error"] = None  # slow launch arrived fine
            entry["launched"] = launched
            entry["identity_health"] = getattr(
                launched, "identity_health", None)
            _record_last_used(name)
            _record_launch_outcome(persona, ok=True)
            try:
                from src.api import on_profile_launched
                on_profile_launched(name)
            except Exception:
                pass
    if still_wanted:
        # Pin the owned tree (psutil walk + lock-file write) outside
        # _running_lock; the confirmer re-reads it after owner exit.
        _capture_process_tree(entry, launched, name=name)
    if not still_wanted:
        print("[LAUNCH] profile '%s': closing late-arriving browser "
              "(cancel=%s status=%s superseded=%s)"
              % (name, cancel.is_set(), entry.get("status"),
                 _running.get(name) is not entry), flush=True)
        # Capture the owned tree BEFORE close so the stop confirmer
        # can verify/terminate survivors if close() wedges.
        _capture_process_tree(entry, launched, name=name)
        try:
            launched.close()
        except Exception:
            pass
        with _running_lock:
            if _running.get(name) is entry and entry["status"] \
                    == "starting":
                # Timed-out/cancelled launch whose browser arrived
                # late and was closed above: now honestly stopped.
                entry["status"] = "stopped"
                entry["launched"] = None
                if not entry.get("error"):
                    entry["error"] = "launch cancelled"
        _release_lock_unless_stopping(name, entry)
        entry["owner_done"].set()
        return
    # This worker thread OWNS the Playwright session: it must stay
    # alive as the session owner (the src/drive.py pattern). The old
    # design spawned a watcher thread and exited — the watcher's probes
    # read locally cached values that only refresh when the OWNER
    # thread pumps the driver, so a real X-close was never seen, and
    # active probes from the watcher thread died on a greenlet
    # thread-affinity error that was silently classified transient.
    entry["phase"] = "running"
    try:
        _session_owner_loop(name, entry, launched)
    except Exception as exc:
        # F2: owner-loop exception must stop+close, never leave
        # entry "running" with the lock released under the browser.
        print("[WATCH] profile '%s': owner loop crashed: %s: %s; "
              "stopping browser" % (name, type(exc).__name__, exc),
              flush=True)
        with _running_lock:
            if _running.get(name) is entry:
                entry["error"] = ("owner loop error: %s" % exc)[:500]
        try:
            _begin_stop(name, entry, reason="owner_error")
        except Exception:
            pass
        try:
            from src.profiles.lifecycle import close_and_confirm
            close_and_confirm(launched, label="profile '%s'" % name)
        except Exception:
            pass
    finally:
        entry["owner_done"].set()
        _release_lock_unless_stopping(name, entry)


def _session_owner_loop(name, entry, launched):
    """Session-owner loop: run ON the launch worker thread until the
    browser dies, a stop command arrives, or the entry is detached.

    Each poll first waits on ``entry["cmds"]`` (a manual Stop enqueues
    "stop" and flips the entry to "stopping"; this loop only closes
    the browser — on THIS thread — and returns, and the stop
    confirmer marks "stopped" once exit is proven).
    On timeout it runs an ACTIVE probe on this owner thread:
    ``launched.browser.cookies()`` is a real driver round-trip that
    pumps the event loop so cached values (``browser.pages``) refresh.

    Window-closed signal = context/process gone: cookies() raising on
    two consecutive probes, or ``browser.pages`` empty for two
    consecutive probes. It NEVER keys on the launch page alone
    (Patchright always has 2 pages; closing only the launch page must
    not flip the status), and ``page.is_closed()`` is not used at all.

    Probe errors are logged (first error of the session, and the first
    occurrence of each distinct message) — no silent swallowing.
    """
    cmds = entry.get("cmds")
    empty_polls = 0
    probe_fail_polls = 0
    seen_errors = set()
    try:
        launched._owner_watchdog = True
    except Exception:
        pass
    from src.proxy.relay import RelayDeathWatchdog
    relay_watchdog = RelayDeathWatchdog()
    relay_suspect_logged = False
    relay_dead_logged = False

    def _log_probe_error(exc):
        message = "%s: %s" % (type(exc).__name__, exc)
        if message not in seen_errors:
            seen_errors.add(message)
            print("[WATCH] profile '%s': probe error: %s"
                  % (name, message), flush=True)

    def _close_on_owner_thread():
        try:
            launched.close()
        except Exception:
            pass

    while True:
        # --- wait for a command, or time out into a probe -----------
        if cmds is not None:
            try:
                cmd = cmds.get(timeout=WATCH_POLL_TIMEOUT_S)
            except queue.Empty:
                cmd = None
            if cmd == "stop":
                # Manual stop: bookkeeping already done by the stop
                # endpoint. Just close on this (owner) thread.
                print("[STOP] profile '%s': owner loop closing "
                      "browser (stop command, reason=%s)"
                      % (name, entry.get("stop_reason")), flush=True)
                _close_on_owner_thread()
                return
        else:
            time.sleep(WATCH_POLL_TIMEOUT_S)
        # --- detached / superseded / stopped without a command? ----
        with _running_lock:
            if _running.get(name) is not entry \
                    or entry.get("status") != "running":
                detached = True
                detached_status = entry.get("status")
            else:
                detached = False
                detached_status = None
        if detached:
            # Was silent: a status flip without a stop command
            # closed the browser with no log line (Dec 12).
            print("[WATCH] profile '%s': owner loop closing browser "
                  "(detached; entry status=%s stop_reason=%s)"
                  % (name, detached_status,
                     entry.get("stop_reason")), flush=True)
            _close_on_owner_thread()
            return
        # --- relay-death watchdog (fail-closed) ---------------------
        # If the local SOCKS relay died for good, the browser's proxy
        # path is gone. Chromium does not fall back to direct for a
        # configured SOCKS proxy (connections just fail), but we do
        # not rely on that: close the browser with a clear status
        # rather than leave a window that might browse direct and
        # leak the real IP (standing rule; Dec 12 2026 relay crash).
        relay = getattr(launched, "_relay", None)
        # Upstream-death surfacing (B3): monitor verdict -> entry ->
        # profile list proxy_status/error while status stays running.
        with _running_lock:
            if _running.get(name) is entry:
                entry["proxy_status"] = getattr(
                    launched, "proxy_status", None)
                entry["proxy_error"] = getattr(
                    launched, "proxy_error", None)
        relay_verdict = relay_watchdog.poll(relay)
        if relay_verdict == "suspect" and not relay_suspect_logged:
            relay_suspect_logged = True
            print("[RELAY] profile '%s': relay not alive %s; "
                  "confirming before fail-closed close"
                  % (name, relay.death_state()), flush=True)
        elif relay_verdict == "ok":
            relay_suspect_logged = False
            relay_dead_logged = False
        if relay_verdict == "dead" and not relay_dead_logged:
            # Dec 17: surface only, never auto-close. Proxy points
            # at the dead loopback relay = fail-closed browsing.
            relay_dead_logged = True
            with _running_lock:
                if _running.get(name) is entry:
                    entry["error"] = (
                        "proxy relay died; browsing blocked "
                        "(fail-closed), browser left open")
            print("[RELAY] profile '%s': relay confirmed dead %s "
                  "(fail-closed, browser left open)"
                  % (name, relay.death_state()), flush=True)
        # --- active probe on the owner thread -----------------------
        gone = False
        try:
            launched.browser.cookies()
            probe_fail_polls = 0
        except Exception as exc:
            _log_probe_error(exc)
            # One immediate re-probe: a single transient failure must
            # not flip the status; a persistent one means the
            # context/process is gone.
            time.sleep(WATCH_REPROBE_DELAY_S)
            try:
                launched.browser.cookies()
            except Exception as exc2:
                _log_probe_error(exc2)
                # Dec 20: one poll cycle of TargetClosedError must
                # not close a live browser; require consecutive
                # failing cycles before declaring it gone.
                probe_fail_polls += 1
                if probe_fail_polls >= 3:
                    gone = True
        if not gone and probe_fail_polls == 0:
            try:
                pages = launched.browser.pages
            except Exception as exc:
                _log_probe_error(exc)
                pages = None
            if pages:
                empty_polls = 0
            elif pages is not None:
                empty_polls += 1
                if empty_polls >= 2:
                    gone = True
        if gone:
            # Dec 20: never auto-close a browser whose recorded
            # process tree is still alive — cookies() can fail
            # while the window lives (driver stall); keep
            # watching instead of closing the user's browser.
            try:
                from src.profiles.locks import (
                    browser_processes_alive, read_lock)
                _info = read_lock(name)
                if _info and _info.get("browser_processes") \
                        and browser_processes_alive(_info):
                    print("[WATCH] profile '%s': probe failing "
                          "but browser processes alive; not "
                          "closing" % name, flush=True)
                    probe_fail_polls = 0
                    empty_polls = 0
                    gone = False
            except Exception:
                pass
        if not gone:
            continue
        # --- window-closed path -------------------------------------
        # Death detected by probe; still go through stopping ->
        # confirmer so survivors are verified/terminated and the
        # lock is released only once exit is proven (Lane F).
        with _running_lock:
            if _running.get(name) is not entry \
                    or entry.get("status") != "running":
                return
        print("[WATCH] profile '%s': browser window closed; "
              "confirming exit" % name, flush=True)
        _begin_stop(name, entry, reason="window_closed")
        _close_on_owner_thread()
        return


def _close_all_running(timeout_s=45.0):
    """Bounded parallel shutdown close of every surface (F20).

    GUI entries go through stopping -> confirmer; drive/sync close
    in parallel threads; warmup/RPA/health holders are named.
    Waits up to ``timeout_s`` total and reports survivors by name —
    the old version began stops and returned, so uvicorn exit
    killed daemon threads mid-close and orphaned browsers.
    """
    deadline = time.time() + timeout_s
    with _running_lock:
        items = [(n, e) for n, e in _running.items()
                 if e.get("status") in LIVE_STATUSES]
    for name, entry in items:
        _begin_stop(name, entry, reason="manual")
    closers = []
    try:
        from src.api.v1 import get_drive_registry
        registry = get_drive_registry()
        for drive_name in list(registry.names()):
            t = threading.Thread(
                target=lambda n=drive_name: registry.close(n),
                daemon=True, name="shutdown-drive-%s" % drive_name)
            t.start()
            closers.append((drive_name, t))
    except Exception:
        pass
    try:
        for session in _sync_manager.status().get("sessions", []):
            sid = session["session_id"]
            t = threading.Thread(
                target=lambda s=sid: _sync_manager.stop(s),
                daemon=True, name="shutdown-sync")
            t.start()
            closers.append((session.get("master") or sid, t))
    except Exception:
        pass
    # Warmup/RPA/health have no stop handle here; their locks carry
    # recorded browser identities (F10) so orphans stay visible and
    # locked on next start. Name them in the shutdown log.
    try:
        for name in sorted(_warmup_held_names()):
            print("[SHUTDOWN] warmup still running for '%s'; its "
                  "lock+browser identities protect the profile"
                  % name, flush=True)
    except Exception:
        pass
    for name, entry in items:
        confirmed = entry.get("stop_confirmed")
        if confirmed is not None:
            confirmed.wait(max(0.0, deadline - time.time()))
    for _name, t in closers:
        t.join(timeout=max(0.0, deadline - time.time()))
    survivors = []
    with _running_lock:
        survivors += [n for n, e in items
                      if e.get("status") in LIVE_STATUSES]
    survivors += [n for n, t in closers if t.is_alive()]
    if survivors:
        print("[SHUTDOWN] browsers not proven closed within %.0fs: "
              "%s — locks retained with browser identities; close "
              "their windows to free the profiles"
              % (timeout_s, ", ".join(sorted(set(survivors)))),
              flush=True)
    else:
        print("[SHUTDOWN] all browsers proven closed", flush=True)
    return survivors


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------
class ProfileCreate(BaseModel):
    """Body for POST /api/profiles.

    Phase 1 / E2: every New Profile control is declared here and
    applied by the handler; ``extra="forbid"`` makes any future
    undeclared field fail loudly (422) instead of being silently
    dropped by pydantic while the UI presents it as applied.
    """

    model_config = ConfigDict(extra="forbid")

    name: str
    os: str | None = None  # None = windows (or source os on copy)
    proxy_name: str | None = None
    custom_proxy: dict | None = None  # {type, host, port, username, password}
    client_tag: str | None = None
    engine: str | None = None  # "camoufox" (default) or "chromium"/"patchright"
    copy_from: str | None = None  # clone config from this profile (fresh identity)
    # Explicit-confirm ONLY: permanently purge a trashed profile
    # holding this exact name, then recreate it. Default False:
    # a plain create over a trashed name refuses with a clear
    # trash message and leaves trash untouched (Lane A).
    purge_trashed: bool = False
    copy_proxy: bool = False  # explicit opt-in: clone shares source proxy
    tags: list | None = None  # multi-tags (#17), separate from client_tag
    # New Profile page fields (were sent but undeclared -> dropped):
    user_agent: str | None = None
    group_name: str | None = None
    remark: str | None = None  # remark column, NOT the client_tag
    startup_urls: list | None = None
    cookie_json: str | None = None
    platform_acct: str | None = None
    # Fingerprint/advanced controls on the page:
    webrtc_mode: str | None = None
    timezone_mode: str | None = None
    language_mode: str | None = None
    noise_canvas: bool | None = None
    noise_webgl: bool | None = None
    noise_audio: bool | None = None
    noise_mediadevice: bool | None = None
    noise_clientrects: bool | None = None
    noise_speech: bool | None = None
    ext_mode: str | None = None
    random_fingerprint: bool | None = None
    # Full AdsPower fingerprint set on the create page (mirrors edit):
    timezone: str | None = None
    locale: str | None = None
    location_mode: str | None = None
    location_perm: str | None = None
    display_lang_mode: str | None = None
    screen_mode: str | None = None
    screen_width: int | None = None
    screen_height: int | None = None
    fonts_mode: str | None = None
    webgl_mode: str | None = None
    webgl_vendor: str | None = None
    webgl_renderer: str | None = None
    webgpu_mode: str | None = None
    platform: str | None = None
    hardware_concurrency: int | None = None
    device_memory: int | None = None
    # Advanced section + custom-mode value inputs:
    humanize: bool | None = None
    sync_mode: str | None = None
    bsettings_mode: str | None = None
    restore_tabs: bool | None = None
    hardware_acceleration: bool | None = None
    display_locale: str | None = None
    fonts: list | None = None
    dns_mode: str | None = None
    dns_doh_url: str | None = None
    latitude: float | None = None
    longitude: float | None = None


class ProfileUpdate(BaseModel):
    """Body for PUT /api/profiles/{name}. All fields optional.

    Phase 5 / E3: fields PRESENT in the JSON with null/"" clear the
    stored value (model_fields_set distinguishes absent from
    explicit null — clearing used to be impossible). ``name``
    renames the profile (row + tags + TOTP + session dir).
    Unknown fields are refused (422), never silently dropped.
    """

    model_config = ConfigDict(extra="forbid")

    name: str | None = None
    humanize: bool | None = None
    client_tag: str | None = None
    tags: list | None = None  # replace multi-tag set (#17)
    os: str | None = None
    engine: str | None = None
    proxy_name: str | None = None  # set to "" to detach proxy
    group_name: str | None = None  # set to "" or null to ungroup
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
    regenerate_fingerprint: bool = False
    platform_acct: str | None = None
    startup_urls: list | None = None
    custom_proxy: dict | None = None  # {type, host, port, username, password, save_name}
    remark: str | None = None
    cookie_json: str | None = None
    # Advanced tab
    ext_mode: str | None = None
    sync_mode: str | None = None
    bsettings_mode: str | None = None
    random_fingerprint: bool | None = None
    # Fingerprint modes (AdsPower-style)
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
    restore_tabs: bool | None = None
    hardware_acceleration: bool | None = None
    dns_mode: str | None = None
    dns_doh_url: str | None = None
    display_locale: str | None = None
    fonts: list | None = None
    latitude: float | None = None
    longitude: float | None = None


class SyncStart(BaseModel):
    """Body for POST /api/sync/start."""
    model_config = ConfigDict(extra="forbid")


    master: str
    followers: list[str] = []
    headless: bool = True
    typing: bool = True


class CookieExportRequest(BaseModel):
    """Body for POST /api/cookies/export."""
    model_config = ConfigDict(extra="forbid")


    profile: str
    fmt: str = "cookie-editor"  # cookie-editor | netscape | playwright


class SyncStop(BaseModel):
    """Body for POST /api/sync/stop."""
    model_config = ConfigDict(extra="forbid")


    session_id: str


class SyncTyping(BaseModel):
    """Body for POST /api/sync/typing."""
    model_config = ConfigDict(extra="forbid")


    session_id: str
    enabled: bool


class WarmupRun(BaseModel):
    """Body for POST /api/warmup/run."""
    model_config = ConfigDict(extra="forbid")


    profile_name: str
    scenario: str = "youtube"  # alias (youtube/ecommerce/crypto/finance) or id
    headless: bool = True  # disclosed in UI (E14: was hardcoded)
    seed_history: bool = True  # backdated-history seeding, disclosed


class LoginBody(BaseModel):
    """Body for POST /api/login."""
    model_config = ConfigDict(extra="forbid")


    username: str = Field(max_length=128)
    password: str = Field(max_length=1024)


class UserCreateBody(BaseModel):
    """Body for POST /api/users (admin only)."""
    model_config = ConfigDict(extra="forbid")


    username: str = Field(max_length=64)
    password: str = Field(max_length=1024)
    role: str = "member"


class UserRoleBody(BaseModel):
    """Body for POST /api/users/{username}/role (admin only)."""
    model_config = ConfigDict(extra="forbid")


    role: str


# Warm-up run state: key (profile_name, scenario) -> {"status": "running"|"done"|"error", "result": dict|None, "error": str|None}
_warmup_runs = {}
_warmup_lock = threading.Lock()


# F9: sync profile locks by session, released by a reaper when the
# session ends naturally (master X-close / capture fail), not only
# by an explicit sync_stop that may 404 after pruning.
_sync_profile_locks = {}
_sync_locks_lock = threading.Lock()


def _release_sync_locks(session_id):
    with _sync_locks_lock:
        locks = _sync_profile_locks.pop(session_id, [])
    for lock in locks:
        try:
            lock.release()
        except Exception:
            pass
    return len(locks)


def _sync_lock_reaper(session_id):
    """Wait for the session to die, then release its locks (F9).

    If recorded browsers survive the session thread (exit
    unconfirmed), keep checking until they are proven dead —
    never release under a live browser, never strand forever.
    """
    while True:
        time.sleep(1.0)
        try:
            status = _sync_manager.status(session_id)
            alive = bool(status.get("alive"))
        except Exception:
            alive = False  # pruned/gone
        if alive:
            continue
        with _sync_locks_lock:
            locks = list(_sync_profile_locks.get(session_id, []))
        if not locks:
            return
        try:
            from src.profiles.locks import (
                browser_processes_alive, read_lock)
            survivors = [lock.profile_name for lock in locks
                         if browser_processes_alive(
                             read_lock(lock.profile_name) or {})]
        except Exception:
            survivors = []
        if survivors:
            print("[SYNC] session %s ended but browser(s) %s still "
                  "alive; locks retained until proven dead"
                  % (session_id, survivors), flush=True)
            time.sleep(4.0)
            continue
        _release_sync_locks(session_id)
        print("[SYNC] session %s locks released (session ended)"
              % session_id, flush=True)
        return


def _warmup_worker(profile_name, scenario, profile_lock=None,
                   headless=True, seed_history=True):
    """Background thread: run a warm-up scenario, never raises out of run()."""
    try:
        from src.warmup import WarmupRunner

        result = WarmupRunner().run(
            profile_name, scenario=scenario, headless=headless,
            seed_history=seed_history, profile_lock=profile_lock)
    except Exception as exc:  # WarmupRunner.run never raises; this is belt-and-suspenders
        result = {"success": False, "errors": ["worker error: %s" % exc]}
    with _warmup_lock:
        _warmup_runs[(profile_name, scenario)] = {
            "status": "done" if result.get("success") else "error",
            "result": result,
        }
    _activity_log.record(
        "dashboard",
        "warmup.done" if result.get("success") else "warmup.failed",
        profile_name,
        detail="%s steps %s/%s history_seeded=%s"
        % (scenario, result.get("steps_ok"),
           result.get("steps_executed"),
           result.get("history_seeded")))
    _record_last_used(profile_name)
    if profile_lock is not None:
        if result.get("exit_unconfirmed"):
            # F11: browser not proven dead — lock stays held; the
            # stranded-lock recovery frees it once the browser dies.
            print("[WARMUP] profile '%s': exit unconfirmed; lock "
                  "retained" % profile_name, flush=True)
        else:
            try:
                profile_lock.release()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------
def create_app() -> FastAPI:
    """Build and return the GUI backend FastAPI application."""
    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def lifespan(app):
        # The hosted MCP server (mounted at the end of create_app) needs
        # its streamable-HTTP session manager running for the app's
        # whole lifetime — a mounted sub-app's own lifespan never runs.
        # Dec 17: an MCP session-manager failure must NEVER take the
        # whole dashboard (and every browser) down with it.
        mcp_server = getattr(app.state, "mcp_server", None)
        yielded = False
        try:
            if mcp_server is not None:
                async with mcp_server.session_manager.run():
                    yielded = True
                    yield
            else:
                yielded = True
                yield
        except Exception as exc:
            print("[SHUTDOWN] MCP lifespan failed (%s: %s); "
                  "dashboard stays up without MCP"
                  % (type(exc).__name__, exc), flush=True)
            if not yielded:
                yield
        print("[SHUTDOWN] dashboard lifespan ending; closing "
              "browsers (Ctrl+C / console close / process signal)",
              flush=True)
        _close_all_running()

    # Phase 5 / E17: rotating file log in the data home
    # (<data home>/logs/antidetect.log) + console warnings.
    # Idempotent. Failure is loud in the console, never silent —
    # a missing logs folder must be explainable (Dec 12).
    try:
        from src.app_logging import setup_logging
        setup_logging()
    except Exception as exc:
        print("[LOG] WARNING: logging setup failed: %r" % (exc,),
              flush=True)
    app = FastAPI(title="Anti-Detect Browser GUI backend", lifespan=lifespan)

    # -- error handlers: every error is JSON {"error": "message"} ----------
    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request, exc):
        # Attribute client rejections in the log (detail only, never
        # the request body): a bare "POST /api/profiles 400" in the
        # console left create failures undiagnosable (Dec 14 2026).
        # Redact credential-shaped text (lane6): downstream
        # str(exc) details must not echo a submitted secret into
        # the response or the console log.
        from src.api.v1 import redact_error_text
        detail = redact_error_text(exc.detail)
        if exc.status_code in (400, 409, 422) \
                and request.method in ("POST", "PUT", "PATCH"):
            print("[REJECT] %s %s -> %d: %s"
                  % (request.method, request.url.path,
                     exc.status_code, detail[:300]),
                  flush=True)
        return JSONResponse(
            {"error": detail},
            status_code=exc.status_code,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request, exc):
        # Field/loc/msg only — never echo submitted input (a
        # password canary rode the old 422 body, D12).
        from src.api.v1 import safe_validation_text
        return JSONResponse(
            {"error": "invalid request: %s"
                      % safe_validation_text(exc)},
            status_code=422,
        )

    @app.exception_handler(Exception)
    async def generic_exception_handler(request, exc):
        # E17/D12: full traceback to the log file; the client gets a
        # generic message (exception text can carry paths/proxy URIs).
        logger.error("unhandled error on %s %s",
                     request.method, request.url.path,
                     exc_info=(type(exc), exc, exc.__traceback__))
        # ServerErrorMiddleware sends this outside the security-
        # headers middleware, so set the same headers here.
        return JSONResponse(
            {"error": "internal error — details in logs/antidetect.log "
                      "in the data folder"},
            status_code=500,
            headers={k.decode("latin-1"): v.decode("latin-1")
                     for k, v in _security_header_list(
                         getattr(request, "scope", None) or {})},
        )

    # -- auth: login page, session, RBAC --------------------------------
    # First-boot admin seeding happens here so a fresh install is never
    # left without a way in.
    _seed_admin_if_empty()
    # Cookie I/O running-profile guard (#2): refuse cookie launches on
    # GUI-running / drive-held / sync-held profiles.
    try:
        from src.cookies.manager import make_running_check, set_running_check
        from src.api.v1 import get_drive_registry
        set_running_check(make_running_check(
            gui_running=_running, gui_lock=_running_lock,
            drive_registry=get_drive_registry(),
            sync_manager=_sync_manager))
    except Exception as exc:
        print("[COOKIES] running-check registration failed: %s "
              "(cookie I/O still holds the profile lock)" % exc,
              flush=True)
    # Startup orphan sweep (#10): drop per-profile locks left by a
    # crashed previous dashboard (dead PID); live owners untouched.
    try:
        from src.profiles.locks import sweep_orphan_locks
        swept = sweep_orphan_locks()
        if swept:
            print("[LOCK] swept %d orphan profile lock(s): %s"
                  % (len(swept), ", ".join(swept)), flush=True)
    except Exception:
        pass
    # Orphan-browser visibility: a profile whose browser window is
    # still open from a previous dashboard must be named at startup
    # and shown running in the list (see _external_lock_info) —
    # never silently "stopped" while its window is on screen.
    try:
        for _persona in _profile_manager.list():
            if _external_lock_info(_persona.get("name")):
                print("[LOCK] profile '%s' is held by a browser "
                      "outside this dashboard (previous session?); "
                      "close its window to free it"
                      % _persona.get("name"), flush=True)
    except Exception:
        pass
    # Body cap: _BodyLimitMiddleware (module level) counts the
    # actual stream — chunked bodies included (lane6).
    # Credential DBs owner-only incl. WAL/SHM (lane1).
    for _db in (_paths.proxies_db(), _paths.users_db(),
                _paths.profiles_db()):
        for _suffix in ("", "-wal", "-shm"):
            try:
                os.chmod(_db + _suffix, 0o600)
            except OSError:
                pass
    # Added first = innermost: auth (added next, then the Bearer
    # bypass in mount_api) rejects before any body is read.
    app.add_middleware(_BodyLimitMiddleware)
    app.add_middleware(BaseHTTPMiddleware, dispatch=_auth_middleware)

    # Directory shared by the login page below and the static mount.
    static_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "static")

    @app.api_route("/health", methods=["GET", "HEAD"],
                   include_in_schema=False)
    def health_identity():
        """Identity probe for singleton checks (F7): run.bat / a
        second dashboard distinguish THIS app from any other
        process listening on 8765."""
        build = "unknown"
        try:
            root = os.path.dirname(os.path.dirname(
                os.path.dirname(os.path.abspath(__file__))))
            with open(os.path.join(root, "BUILD.txt"),
                      encoding="utf-8") as fh:
                build = fh.readline().strip()[:200]
        except OSError:
            pass
        return {"app": "antidetect-browser", "build": build,
                "pid": os.getpid()}

    @app.api_route("/", methods=["GET", "HEAD"],
                   include_in_schema=False)
    @app.api_route("/index.html", methods=["GET", "HEAD"],
                   include_in_schema=False)
    def index_page():
        """Dashboard shell, never cached, assets content-stamped
        so an update always loads the new app.js/style.css."""
        from fastapi.responses import HTMLResponse
        resp = HTMLResponse(_index_html())
        resp.headers["Cache-Control"] = (
            "no-store, no-cache, must-revalidate")
        return resp

    @app.api_route("/login", methods=["GET", "HEAD"],
                   include_in_schema=False)
    def login_page():
        """Standalone sign-in page (public, never cached)."""
        resp = FileResponse(os.path.join(static_dir, "login.html"))
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.post("/api/login")
    def login(request: Request, body: LoginBody):
        """Verify credentials and issue the ``ad_session`` cookie.

        Throttled per (IP, username): 5 failures -> 60s lockout
        (D7). Cookie is Secure when the request arrived over HTTPS
        (Tailscale), plain on loopback HTTP.
        """
        username = (body.username or "").strip()
        client_ip = request.client.host if request.client else "?"
        key = (client_ip, username.lower())
        # Per-username budget too: rotating source IPs (or spoofed
        # forwarding headers) must not reset the lockout (lane1).
        user_key = ("user", username.lower())
        wait = max(_login_throttled(key), _login_throttled(user_key))
        if wait:
            raise HTTPException(
                429, "too many failed logins; retry in %ds" % wait)
        role = _user_store.verify_login(username, body.password)
        if role is not None:
            try:
                username = _user_store.get_user(username)["username"]
            except KeyError:
                pass
        if role is None:
            _login_failed(key)
            _login_failed(user_key)
            _activity_log.record(username or "?", "user.login_failed",
                                 username or "?")
            raise HTTPException(401, "invalid username or password")
        _login_succeeded(key)
        _login_succeeded(user_key)
        token = create_session_token(
            username,
            session_version=_user_store.session_version(username))
        resp = JSONResponse({
            "username": username, "role": role,
            "must_change_password": os.path.exists(_admin_seed_file())
            and username == "admin"})
        # Scheme only: X-Forwarded-Proto is spoofable on direct
        # connections and a Secure cookie over http login-loops.
        secure = request.url.scheme == "https"
        resp.set_cookie(COOKIE_NAME, token,
                        max_age=int(SESSION_TTL_HOURS * 3600),
                        httponly=True, samesite="lax", path="/",
                        secure=secure)
        return resp

    @app.post("/api/logout")
    def logout(request: Request):
        """Clear + REVOKE the session token (D7: was cosmetic)."""
        from src.security.session import revoke_token
        revoke_token(request.cookies.get(COOKIE_NAME))
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(COOKIE_NAME, path="/")
        return resp

    class PasswordChangeBody(BaseModel):
        model_config = ConfigDict(extra="forbid")
        current_password: str = Field(max_length=1024)
        new_password: str = Field(max_length=1024)

    @app.post("/api/me/password")
    def change_password(request: Request, body: PasswordChangeBody):
        """Change own password; revokes every existing session.

        On success the caller gets a fresh cookie, other sessions
        die (session_version bump), and the .admin_seed marker
        file is deleted (D7: it used to persist forever).
        """
        username = request.state.user["username"]
        _key = ("pwchange", username.lower())
        _wait = _login_throttled(_key)
        if _wait:
            raise HTTPException(
                429, "too many failed attempts; retry in %ds" % _wait)
        try:
            ok = _user_store.change_password(
                username, body.current_password, body.new_password)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        if not ok:
            _login_failed(_key)
            raise HTTPException(401, "current password is wrong")
        _login_succeeded(_key)
        if username == "admin":
            try:
                os.unlink(_admin_seed_file())
            except OSError:
                pass
        token = create_session_token(
            username,
            session_version=_user_store.session_version(username))
        resp = JSONResponse({"ok": True,
                             "sessions_revoked": True})
        # Scheme only: X-Forwarded-Proto is spoofable on direct
        # connections and a Secure cookie over http login-loops.
        secure = request.url.scheme == "https"
        resp.set_cookie(COOKIE_NAME, token,
                        max_age=int(SESSION_TTL_HOURS * 3600),
                        httponly=True, samesite="lax", path="/",
                        secure=secure)
        _activity_log.record(username, "user.password_change", username)
        return resp

    @app.post("/api/me/revoke-sessions")
    def revoke_sessions(request: Request):
        """Logout everywhere (all sessions for this user)."""
        username = request.state.user["username"]
        _user_store.revoke_sessions(username)
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(COOKIE_NAME, path="/")
        return resp

    @app.get("/api/me")
    def me(request: Request):
        """Current session's user (used by the dashboard boot check).

        Also carries the running build commit so the sidebar footer can
        show which code this process is actually serving — the check
        that kills the "update hua lekin purana code chal raha hai"
        confusion after an update/restart mix-up.
        """
        user = request.state.user
        return {"username": user["username"], "role": user["role"],
                "build": get_build_commit(),
                # The dashboard boot check needs this too (it was
                # login-response-only): without it a legacy install
                # carrying the .admin_seed marker hit the middleware
                # block with no change-password path in the UI.
                "must_change_password":
                    user["username"] == "admin"
                    and os.path.exists(_admin_seed_file())}

    # -- user management (admin only; enforced by the auth middleware) ----
    @app.get("/api/users")
    def list_users():
        """List users (no password hashes)."""
        return {"users": _user_store.list_users()}

    @app.post("/api/users", status_code=201)
    def create_user_endpoint(body: UserCreateBody):
        """Create a user."""
        if body.role not in ROLES:
            raise HTTPException(400, "role must be one of %s"
                                % (list(ROLES),))
        if not body.password or len(body.password) < 8:
            raise HTTPException(
                400, "password must be at least 8 characters")
        try:
            user = _user_store.create_user(body.username, body.password,
                                           body.role)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        except KeyError as exc:
            raise HTTPException(409, str(exc))
        return {"user": user}

    @app.delete("/api/users/{username}")
    def delete_user_endpoint(username: str):
        """Delete a user; refuses to remove the last remaining admin."""
        outcome = _user_store.delete_user_guarded(username)
        if outcome == "missing":
            raise HTTPException(404, "no user '%s'" % username)
        if outcome == "last_admin":
            raise HTTPException(
                409, "cannot delete the last admin user")
        return {"deleted": True}

    @app.post("/api/users/{username}/role")
    def set_user_role_endpoint(username: str, body: UserRoleBody):
        """Change a user's role."""
        if body.role not in ROLES:
            raise HTTPException(400, "role must be one of %s"
                                % (list(ROLES),))
        outcome = _user_store.set_role_guarded(username, body.role)
        if outcome == "missing":
            raise HTTPException(404, "no user '%s'" % username)
        if outcome == "last_admin":
            raise HTTPException(
                409, "cannot demote the last admin user")
        return {"user": _user_store.get_user(username)}

    # -- activity log -----------------------------------------------------
    @app.get("/api/activity")
    def list_activity(request: Request, limit: int = 100):
        """Recent activity log entries, newest first."""
        limit = max(1, min(limit, 500))
        return {"activity": _activity_log.list(limit=limit)}

    @app.delete("/api/activity")
    def clear_activity(request: Request):
        """Clear the activity log (admin only)."""
        user = request.state.user
        role = user.get("role") if isinstance(user, dict) else getattr(user, "role", "")
        if role != "admin":
            raise HTTPException(403, "admin only")
        _activity_log.clear()
        return {"cleared": True}

    # -- profiles ---------------------------------------------------------
    @app.get("/api/profiles")
    def list_profiles(page: int = 1, page_size: int = 100, search: str = "",
                      group: str = "", tag: str = "",
                      multi_tag: str = ""):
        """List profiles with pagination and search (for 1000+ profiles).

        ``tag`` filters by client_tag; the magic value ``__untagged__``
        selects profiles with no tag. The response always carries
        ``tag_counts`` — {client_tag: count} across ALL profiles, with
        ``__untagged__`` for tagless ones — so the sidebar can render
        truthful tag counts without loading every page.
        """
        all_profiles = _profile_manager.list()
        _unfiltered = all_profiles
        # Tag counts across ALL profiles (before any filtering).
        tag_counts = {}
        for p in all_profiles:
            key = p.get("client_tag") or "__untagged__"
            tag_counts[key] = tag_counts.get(key, 0) + 1
        # Filter by search term (name, tag, remark, group, multi-tags
        # — the placeholder promises "profiles, tags…", E6).
        if search:
            search_lower = search.lower()
            def _matches(p):
                hay = " ".join([
                    p.get("name", ""), p.get("client_tag") or "",
                    p.get("remark") or "", p.get("group_name") or "",
                    " ".join(p.get("tags") or [])]).lower()
                return search_lower in hay
            all_profiles = [p for p in all_profiles if _matches(p)]
        # Filter by group ("__ungrouped__" = no group, Phase 1/E1:
        # the client used to map it to "" and get page 1 of ALL
        # profiles, so grouped profiles showed under Ungrouped and
        # ungrouped ones past page 1 were unreachable).
        if group == "__ungrouped__":
            all_profiles = [p for p in all_profiles
                            if not p.get("group_name")]
        elif group:
            all_profiles = [p for p in all_profiles
                            if p.get("group_name") == group]
        # Filter by multi-tag (#17).
        if multi_tag:
            all_profiles = [p for p in all_profiles
                            if multi_tag in (p.get("tags") or [])]
        # Filter by client tag.
        if tag:
            if tag == "__untagged__":
                all_profiles = [p for p in all_profiles
                                if not p.get("client_tag")]
            else:
                all_profiles = [p for p in all_profiles
                                if p.get("client_tag") == tag]
        total = len(all_profiles)
        # Fleet aggregates across ALL profiles (E6: the stats bar
        # used to count running on the current page only, and
        # "Profiles" silently meant the filtered total).
        _all_now = _unfiltered
        _live = _live_status_map(
            names=[p.get("name") for p in _all_now])
        aggregates = {
            "profiles_total": len(_all_now),
            "running_total": sum(
                1 for p in _all_now
                if _live.get(p.get("name"), {}).get("status")
                == "running"),
            "proxies_total": len(_proxy_manager.list()),
        }
        # Paginate.
        page = max(1, page)
        page_size = max(1, min(page_size, 500))
        start = (page - 1) * page_size
        end = start + page_size
        profiles = all_profiles[start:end]
        _totp = _totp_names()
        return {
            "profiles": [_profile_view(p, _totp) for p in profiles],
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": (total + page_size - 1) // page_size,
            "tag_counts": tag_counts,
            "multi_tag_counts": {
                row["tag"]: row["profile_count"]
                for row in _profile_manager.list_all_tags()},
            "aggregates": aggregates,
        }

    @app.get("/api/profile-picker")
    def profiles_picker(search: str = "", limit: int = 2000):
        """All profiles for pickers (sync/RPA/warmup), not page-local.

        E9/E11: pickers used to be built from the current table page
        + filter, so at ~1,000 profiles only <=100 were selectable
        and an active filter silently shrank the pool. Returns
        name/engine/status/held_by for every profile (searchable,
        capped at ``limit`` with an honest ``truncated`` flag).
        """
        limit = max(1, min(int(limit or 2000), 5000))
        rows = _profile_manager.list()
        if search:
            needle = search.lower()
            rows = [p for p in rows
                    if needle in (p.get("name") or "").lower()]
        total = len(rows)
        out = []
        _totp = _totp_names()
        for persona in rows[:limit]:
            view = _profile_view(persona, _totp)
            out.append({
                "name": view["name"], "engine": view["engine"],
                "status": view["status"], "held_by": view["held_by"],
                "group_name": view["group_name"],
                "client_tag": view["client_tag"],
            })
        return {"profiles": out, "total": total,
                "truncated": total > len(out)}

    @app.post("/api/profiles", status_code=201)
    def create_profile(request: Request, body: ProfileCreate):
        """Create a new profile; optional proxy attached by name."""
        # No silent strip: trailing-space/dot names are rejected by
        # the shared validator (Phase 1 / C2), not quietly renamed.
        name = body.name or ""
        try:
            _paths.validate_profile_name(name)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        if body.os is not None and body.os not in _VALID_OS:
            raise HTTPException(
                400, "os must be one of %s" % (list(_VALID_OS),))
        # Check for existing profile. get() returns trashed ones
        # too. Lane A: a trashed name is NOT silently cleared by
        # a plain create any more — refuse with a clear message
        # the UI shows verbatim; purge+recreate happens only on
        # explicit purge_trashed=true (the UI's confirm dialog),
        # and only for admin (trash purge is admin-only; a member
        # must not bypass that through create).
        if body.purge_trashed and _request_role(request) not in (
                "admin", ""):
            raise HTTPException(
                403, "administrators only: purge_trashed")
        try:
            existing = _profile_manager.get(name)
        except KeyError:
            existing = None
        if existing is not None:
            if existing.get("deleted_at") is None:
                raise HTTPException(
                    409, "profile '%s' already exists" % name)
            if not body.purge_trashed or body.copy_from:
                # Clone-over-trash refuses even with purge_trashed
                # (clone.py L6-05: a later clone failure would
                # leave nothing); purge via Trash first there.
                raise HTTPException(
                    409,
                    "profile '%s' is in trash; restore it, or "
                    "permanently delete it before recreating the "
                    "name" % name)
        proxy = None
        if body.proxy_name:
            try:
                proxy = _proxy_manager.get(body.proxy_name)
            except KeyError:
                raise HTTPException(
                    400, "unknown proxy_name '%s'" % body.proxy_name)
        # Phase 1 / E2: apply (never silently drop) the declared
        # New Profile fields. Validate everything up front so a bad
        # group/proxy/startup value fails before anything is created.
        _pending_save = None
        if body.proxy_name and body.custom_proxy:
            raise HTTPException(
                400, "give either proxy_name or custom_proxy, not both")
        if body.custom_proxy:
            cp = body.custom_proxy
            ptype = (cp.get("type") or "").strip().lower()
            host = (cp.get("host") or "").strip()
            try:
                port = int(cp.get("port", 0))
            except (ValueError, TypeError):
                port = 0
            if ptype not in ("http", "https", "socks5", "socks4") \
                    or not host or not (1 <= port <= 65535):
                raise HTTPException(
                    400, "custom proxy needs a valid type, host and port")
            proxy = {"type": ptype, "host": host, "port": port,
                     "username": cp.get("username") or None,
                     "password": cp.get("password") or None,
                     "ip_checker": cp.get("ip_checker") or None,
                     "change_ip_url": cp.get("change_ip_url") or None}
            _pending_save = (cp.get("save_name") or "").strip() or None
            if _pending_save:
                try:
                    _ex = _proxy_manager.get(_pending_save)
                except KeyError:
                    _ex = None
                if _ex is not None and (
                        _ex.get("host") != host
                        or int(_ex.get("port") or 0) != port
                        or (_ex.get("type") or "http") != ptype):
                    raise HTTPException(
                        409, "proxy name '%s' already exists with "
                        "a different endpoint" % _pending_save)
                proxy["name"] = _pending_save
            from src.proxy.relay import validate_proxy_credentials
            try:
                validate_proxy_credentials(proxy)
            except ValueError as exc:
                raise HTTPException(400, str(exc))
        group_name = (body.group_name or "").strip() or None
        if group_name is not None and group_name not in [
                g["name"] for g in _profile_manager.list_groups()]:
            raise HTTPException(400, "group '%s' not found" % group_name)
        startup_urls = body.startup_urls
        if startup_urls is not None and (
                not isinstance(startup_urls, list)
                or not all(isinstance(u, str) for u in startup_urls)):
            raise HTTPException(
                400, "startup_urls must be a list of URL strings")
        _validate_dns_fields(body.dns_mode, body.dns_doh_url)
        # Flat persona overrides declared on the create contract.
        create_overrides = {}
        for _key in ("user_agent", "webrtc_mode", "timezone_mode",
                     "language_mode", "noise_canvas", "noise_webgl",
                     "noise_audio", "noise_mediadevice",
                     "noise_clientrects", "noise_speech", "ext_mode",
                     "random_fingerprint", "timezone", "locale",
                     "location_mode", "location_perm",
                     "display_lang_mode", "screen_mode", "fonts_mode",
                     "webgl_mode", "webgl_vendor", "webgl_renderer",
                     "webgpu_mode", "platform", "hardware_concurrency",
                     "device_memory", "humanize", "sync_mode",
                     "bsettings_mode", "restore_tabs",
                     "hardware_acceleration", "display_locale",
                     "fonts", "dns_mode", "dns_doh_url"):
            _val = getattr(body, _key)
            if _val is not None:
                create_overrides[_key] = _val
        if body.latitude is not None and body.longitude is not None:
            if not (-90 <= body.latitude <= 90
                    and -180 <= body.longitude <= 180):
                raise HTTPException(
                    400, "latitude/longitude out of range")
            create_overrides["geolocation"] = {
                "latitude": body.latitude,
                "longitude": body.longitude}
        if body.screen_width and body.screen_height:
            create_overrides["screen"] = {
                "width": body.screen_width, "height": body.screen_height}
            create_overrides["viewport"] = {
                "width": body.screen_width,
                "height": max(400, body.screen_height - 80)}
        # Column-backed fields, applied after creation.
        create_columns = {}
        if group_name is not None:
            create_columns["group_name"] = group_name
        if body.remark is not None:
            create_columns["remark"] = body.remark
        if body.platform_acct is not None:
            create_columns["platform_acct"] = body.platform_acct
        if startup_urls:
            create_columns["startup_urls"] = _check_startup_urls(
                startup_urls, _request_role(request))
        if body.cookie_json:
            if _request_role(request) not in ("admin", ""):
                raise HTTPException(
                    403, "administrators only: cookie_json")
            create_columns["cookie_json"] = body.cookie_json
        try:
            from src.engines import normalize_engine_name
            engine = normalize_engine_name(body.engine or "camoufox")
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        # Copy mode: clone the source profile's FLAT persona faithfully
        # (Phase 4, audit §C item 5). Personas carry no nested
        # "fingerprint"/"platform"/"tags"/"group" keys — the fingerprint
        # fields and the proxy live at the top level, the group is the
        # ``group_name`` column and the platform account is
        # ``platform_acct``. The old code read the nested shape, silently
        # cloned nothing, and passed a dict positionally into
        # ``update(name, **fields)`` -> TypeError -> 500 AFTER creation
        # whenever the source had a remark.
        src_prof = None
        clone_notes = None
        if body.copy_from:
            try:
                src_prof = _profile_manager.get(body.copy_from)
            except KeyError:
                raise HTTPException(404, "source profile '%s' not found" % body.copy_from)
            if src_prof.get("deleted_at") is not None:
                raise HTTPException(
                    409, "source profile '%s' is in trash" % body.copy_from)
        _saved_proxy_new = False
        if _pending_save:
            try:
                _proxy_manager.get(_pending_save)
            except KeyError:
                _proxy_manager.add(
                    _pending_save, proxy["host"], proxy["port"],
                    ptype=proxy["type"],
                    username=proxy.get("username"),
                    password=proxy.get("password"))
                _saved_proxy_new = True
        try:
            if src_prof is not None:
                # C7 unified clone: fresh identity, no session, proxy
                # only on explicit opt-in (proxy_name/custom_proxy,
                # or copy_proxy=true to share the source's).
                clone_proxy = proxy
                if clone_proxy is None and body.copy_proxy:
                    clone_proxy = _persona_proxy(src_prof)
                from src.profiles.clone import clone_profile
                persona, clone_notes = clone_profile(
                    _profile_manager, body.copy_from, name,
                    proxy=clone_proxy,
                    os_name=body.os,
                    engine=(engine if body.engine is not None else None),
                    tags=body.tags, client_tag=body.client_tag,
                    extra_overrides=create_overrides)
                if create_columns:
                    _apply_persona_columns(
                        name, create_columns, include_cookies=True)
                    persona = _profile_manager.get(name)
            else:
                persona = _profile_manager.create(
                    name, os=body.os or "windows", proxy=proxy,
                    client_tag=body.client_tag, engine=engine,
                    tags=body.tags,
                    _purge_trashed=bool(body.purge_trashed),
                    **create_overrides, **create_columns)
        except ValueError as exc:
            if _saved_proxy_new:
                try:
                    _proxy_manager.delete(_pending_save)
                except Exception:
                    pass
            # Race-safe: re-check existence to distinguish a duplicate
            # (409) from a bad argument (400). A trashed name keeps
            # its clear trash message (never masked as a plain
            # "already exists"); other ValueErrors keep their text.
            try:
                _now = _profile_manager.get(name)
            except KeyError:
                raise HTTPException(400, str(exc))
            if _now.get("deleted_at") is not None:
                raise HTTPException(409, str(exc))
            if "already exists" in str(exc) or "collides" in str(exc):
                raise HTTPException(409, str(exc))
            raise HTTPException(400, str(exc))
        _activity_log.record(_actor(request), "profile.create", name)
        _pin_proxy_for_profile(persona["name"], persona.get("proxy"))
        _pin_proxy_for_profile(name, persona.get("proxy"))
        out = {"profile": _profile_view(persona)}
        if clone_notes:
            out["clone"] = clone_notes
        return out

    @app.get("/api/profiles/storage-diagnostic")
    def profiles_storage_diagnostic():
        """Read-only DB<->disk reconciliation (Lane F): orphan profile
        dirs (on disk, no DB profile) + missing dirs (DB profile, no
        dir). Deletes nothing."""
        from src.profiles.diagnostic import storage_diagnostic
        active = [p["name"] for p in _profile_manager.list()]
        # Trashed profiles keep their dirs legitimately: not orphans.
        all_names = [p["name"] for p in
                     _profile_manager.list(include_deleted=True)]
        result = storage_diagnostic(all_names)
        result["missing_dirs"] = [n for n in result["missing_dirs"]
                                  if n in active]
        result["profiles_total"] = len(active)
        return result


    @app.get("/api/profiles/{name}")
    def get_profile(name: str, request: Request = None):
        """Return one profile's detail (edit dialog).

        Roles that can edit (admin/member) get the FULL detail — the
        Edit dialog legitimately pre-fills the current proxy, password
        included. The read-only ``viewer`` role gets the shaped view:
        the proxy is whitelist-shaped (no password) and ``cookie_json``
        is omitted entirely (Phase 3 credential-leak fix).
        """
        # D4: only admin reads stored secrets; member detail is
        # shaped exactly like viewer's (edit-without-secrets).
        viewer = _request_role(request) != "admin"
        persona = _require_live_profile(name)
        with _running_lock:
            entry = _running.get(name)
            status = entry["status"] if entry is not None else "stopped"
        view = _profile_view(persona)
        view["status"] = status
        # Full fingerprint fields for the edit dialog (AdsPower-style).
        screen = persona.get("screen") or {}
        viewport = persona.get("viewport") or {}
        view["fingerprint"] = {
            "os": persona.get("os"),
            "platform": persona.get("platform"),
            "user_agent": persona.get("user_agent"),
            "timezone": persona.get("timezone"),
            "locale": persona.get("locale"),
            "screen_width": screen.get("width"),
            "screen_height": screen.get("height"),
            "viewport_width": viewport.get("width"),
            "viewport_height": viewport.get("height"),
            "webgl_vendor": persona.get("webgl_vendor"),
            "webgl_renderer": persona.get("webgl_renderer"),
            "hardware_concurrency": persona.get("hardware_concurrency"),
            "device_memory": persona.get("device_memory"),
            "color_depth": persona.get("color_depth"),
            "touch_points": persona.get("touch_points"),
            "fonts": persona.get("fonts"),
            "canvas_seed": persona.get("canvas_seed"),
            "humanize": persona.get("humanize"),
            "geolocation": persona.get("geolocation"),
            "proxy": persona.get("proxy"),
            # Fingerprint modes (AdsPower-style)
            "webrtc_mode": persona.get("webrtc_mode"),
            "timezone_mode": persona.get("timezone_mode"),
            "location_mode": persona.get("location_mode"),
            "location_perm": persona.get("location_perm"),
            "language_mode": persona.get("language_mode"),
            "display_lang_mode": persona.get("display_lang_mode"),
            "screen_mode": persona.get("screen_mode"),
            "fonts_mode": persona.get("fonts_mode"),
            "webgl_mode": persona.get("webgl_mode"),
            "webgpu_mode": persona.get("webgpu_mode"),
            "noise_canvas": persona.get("noise_canvas"),
            "noise_webgl": persona.get("noise_webgl"),
            "noise_audio": persona.get("noise_audio"),
            "noise_mediadevice": persona.get("noise_mediadevice"),
            "noise_clientrects": persona.get("noise_clientrects"),
            "noise_speech": persona.get("noise_speech"),
            "ext_mode": persona.get("ext_mode"),
            "sync_mode": persona.get("sync_mode"),
            "bsettings_mode": persona.get("bsettings_mode"),
            "random_fingerprint": persona.get("random_fingerprint"),
            "restore_tabs": persona.get("restore_tabs"),
            "hardware_acceleration": persona.get(
                "hardware_acceleration"),
            "display_locale": persona.get("display_locale"),
            "dns_mode": persona.get("dns_mode"),
            "dns_doh_url": persona.get("dns_doh_url"),
        }
        # Platform tab fields (top-level columns).
        view["tags"] = persona.get("tags") or []
        # Honest scope labels for stored mode fields (#28).
        view["mode_field_scopes"] = dict(MODE_FIELD_SCOPES)
        # Pinned Camoufox identity display (#1, Phase 2 / A6):
        # dashboard shows the identity the browser actually keeps.
        # Engine-gated: a patchright profile with a stale pin from a
        # camoufox era must not display pin values it does not
        # present. GPU/viewport/fonts/RAM rows come from the pin
        # (or are labelled pin-derived), never persona fiction.
        engine_name = (persona.get("engine") or "camoufox").lower()
        view["identity_notes"] = []
        if engine_name == "camoufox":
            try:
                from src.fingerprints.pinned import pinned_display_fields
                _pin = pinned_display_fields(_paths.profile_dir(name))
                if _pin:
                    view["pinned_identity"] = _pin
                    for _k in ("user_agent", "platform",
                               "hardware_concurrency", "color_depth",
                               "touch_points", "webgl_vendor",
                               "webgl_renderer"):
                        if _pin.get(_k) is not None:
                            view["fingerprint"][_k] = _pin[_k]
                    if _pin.get("screen"):
                        view["fingerprint"]["screen_width"] = \
                            _pin["screen"].get("width")
                        view["fingerprint"]["screen_height"] = \
                            _pin["screen"].get("height")
                    if _pin.get("viewport"):
                        view["fingerprint"]["viewport_width"] = \
                            _pin["viewport"].get("width")
                        view["fingerprint"]["viewport_height"] = \
                            _pin["viewport"].get("height")
                    # Pin-derived / absent on Firefox: null here is
                    # rendered as a label, not a persona value.
                    view["fingerprint"]["device_memory"] = None
                    view["fingerprint"]["fonts"] = None
                    view["fingerprint"]["canvas_seed"] = None
                    view["identity_notes"].append(
                        "Camoufox: UA/platform/screen/GPU/cores are "
                        "the pinned identity the browser presents; "
                        "fonts/voices/canvas derive from the pin; "
                        "Firefox has no deviceMemory (RAM row is "
                        "not presented). Editing pinned fields "
                        "changes the stored persona only — use "
                        "Regenerate to redraw the pin.")
                else:
                    view["identity_notes"].append(
                        "Camoufox: no pinned identity yet — one is "
                        "drawn from the persona screen/cores on "
                        "first launch and shown here afterwards.")
            except Exception as exc:
                view["identity_notes"].append(
                    "pinned identity unreadable: %s" % exc)
        else:
            view["identity_notes"].append(
                "Chromium: persona fields are presented by the "
                "identity injection; deviceMemory is capped at 8 "
                "and WebGL strings are presented in Chrome ANGLE "
                "format. Font-check answers use the persona font "
                "list; rendered glyphs are host fonts (cross-OS "
                "personas belong on Camoufox).")
        # Effective locale/timezone (mode pills resolved) so the
        # overview shows what will present, not stale stored values.
        try:
            from src.fingerprint.effective import (
                resolve_effective_persona)
            _eff = resolve_effective_persona(persona)
            view["effective"] = {
                "locale": _eff.get("locale"),
                "timezone": _eff.get("timezone"),
                "stored_locale": persona.get("locale"),
                "stored_timezone": persona.get("timezone"),
            }
        except Exception:
            view["effective"] = None
        # Installed browser version (E5: no hardcoded label).
        try:
            if engine_name == "patchright":
                from src.engines.patchright_engine import \
                    installed_chromium_version
                _ver = installed_chromium_version()
                view["browser_version"] = (
                    "Chromium [Chrome %s]" % _ver[0] if _ver
                    else "Chromium [version unknown]")
            else:
                from src.browser.launcher import \
                    installed_firefox_version
                _ver = installed_firefox_version()
                view["browser_version"] = (
                    "Firefox [Firefox %s]" % _ver[0] if _ver
                    else "Firefox [version unknown]")
        except Exception:
            view["browser_version"] = None
        # Validator warnings surfaced (A13: were log-only).
        try:
            from src.fingerprints.validator import gate_verdict
            _verdict = gate_verdict(persona)
            view["validator_warnings"] = [
                {"check": w["check"], "detail": w["detail"]}
                for w in _verdict["warnings"]]
            view["validator_hard_failures"] = [
                {"check": w["check"], "detail": w["detail"]}
                for w in _verdict["hard_failures"]]
        except Exception:
            view["validator_warnings"] = []
            view["validator_hard_failures"] = []
        with _running_lock:
            _entry = _running.get(name)
            view["identity_health"] = (
                _entry.get("identity_health")
                if _entry is not None else None)
        view["platform_acct"] = persona.get("platform_acct")
        view["startup_urls"] = persona.get("startup_urls", [])
        view["remark"] = persona.get("remark")
        if viewer:
            # Shaped view for the read-only role: no proxy password
            # anywhere (the fingerprint's proxy is whitelist-shaped)
            # and no stored-cookie payload at all.
            view["fingerprint"]["proxy"] = _sanitize_proxy(
                persona.get("proxy"))
            if view["fingerprint"]["proxy"] is not None:
                view["fingerprint"]["proxy"]["pw_set"] = bool(
                    (persona.get("proxy") or {}).get("password"))
            view["has_pending_cookies"] = bool(persona.get("cookie_json"))
        else:
            view["cookie_json"] = persona.get("cookie_json")
        return {"profile": view}

    def _update_profile_inner(name: str, body: ProfileUpdate,
                              request: Request = None):
        """Update a profile's fields. Refuses while busy (C10)."""
        _require_live_profile(name)
        # Member may not write stored secrets they cannot read back
        # (cookie_json); setting a NEW custom proxy is fine.
        if body.cookie_json is not None \
                and _request_role(request) not in ("admin", ""):
            raise HTTPException(
                403, "administrators only: cookie_json")
        fields: dict = {}
        _pending_save = None
        sent = body.model_fields_set
        if "client_tag" in sent:
            fields["client_tag"] = (body.client_tag or "").strip() or None
        if "humanize" in sent:
            fields["humanize"] = body.humanize
        if body.tags is not None:
            fields["tags"] = body.tags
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
        if "proxy_name" in sent and body.custom_proxy is None:
            if not body.proxy_name:
                fields["proxy"] = None
            else:
                try:
                    fields["proxy"] = _proxy_manager.get(body.proxy_name)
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
            else:
                if ptype not in ("http", "https", "socks5", "socks4"):
                    raise HTTPException(400, "bad proxy type '%s'" % ptype)
                proxy = {"type": ptype, "host": host, "port": port,
                         "username": cp.get("username") or None,
                         "password": cp.get("password") or None,
                         "ip_checker": cp.get("ip_checker") or None,
                         "change_ip_url": cp.get("change_ip_url") or None}
                # Blank secret fields on the SAME endpoint keep the
                # stored values: member-role detail never shows
                # password/change_ip_url, so their edit form submits
                # blanks that must not wipe the secrets.
                _stored_px = (_profile_manager.get(name).get("proxy")
                              or {})
                if (_stored_px.get("host") == host
                        and int(_stored_px.get("port") or 0) == port):
                    for _k in ("password", "change_ip_url",
                               "ip_checker", "username"):
                        if not proxy.get(_k) and _stored_px.get(_k):
                            proxy[_k] = _stored_px[_k]
                # Same credential validation as proxy-add (#6): a
                # custom SOCKS proxy the relay would mangle is refused
                # here, not at launch.
                from src.proxy.relay import validate_proxy_credentials
                try:
                    validate_proxy_credentials(proxy)
                except ValueError as exc:
                    raise HTTPException(400, str(exc))
                save_name = (cp.get("save_name") or "").strip()
                if save_name:
                    try:
                        _ex = _proxy_manager.get(save_name)
                    except KeyError:
                        _ex = None
                    if _ex is not None and (
                            _ex.get("host") != host
                            or int(_ex.get("port") or 0) != port
                            or (_ex.get("type") or "http") != ptype):
                        raise HTTPException(
                            409, "proxy name '%s' already "
                            "exists with a different endpoint"
                            % save_name)
                    proxy["name"] = save_name
                    _pending_save = save_name
                fields["proxy"] = proxy
        if "group_name" in sent:
            # Validate only; assignment rides the single update
            # below (C20: group used to change before later
            # validation could fail = partial edit). Explicit
            # null/"" ungroups (E3).
            group_name = (body.group_name or "").strip() or None
            if group_name is not None and group_name not in [
                    g["name"] for g in _profile_manager.list_groups()]:
                raise HTTPException(
                    400, "group '%s' not found" % group_name)
            fields["group_name"] = group_name
        if "dns_mode" in sent or "dns_doh_url" in sent:
            _validate_dns_fields(
                body.dns_mode if "dns_mode" in sent else None,
                body.dns_doh_url if "dns_doh_url" in sent else None)
        # Fingerprint fields.
        for key in ("timezone", "locale", "user_agent", "platform",
                    "webgl_vendor", "webgl_renderer", "hardware_concurrency",
                    "device_memory", "timezone_mode", "language_mode",
                    "webrtc_mode", "location_mode", "location_perm",
                    "display_lang_mode",
                    "screen_mode", "fonts_mode", "webgl_mode", "webgpu_mode",
                    "noise_canvas", "noise_webgl", "noise_audio",
                    "noise_mediadevice", "noise_clientrects", "noise_speech",
                    "ext_mode", "sync_mode", "bsettings_mode",
                    "random_fingerprint", "restore_tabs",
                    "hardware_acceleration", "display_locale",
                    "fonts", "dns_mode", "dns_doh_url"):
            if key in sent:
                # Explicit null clears (E3); absent leaves untouched.
                fields[key] = getattr(body, key)
        if "latitude" in sent or "longitude" in sent:
            if body.latitude is None and body.longitude is None:
                fields["geolocation"] = None
            elif body.latitude is not None \
                    and body.longitude is not None:
                if not (-90 <= body.latitude <= 90
                        and -180 <= body.longitude <= 180):
                    raise HTTPException(
                        400, "latitude/longitude out of range")
                fields["geolocation"] = {
                    "latitude": body.latitude,
                    "longitude": body.longitude}
            else:
                raise HTTPException(
                    400, "latitude and longitude go together")
        screen = {}
        if body.screen_width is not None:
            screen["width"] = body.screen_width
        if body.screen_height is not None:
            screen["height"] = body.screen_height
        if screen:
            try:
                persona = _profile_manager.get(name)
            except KeyError:
                raise HTTPException(404, "no profile named '%s'" % name)
            merged = dict(persona.get("screen") or {})
            merged.update(screen)
            fields["screen"] = merged
            # Viewport follows ONLY a real screen change (Phase 2 /
            # A10): re-saving the same screen used to recompute and
            # discard a custom viewport on every edit.
            if merged != (persona.get("screen") or {}):
                vp = dict(persona.get("viewport") or {})
                if body.screen_width is not None:
                    vp["width"] = body.screen_width
                if body.screen_height is not None:
                    vp["height"] = max(400, body.screen_height - 80)
                fields["viewport"] = vp
        # Regeneration (explicit, or forced by an engine/OS switch
        # that would otherwise leave an incoherent UA/GPU/fonts set
        # hard-blocked at launch — A10). Explicit field edits in the
        # same request WIN over regenerated values.
        _stored = _profile_manager.get(name)
        _switch = (
            ("engine" in fields
             and fields["engine"] != (_stored.get("engine")
                                      or "camoufox"))
            or ("os" in fields and fields["os"] != _stored.get("os")))
        if body.regenerate_fingerprint or _switch:
            try:
                from src.fingerprints.pinned import (
                    regenerate_fingerprint_fields)
                merged = dict(_stored); merged.update(fields)
                regenerated = regenerate_fingerprint_fields(
                    merged, profile_dir=_paths.profile_dir(name))
                if _switch and not body.regenerate_fingerprint:
                    # Only fill fields the caller did not set.
                    regenerated = {k: v for k, v in regenerated.items()
                                   if k not in fields}
                explicit = dict(fields)
                fields.update(regenerated)
                fields.update(explicit)
                if _switch:
                    # Engine/OS themselves are explicit edits.
                    if "engine" in explicit:
                        fields["engine"] = explicit["engine"]
                    if "os" in explicit:
                        fields["os"] = explicit["os"]
            except Exception as exc:
                raise HTTPException(
                    500, "fingerprint regeneration failed: %s" % exc)
        # Column-backed fields ride the same manager update (C6).
        if "platform_acct" in sent:
            fields["platform_acct"] = body.platform_acct or None
        if "startup_urls" in sent and body.startup_urls is None:
            fields["startup_urls"] = []
        elif body.startup_urls is not None:
            if not isinstance(body.startup_urls, list) or not all(
                    isinstance(u, str) for u in body.startup_urls):
                raise HTTPException(
                    400, "startup_urls must be a list of URL strings")
            fields["startup_urls"] = _check_startup_urls(
                body.startup_urls, _request_role(request))
        if "remark" in sent:
            fields["remark"] = body.remark or None
        if "cookie_json" in sent:
            fields["cookie_json"] = body.cookie_json or None
        if body.name and body.name.strip() \
                and body.name.strip() != name:
            try:
                _paths.validate_profile_name(body.name.strip())
            except ValueError as exc:
                raise HTTPException(400, str(exc))
            for _other in _profile_manager.list(
                    include_deleted=True):
                if _other.get("name", "").lower() == \
                        body.name.strip().lower() \
                        and _other.get("name") != name:
                    raise HTTPException(
                        409, "profile '%s' already exists"
                        % body.name.strip())
        _saved_proxy_new = False
        if _pending_save and fields.get("proxy"):
            try:
                _proxy_manager.get(_pending_save)
            except KeyError:
                _px = fields["proxy"]
                _proxy_manager.add(
                    _pending_save, _px["host"], _px["port"],
                    ptype=_px["type"],
                    username=_px.get("username"),
                    password=_px.get("password"))
                _saved_proxy_new = True
        try:
            persona = _profile_manager.update(name, **fields)
        except (KeyError, ValueError) as exc:
            if _saved_proxy_new:
                try:
                    _proxy_manager.delete(_pending_save)
                except Exception:
                    pass
            raise HTTPException(400, str(exc))
        renamed_from = None
        if body.name and body.name.strip() and \
                body.name.strip() != name:
            try:
                persona = _profile_manager.rename(
                    name, body.name.strip())
            except (KeyError, ValueError) as exc:
                raise HTTPException(400, str(exc))
            renamed_from = name
            name = persona["name"]
            _load_last_used()
            if renamed_from in _last_used:
                _last_used[name] = _last_used.pop(renamed_from)
        # Sticky pin must follow proxy edits and renames: the launch
        # pin beats the embedded proxy, so without this an edited or
        # detached proxy silently launched the old pinned one, and a
        # rename orphaned the pin under the old name.
        if renamed_from:
            _pin_proxy_for_profile(renamed_from, None)
        if "proxy" in fields or renamed_from:
            _pin_proxy_for_profile(
                name, _profile_manager.get(name).get("proxy"))
        # Re-read before responding (C20: response used to carry
        # pre-column-update values).
        persona = _profile_manager.get(name)
        _activity_log.record(
            _actor(request),
            "profile.rename" if renamed_from else "profile.edit",
            name,
            detail=("renamed from %s" % renamed_from)
            if renamed_from else None)
        out = {"profile": _profile_view(persona)}
        if renamed_from:
            out["renamed_from"] = renamed_from
        if _switch:
            out["warnings"] = [
                "engine/OS switch keeps the same profile folder: "
                "cookies/extensions from the old engine do not "
                "migrate and the new engine starts its own store "
                "in that folder"]
        return out

    @app.put("/api/profiles/{name}")
    def update_profile(name: str, body: ProfileUpdate,
                       request: Request = None):
        with _mutation_lock(name):
            return _update_profile_inner(name, body, request)

    @app.delete("/api/profiles/{name}")
    def delete_profile(request: Request, name: str):
        """Move a profile to Trash; refuses while busy (C10/F6).

        Trash-only and idempotent: a retry (double-click, lost
        response, bulk duplicate) on an already-trashed profile
        returns trashed again — it must NEVER escalate to a
        permanent purge. Purging happens only via
        DELETE /api/trash/{name} (admin-only in the role matrix).
        """
        with _mutation_lock(name):
            try:
                _persona = _profile_manager.get(name)
            except KeyError:
                raise HTTPException(
                    404, "no profile named '%s'" % name)
            if _persona.get("deleted_at") is not None:
                return {"deleted": True, "trashed": True,
                        "already_trashed": True}
            try:
                # Dec 21: UI promises Trash/restore — soft delete
                # only. (Was permanent=True: Trash stayed empty.)
                _profile_manager.delete(name, permanent=False)
            except ValueError as exc:  # busy/running profile
                raise HTTPException(409, str(exc))
            _activity_log.record(_actor(request),
                                 "profile.delete", name)
            return {"deleted": True, "trashed": True}

    # ------------------------------------------------------------------
    # Groups (AdsPower-style profile organization)
    # ------------------------------------------------------------------
    @app.get("/api/groups")
    def list_groups():
        """List all groups with profile counts."""
        return {"groups": _profile_manager.list_groups()}

    @app.post("/api/groups", status_code=201)
    def create_group(payload: dict):
        """Create a new profile group."""
        name = (payload.get("name") or "").strip()
        if not name:
            raise HTTPException(400, "group name is required")
        try:
            group = _profile_manager.create_group(
                name,
                remark=payload.get("remark"),
            )
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        return group

    @app.put("/api/groups/{name}")
    def update_group(name: str, payload: dict):
        """Update a group's remark."""
        try:
            _profile_manager.update_group(name, remark=payload.get("remark"))
        except ValueError as exc:
            raise HTTPException(404, str(exc))
        return {"updated": True}

    @app.delete("/api/groups/{name}")
    def delete_group(name: str):
        """Delete a group; its profiles become ungrouped."""
        try:
            _profile_manager.delete_group(name)
        except ValueError as exc:
            raise HTTPException(404, str(exc))
        return {"deleted": True}

    @app.post("/api/profiles/{name}/group")
    def assign_profile_group(name: str, payload: dict):
        """Assign a profile to a group (null group_name to ungroup)."""
        _require_not_busy(name)
        _require_live_profile(name)
        try:
            _profile_manager.assign_group(name, payload.get("group_name"))
        except ValueError as exc:
            raise HTTPException(404, str(exc))
        return {"assigned": True}

    @app.post("/api/profiles/{name}/launch")
    def launch_profile_endpoint(request: Request, name: str):
        """Start the profile's browser (visible window) in a daemon thread."""
        source = _launch_source(request)
        if source == "unknown":
            print("[LAUNCH] refused launch profile='%s' actor=%s: "
                  "no launch source (stale dashboard?)"
                  % (name, _actor(request)), flush=True)
            raise HTTPException(
                403, "dashboard is out of date — hard refresh "
                     "(Ctrl+Shift+R) and open the profile again")
        bulk_token = None
        if source == "bulk":
            headers = getattr(request, "headers", None) or {}
            bulk_token = headers.get("x-bulk-confirm")
            if not _bulk_confirm_ok(bulk_token, name,
                                    actor=_actor(request)):
                print("[LAUNCH] refused bulk launch profile='%s' "
                      "actor=%s: no valid confirm token"
                      % (name, _actor(request)), flush=True)
                raise HTTPException(
                    403, "bulk launch requires a confirm token "
                         "for '%s'" % name)
        persona = _require_live_profile(name)
        # Opt-in geo gate (Lane G): only when the operator enabled
        # geo_refuse_launch does a definite timezone-vs-exit-country
        # mismatch refuse the launch; default is warn-only and runs
        # no network check here.
        try:
            from src.proxy.geo_check import launch_geo_gate
            _geo_allowed, _geo_result = launch_geo_gate(
                persona, manager=_profile_manager)
        except Exception as exc:
            _geo_on = str(_profile_manager.get_setting(
                "geo_refuse_launch", "") or "").lower() in (
                    "1", "true", "yes")
            if _geo_on:
                raise HTTPException(
                    409, "geo check failed and geo_refuse_launch "
                         "is on; refusing launch: %s" % exc)
            logger.warning("geo gate error (warn-only): %s", exc)
            _geo_allowed, _geo_result = True, None
        if not _geo_allowed:
            raise HTTPException(
                409, "geo check refused launch for '%s': %s"
                     % (name, "; ".join(
                         (_geo_result or {}).get("warnings") or [])
                        or "exit geo mismatch"))
        # Refuse if a sync session holds this profile (it launched its own
        # browser instance; two instances on one profile dir collide on the
        # browser lock).
        try:
            for session in _sync_manager.status().get("sessions", []):
                held = [session.get("master")] + list(
                    session.get("followers", {}).keys())
                if name in held:
                    raise HTTPException(
                        409, "profile '%s' is in active sync session %s; "
                             "stop the sync session first"
                        % (name, session.get("session_id")))
        except HTTPException:
            raise
        except Exception:
            pass
        # Refuse if an agent drive session owns this profile's browser.
        try:
            from src.api.v1 import drive_session_active
            if drive_session_active(name):
                raise HTTPException(
                    409, "profile '%s' is under agent control (drive "
                         "session); close the drive session first" % name)
        except HTTPException:
            raise
        except Exception:
            pass
        # Relaunch right after stop/window-close: the previous owner
        # thread may still be closing the browser and holding the
        # on-disk lock (#10). Wait briefly for it instead of refusing
        # ("limit na lagao" — immediate relaunch must keep working).
        with _running_lock:
            prev = _running.get(name)
            prev_done = (prev.get("owner_done") if prev is not None
                         and prev.get("status") in ("stopped", "failed")
                         else None)
        if prev_done is not None:
            prev_done.wait(5.0)
        with _running_lock:
            entry = _running.get(name)
            # True duplicate protection: block only while a launch is
            # actually in progress (downloading binary / starting browser)
            # or the browser is running. No time-based cooldown — the user
            # must be able to relaunch immediately after a failure or stop
            # ("limit na lagao").
            if entry is not None and entry["status"] in LIVE_STATUSES:
                # Includes stopping/exit_unconfirmed: relaunch is
                # refused until browser exit is proven (Lane F).
                raise HTTPException(
                    409, "profile '%s' is already %s%s"
                    % (name, entry["status"],
                       "; retry Stop until exit is confirmed"
                       if entry["status"] == "exit_unconfirmed"
                       else ""))
            # Auto-install: if the browser binary is missing, the worker thread
            # downloads it (status shows "downloading") instead of failing.
            try:
                engine = _engine_for(persona)
                binary_ok = engine.binary_present()
            except Exception:
                binary_ok = False
                engine = None
        # F17: acquire the on-disk lock OUTSIDE _running_lock (guard
        # wait/fsync blocked every status/stop/list), then re-check
        # the registry before publishing the entry.
        from src.profiles.locks import (
            ProfileLockedError, acquire_profile_lock)
        try:
            profile_lock = acquire_profile_lock(
                name, owner="gui",
                engine=persona.get("engine") or "camoufox")
        except ProfileLockedError as exc:
            raise HTTPException(409, str(exc))
        with _running_lock:
            entry = _running.get(name)
            if entry is not None and entry["status"] in LIVE_STATUSES:
                profile_lock.release()
                raise HTTPException(
                    409, "profile '%s' is already %s"
                    % (name, entry["status"]))
            if source == "single" and _single_burst_refused(
                    _actor(request), name):
                profile_lock.release()
                print("[LAUNCH] refused burst launch profile='%s' "
                      "actor=%s: more than %d distinct single "
                      "launches in %.0fs (bulk needs confirm)"
                      % (name, _actor(request),
                         _SINGLE_BURST_MAX_DISTINCT,
                         _SINGLE_BURST_WINDOW_S), flush=True)
                raise HTTPException(
                    429, "too many profiles opened at once — "
                         "use bulk Launch (with confirm) or wait "
                         "a few seconds")
            if source == "bulk":
                _bulk_confirm_consume(bulk_token, name)
            _running[name] = {"status": "downloading" if not binary_ok else "starting",
                              "phase": "downloading",
                              "launched": None, "error": None,
                              "last_launch_at": time.time(),
                              "cancel": threading.Event(),
                              "done": threading.Event(),
                              "owner_done": threading.Event(),
                              "cmds": queue.Queue(),
                              "profile_lock": profile_lock,
                              "browser_pids": [],
                              "process_tree": None,
                              "stop_confirmed": threading.Event(),
                              "starting_since": None}
        # Dec 20: name every launch request in the console so a
        # profile starting "by itself" is attributable (single
        # Open vs bulk wave vs API) from the log alone.
        print("[LAUNCH] requested profile='%s' actor=%s source=%s"
              % (name, _actor(request), source), flush=True)
        threading.Thread(target=_launch_worker, args=(name, persona),
                         daemon=True).start()
        _activity_log.record(_actor(request), "profile.launch", name)
        return {"status": "starting"}

    @app.post("/api/profiles/{name}/stop")
    def stop_profile(request: Request, name: str):
        """Stop a profile's browser; "stopped" only once exit is proven.

        Accepts running/starting/downloading (launch is cancelled; the
        worker closes the browser if it appears anyway) and retries
        while stopping/exit_unconfirmed. The entry flips to
        "stopping", the owner thread closes the browser, and the
        confirmer verifies death (graduated terminate/kill of the
        owned tree if the owner wedges) before marking "stopped" and
        releasing the lock. This endpoint waits a bounded window for
        that confirmation; if it does not arrive it returns the
        honest current status ("stopping"/"exit_unconfirmed") and
        relaunch stays refused until a retry Stop confirms exit.
        """
        with _running_lock:
            entry = _running.get(name)
            status = entry.get("status") if entry else None
        if entry is None or status not in LIVE_STATUSES:
            # Drive-session exit-unconfirmed retry: a drive browser
            # whose exit could not be confirmed kept its lock; Stop
            # retries the owned-tree finish for it.
            if _retry_drive_exit(name):
                return {"status": "stopped"}
            # Stranded/stale lock recovery (Dec 12): browser already
            # gone (auto-close) but the lock file remained, entry
            # stopped, Stop 404'd and Delete refused forever. Stop
            # is the user's recovery action: clear the stranded
            # lock and report stopped.
            if not _is_running(name) and _recover_stranded_lock(name):
                print("[STOP] profile '%s': recovered stranded lock; "
                      "now stopped" % name, flush=True)
                return {"status": "stopped"}
            busy = _profile_busy(name)
            if busy:
                raise HTTPException(409, busy)
            raise HTTPException(
                404, "profile '%s' is not running" % name)
        if status != "stopping":
            _begin_stop(name, entry, reason="manual")
        else:
            # Already stopping: make sure a confirmer is on it.
            threading.Thread(target=_confirm_stop, args=(name, entry),
                             daemon=True).start()
        confirmed = entry.get("stop_confirmed")
        if confirmed is not None:
            confirmed.wait(STOP_CONFIRM_WAIT_S)
        with _running_lock:
            current = entry.get("status")
        return {"status": current}

    @app.post("/api/profiles/{name}/refresh-pin-version")
    def refresh_pin_version_endpoint(name: str):
        """Refresh only the pinned identity's browser-version fields
        to the installed Camoufox (hardware identity kept, Lane F).
        Refused while the profile is live."""
        try:
            _profile_manager.get(name)
        except KeyError:
            raise HTTPException(404, "no profile named '%s'" % name)
        with _mutation_lock(name):
            from src.fingerprints.pinned import refresh_pin_version
            return refresh_pin_version(_paths.profile_dir(name))

    @app.get("/api/profiles/{name}/health")
    def profile_health(name: str):
        """Run the health checker for a profile persona."""
        try:
            persona = _profile_manager.get(name)
        except KeyError:
            raise HTTPException(404, "no profile named '%s'" % name)
        return HealthChecker().check(persona)

    def _session_status_for(name: str) -> dict:
        """Core session-status logic (shared by single + bulk endpoints)."""
        import time
        try:
            _profile_manager.get(name)
        except KeyError:
            raise HTTPException(404, "no profile named '%s'" % name)
        from src import paths as _paths
        pdir = _paths.profile_dir(name)  # real dir; spaces/dots kept
        if not os.path.isdir(pdir):
            return {"status": "never", "detail": "Profile never launched"}
        # Deep check via rookie-cookies (MIT): real Google session cookies?
        try:
            from src.session.audit import google_session_cookies
            audit = google_session_cookies(pdir)
        except Exception:
            audit = {"present": [], "count": 0, "db": None}
        cookie_file = audit.get("db")
        if not cookie_file or os.path.getsize(cookie_file) < 1024:
            return {"status": "empty", "detail": "No saved login cookies"}
        age_days = (time.time() - os.path.getmtime(cookie_file)) / 86400
        size_kb = os.path.getsize(cookie_file) // 1024
        session_cookies = audit.get("present", [])
        gmail = len(session_cookies) > 0
        base = {"cookie_kb": size_kb, "age_days": round(age_days, 1),
                "google_session_cookies": session_cookies,
                "gmail_logged_in": gmail}
        if age_days > 30:
            return {"status": "stale",
                    "detail": "Cookies %.0f days old — may need re-login" % age_days,
                    **base}
        if gmail:
            return {"status": "healthy",
                    "detail": "Gmail session active (%.0f days old)" % age_days,
                    **base}
        return {"status": "no_gmail",
                "detail": "Has cookies but no Gmail session — login needed",
                **base}

    @app.get("/api/profiles/{name}/session-status")
    def profile_session_status(name: str):
        """Lightweight session/login health: checks cookies.sqlite on disk.

        Returns one of: never (never launched), empty (no cookies),
        stale (cookies older than 30 days), healthy.
        No browser launch needed — safe for 1000+ profiles.
        """
        return _session_status_for(name)

    @app.post("/api/profiles/session-status-bulk")
    def profiles_session_status_bulk(body: dict):
        """Session status for many profiles at once (dashboard bulk check)."""
        names = body.get("names", [])[:500]
        out = {}
        for n in names:
            try:
                out[n] = _session_status_for(n)
            except HTTPException as e:
                out[n] = {"status": "error", "detail": str(e.detail)}
            except Exception as e:
                out[n] = {"status": "error", "detail": str(e)}
        return {"statuses": out}

    @app.post("/api/profiles/bulk-assign-group")
    def profiles_bulk_assign_group(body: dict):
        """Assign many profiles to a group at once (1000-profile management)."""
        names, truncated = _bulk_names(body)
        group_name = (body.get("group_name") or "").strip() or None
        ok, errors = 0, {}
        for n in names:
            try:
                _require_not_busy(n)
                _profile_manager.assign_group(n, group_name)
                ok += 1
            except HTTPException as e:
                errors[n] = str(e.detail)
            except (KeyError, ValueError) as e:
                errors[n] = str(e)
        return {"assigned": ok, "errors": errors,
                "truncated": truncated}

    # -- bulk verbs + multi-tags (improvement #17) -----------------------
    def _bulk_results(names, fn):
        """Run ``fn(name)`` per profile; per-item result shape."""
        results = []
        for name in names:
            try:
                outcome = fn(name)
                results.append({"name": name, "ok": True,
                                **(outcome or {})})
            except HTTPException as exc:
                results.append({"name": name, "ok": False,
                                "error": str(exc.detail),
                                "status_code": exc.status_code})
            except Exception as exc:
                results.append({"name": name, "ok": False,
                                "error": str(exc)[:200]})
        return {"results": results,
                "ok": sum(1 for r in results if r["ok"]),
                "failed": sum(1 for r in results if not r["ok"]),
                "total": len(results)}

    def _bulk_names(body):
        """(names[:500], truncated_count). A string names value is
        refused (it used to become per-character profiles, C17);
        truncation is reported, never silent."""
        names = (body or {}).get("names") or []
        if isinstance(names, str) or not isinstance(names, list):
            raise HTTPException(400, "names must be a list of strings")
        names = [str(n) for n in names]
        return names[:500], max(0, len(names) - 500)

    def _dedupe_names(names):
        """Order-preserving dedupe: a duplicated name in one bulk
        request must act (and count) once — a duplicate delete
        used to be the purge path, a duplicate launch double-counts
        against a single-use confirm token."""
        seen, out = set(), []
        for n in names:
            if n not in seen:
                seen.add(n)
                out.append(n)
        return out

    @app.post("/api/profiles/bulk-launch-confirm")
    def profiles_bulk_launch_confirm(request: Request, body: dict):
        """Issue a short-lived token for the exact names the user
        confirmed in the bulk-launch dialog. Bulk-wave launches
        must present it; without it they are refused."""
        names, _trunc = _bulk_names(body)
        names = _dedupe_names(names)
        if not names:
            raise HTTPException(400, "names must not be empty")
        token = _issue_bulk_confirm(names, _actor(request))
        print("[LAUNCH] bulk confirm issued actor=%s names=%s"
              % (_actor(request), ",".join(names)), flush=True)
        return {"confirm_token": token, "names": names,
                "expires_in_s": _BULK_CONFIRM_TTL_S}

    @app.post("/api/profiles/bulk-launch")
    def profiles_bulk_launch(request: Request, body: dict):
        """Launch many profiles; starts are throttled (#28) so a bulk
        launch queues instead of thrashing the machine. Per-item
        results; one failure never stops the batch.

        A confirm token (body ``confirm_token`` or X-Bulk-Confirm
        header, from /bulk-launch-confirm) covering EVERY name for
        this actor is mandatory — without it this endpoint was a
        token-free bulk wave around the launch guard. Validation
        is all-or-nothing before the first launch; each launched
        name spends its token entry (single-use, like bulk waves).
        """
        _names, _trunc = _bulk_names(body)
        _names = _dedupe_names(_names)
        headers = getattr(request, "headers", None) or {}
        try:
            token = headers.get("x-bulk-confirm")
        except Exception:
            token = None
        token = token or (body or {}).get("confirm_token")
        if not _names or not all(
                _bulk_confirm_ok(token, n, actor=_actor(request))
                for n in _names):
            print("[LAUNCH] refused bulk-launch endpoint actor=%s: "
                  "no valid confirm token for names=%s"
                  % (_actor(request), ",".join(_names)), flush=True)
            raise HTTPException(
                403, "bulk launch requires a confirm token for "
                     "the exact profiles (confirm in the dashboard "
                     "bulk Launch dialog first)")
        print("[LAUNCH] bulk-launch endpoint actor=%s source=bulk-api"
              % _actor(request), flush=True)

        def _one(name):
            out = launch_profile_endpoint(
                _request_with_source(request, "bulk-api"), name)
            _bulk_confirm_consume(token, name)
            return out
        out = _bulk_results(_names, _one)
        out["truncated"] = _trunc
        out["throttle"] = launch_throttle_status()
        _activity_log.record(_actor(request), "profiles.bulk_launch",
                             detail="%d ok, %d failed"
                             % (out["ok"], out["failed"]))
        return out

    @app.post("/api/profiles/bulk-stop")
    def profiles_bulk_stop(request: Request, body: dict):
        """Stop many profiles (per-item results).

        F17: begin every stop first, then wait ONCE — sequential
        12s-per-profile waits made bulk stop O(N x 12s).
        """
        _names, _trunc = _bulk_names(body)
        pending = {}
        results = {}
        for name in _names:
            with _running_lock:
                entry = _running.get(name)
                status = entry.get("status") if entry else None
            if entry is not None and status in LIVE_STATUSES:
                if status != "stopping":
                    _begin_stop(name, entry, reason="manual")
                else:
                    threading.Thread(
                        target=_confirm_stop, args=(name, entry),
                        daemon=True).start()
                pending[name] = entry
            else:
                try:
                    results[name] = {"ok": True,
                                     **stop_profile(request, name)}
                except HTTPException as exc:
                    results[name] = {"ok": False,
                                     "error": str(exc.detail),
                                     "status_code": exc.status_code}
                except Exception as exc:
                    results[name] = {"ok": False,
                                     "error": str(exc)[:200]}
        deadline = time.time() + STOP_CONFIRM_WAIT_S
        for name, entry in pending.items():
            confirmed = entry.get("stop_confirmed")
            if confirmed is not None:
                confirmed.wait(max(0.0, deadline - time.time()))
            with _running_lock:
                current = entry.get("status")
            results[name] = {"ok": True, "status": current}
        ordered = [dict(name=n, **results[n]) for n in _names
                   if n in results]
        return {"results": ordered,
                "ok": sum(1 for r in ordered if r["ok"]),
                "failed": sum(1 for r in ordered if not r["ok"]),
                "total": len(ordered), "truncated": _trunc}

    @app.post("/api/profiles/bulk-delete")
    def profiles_bulk_delete(request: Request, body: dict):
        """Delete many profiles to Trash (per-item results; running
        profiles are refused per item, exactly like single delete;
        duplicate names act once)."""
        _names, _trunc = _bulk_names(body)
        _names = _dedupe_names(_names)
        out = _bulk_results(
            _names, lambda name: delete_profile(request, name))
        out["truncated"] = _trunc
        return out

    _BULK_EDIT_FIELDS = ("client_tag", "tags", "group_name", "proxy_name",
                         "os", "engine", "remark", "platform_acct",
                         "timezone", "locale")

    @app.post("/api/profiles/bulk-edit")
    def profiles_bulk_edit(request: Request, body: dict):
        """Apply the same edit to many profiles ("Edit selected", #17).

        Body: ``{"names": [...], "fields": {...}}`` where fields is a
        subset of the profile-update fields. Per-item results;
        running profiles are refused per item by the update handler.
        """
        fields = dict((body or {}).get("fields") or {})
        unknown = sorted(set(fields) - set(_BULK_EDIT_FIELDS))
        if unknown:
            raise HTTPException(
                400, "bulk-edit fields not supported: %s (allowed: %s)"
                % (", ".join(unknown), ", ".join(_BULK_EDIT_FIELDS)))
        if not fields:
            raise HTTPException(400, "fields is required")
        # Fresh ProfileUpdate per profile (C20: one shared mutable
        # body across names).
        _names, _trunc = _bulk_names(body)
        out = _bulk_results(
            _names,
            lambda name: {"profile": update_profile(
                name, ProfileUpdate(**fields), request)["profile"]["name"]})
        out["truncated"] = _trunc
        return out

    @app.get("/api/tags")
    def list_tags():
        """All multi-tags with live profile counts (#17)."""
        return {"tags": _profile_manager.list_all_tags()}

    @app.put("/api/profiles/{name}/tags")
    def set_profile_tags(name: str, body: dict):
        _require_not_busy(name)
        _require_live_profile(name)
        if not isinstance(body.get("tags"), list):
            raise HTTPException(400, "tags must be a list of strings")
        """Replace a profile's multi-tag set. Body: {"tags": [...]}."""
        try:
            tags = _profile_manager.set_tags(name, body.get("tags") or [])
        except KeyError:
            raise HTTPException(404, "no profile named '%s'" % name)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        return {"name": name, "tags": tags}

    @app.post("/api/profiles/{name}/tags/add")
    def add_profile_tags(name: str, body: dict):
        _require_not_busy(name)
        _require_live_profile(name)
        if not isinstance(body.get("tags"), list):
            raise HTTPException(400, "tags must be a list of strings")
        """Add multi-tags. Body: {"tags": [...]}."""
        try:
            tags = _profile_manager.add_tags(name, body.get("tags") or [])
        except KeyError:
            raise HTTPException(404, "no profile named '%s'" % name)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        return {"name": name, "tags": tags}

    @app.post("/api/profiles/{name}/tags/remove")
    def remove_profile_tags(name: str, body: dict):
        _require_not_busy(name)
        _require_live_profile(name)
        if not isinstance(body.get("tags"), list):
            raise HTTPException(400, "tags must be a list of strings")
        """Remove multi-tags. Body: {"tags": [...]}."""
        try:
            tags = _profile_manager.remove_tags(
                name, body.get("tags") or [])
        except KeyError:
            raise HTTPException(404, "no profile named '%s'" % name)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        return {"name": name, "tags": tags}

    # -- relay observability (improvement #6) ----------------------------
    @app.get("/api/profiles/{name}/relay-status")
    def profile_relay_status(name: str):
        """One-line proxy verdict for a running profile's relay:
        proxy dead / site failing / proxy OK (+ counters)."""
        with _running_lock:
            entry = _running.get(name)
        status = _relay_status_for(entry)
        if status is None:
            return {"profile": name, "relay": None,
                    "verdict": "no relay (direct or HTTP proxy, or "
                               "profile not running)"}
        return {"profile": name, "relay": status,
                "verdict": status["verdict"]}

    @app.get("/api/relays")
    def list_relays():
        """Relay verdicts for every running profile that has one."""
        with _running_lock:
            entries = dict(_running)
        out = []
        for name, entry in entries.items():
            status = _relay_status_for(entry)
            if status is not None:
                out.append({"profile": name, **status})
        return {"relays": out}

    # -- analytics (VIP dashboard) -----------------------------------------
    _analytics_cache: dict = {"at": 0.0, "data": None, "names": None,
                              "launch_errors": 0}

    def _analytics_cheap(profiles):
        """Engines/groups/proxies sections — no disk walk, so these
        stay fresh even on a cached analytics response (Lane D:
        they used to lag the refreshed profile total, so the page's
        own numbers did not add up)."""
        try:
            n_proxies = len(_proxy_manager.list())
        except Exception:
            n_proxies = 0
        try:
            n_groups = len(_profile_manager.list_groups())
        except Exception:
            n_groups = 0
        engines = {}
        for p in profiles:
            raw = p.get("engine") or "camoufox"
            try:
                from src.engines import normalize_engine_name
                e = normalize_engine_name(raw)
            except Exception:
                # Legacy/imported alias or unknown value: fold case
                # so one engine never splits into two bars.
                e = str(raw).strip().lower() or "camoufox"
            engines[e] = engines.get(e, 0) + 1
        group_counts: dict = {}
        for p in profiles:
            g = p.get("group_name") or "Ungrouped"
            group_counts[g] = group_counts.get(g, 0) + 1
        groups_top = sorted(group_counts.items(),
                             key=lambda kv: -kv[1])[:8]
        return {
            "proxies": {"total": n_proxies},
            "groups": {"total": n_groups,
                       "total_including_ungrouped": len(group_counts),
                       "top": [{"name": k, "count": v}
                               for k, v in groups_top]},
            "engines": engines,
        }

    def _analytics_relays(names):
        # Only live profiles: a _running entry left behind by a
        # trashed/deleted profile must not add a relay line for a
        # profile the fleet total does not count.
        name_set = set(names)
        return [
            {"profile": n, "verdict": st["verdict"],
             "upstream": st["upstream"]}
            for n, e in list(_running.items()) if n in name_set
            for st in [_relay_status_for(e)] if st is not None]

    @app.get("/api/analytics/overview")
    def analytics_overview(refresh: bool = False):
        """Master analytics: profiles, Gmail sessions, proxies, issues.

        Cached 60s — session audit walks profile dirs (fine at 1000
        scale). ``refresh=1`` (the page's Refresh button) bypasses
        the cache; a changed profile set always recomputes so every
        denominator on the page describes the same fleet.
        """
        import time
        now = time.time()
        profiles = _profile_manager.list()
        names = [p.get("name") for p in profiles]
        if (not refresh and _analytics_cache["data"]
                and now - _analytics_cache["at"] < 60
                and _analytics_cache["names"] == frozenset(names)):
            # Cached heavy aggregates, but live running/issue state
            # is refreshed from the registry on every call (#5).
            # names=... so an external/orphan browser counts running
            # here exactly as on the Profiles page (Lane D).
            cached = dict(_analytics_cache["data"])
            live_now = _live_status_map(names=names)
            buckets_now = _status_buckets(names, live_now)
            cached["profiles"] = {
                **cached.get("profiles", {}),
                "total": len(names), **buckets_now}
            cached.update(_analytics_cheap(profiles))
            # Launch errors are live state; stale-session issues
            # stay from the snapshot. Adjust the count by the delta
            # (the issues list itself is capped at 50).
            fresh_launch = [
                {"type": "launch_error", "profile": n,
                 "detail": str(live_now[n]["error"])[:120]}
                for n in names if live_now.get(n, {}).get("error")]
            cached["issues"] = (
                [i for i in cached.get("issues", [])
                 if i.get("type") == "stale_session"]
                + fresh_launch)[:50]
            cached["issue_count"] = max(
                0, cached.get("issue_count", 0)
                - _analytics_cache["launch_errors"]
                + len(fresh_launch))
            cached["cached"] = True
            cached["cache_age_s"] = round(now - _analytics_cache["at"], 1)
            cached["stale_sections"] = [
                "gmail", "sessions", "trust", "disk", "issues"]
            cached["relays"] = _analytics_relays(names)
            return cached
        total = len(profiles)
        # Status/error live in the _running registry (+ drive
        # overlay), never on raw personas (#5: this used to read
        # p["status"] and report running: 0 forever).
        # names=... : external/orphan browsers count running here
        # exactly as on the Profiles page (Lane D).
        live = _live_status_map(names=names)
        buckets = _status_buckets(names, live)
        # Session health via rookie-cookies audit (no browser launch).
        health = {"healthy": 0, "no_gmail": 0, "stale": 0,
                  "empty": 0, "never": 0, "error": 0}
        issues = []
        gmail_in = 0
        launch_errors = 0
        for p in profiles:
            name = p.get("name", "")
            try:
                st = _session_status_for(name)
            except Exception:
                # Lane D: a session-audit error must not swallow
                # this profile's launch error below.
                health["error"] += 1
                st = None
            if st is not None:
                s = st.get("status", "error")
                health[s] = health.get(s, 0) + 1
                if st.get("gmail_logged_in"):
                    gmail_in += 1
                if s == "stale":
                    issues.append({"type": "stale_session",
                                   "profile": name,
                                   "detail": st.get("detail", "")})
            if live.get(name, {}).get("error"):
                launch_errors += 1
                issues.append({"type": "launch_error", "profile": name,
                               "detail": str(live[name]["error"])[:120]})
        cheap = _analytics_cheap(profiles)
        _load_last_used()
        # Trust scores (fast consistency checks only, no network).
        trust_buckets = {"excellent": 0, "good": 0, "fair": 0, "poor": 0}
        trust_sum, trust_n = 0.0, 0
        try:
            from src.health.checker import HealthChecker
            _hc = HealthChecker()
            for p in profiles:
                # D11: a never-launched profile has no identity to
                # be consistent about — scoring it 100 inflated the
                # average. Skip until first launch (last_used).
                if not _last_used.get(p.get("name")):
                    continue
                try:
                    results = _hc._run_consistency(p)
                    tot = len(results) or 1
                    passed = sum(1 for r in results
                                 if isinstance(r, dict) and r.get("passed"))
                    score = 100.0 * passed / tot
                except Exception:
                    continue
                trust_sum += score
                trust_n += 1
                if score >= 80:
                    trust_buckets["excellent"] += 1
                elif score >= 60:
                    trust_buckets["good"] += 1
                elif score >= 40:
                    trust_buckets["fair"] += 1
                else:
                    trust_buckets["poor"] += 1
        except Exception:
            pass
        # Disk usage (Lane D): "Disk Used" is live + trash dirs —
        # trashed profiles still occupy disk until purged, and
        # excluding them understated the total vs the folder on
        # disk. avg is live MB per profile that has a dir (a
        # never-launched profile has no dir to average in).
        # Symlinks are not followed/counted at target size and
        # hardlinked files count once, so shared files never
        # double-count.
        disk_mb, trash_mb, disk_n = 0.0, 0.0, 0
        try:
            import stat as _stat
            from src import paths as _paths
            seen_dirs: set = set()
            seen_inodes: set = set()

            def _dir_mb(pdir):
                sz = 0
                for _r, _d, fs in os.walk(pdir):
                    for fn in fs:
                        try:
                            st = os.lstat(os.path.join(_r, fn))
                        except OSError:
                            continue
                        if _stat.S_ISLNK(st.st_mode):
                            continue
                        if st.st_nlink > 1:
                            key = (st.st_dev, st.st_ino)
                            if key in seen_inodes:
                                continue
                            seen_inodes.add(key)
                        sz += st.st_size
                return sz / (1024 * 1024)

            for p in profiles:
                pdir = str(_paths.profile_dir(p.get("name", "")))
                if not os.path.isdir(pdir):
                    continue
                # Case-variant names share one dir on Windows:
                # count that dir once.
                key = os.path.realpath(pdir).casefold()
                if key in seen_dirs:
                    continue
                seen_dirs.add(key)
                disk_mb += _dir_mb(pdir)
                disk_n += 1
            try:
                trashed = _profile_manager.list_trash()
            except Exception:
                trashed = []
            for p in trashed:
                pdir = str(_paths.profile_dir(p.get("name", "")))
                if not os.path.isdir(pdir):
                    continue
                key = os.path.realpath(pdir).casefold()
                if key in seen_dirs:
                    continue
                seen_dirs.add(key)
                trash_mb += _dir_mb(pdir)
        except Exception:
            pass
        # Recent activity.
        try:
            recent = _activity_log.list(limit=12)
        except Exception:
            recent = []
        data = {
            "as_of": now,
            "cached": False,
            "profiles": {"total": total, **buckets},
            "gmail": {"logged_in": gmail_in, "total": total,
                      "pct": round(100 * gmail_in / total) if total else 0},
            "sessions": health,
            **cheap,
            "trust": {"avg": (round(trust_sum / trust_n, 1)
                              if trust_n else None),
                      "buckets": trust_buckets, "scored": trust_n,
                      "total": total,
                      "meaning": "identity consistency of launched "
                                 "profiles only; not site trust"},
            "disk": {"total_mb": round(disk_mb + trash_mb, 1),
                     "live_mb": round(disk_mb, 1),
                     "trash_mb": round(trash_mb, 1),
                     "avg_mb": (round(disk_mb / disk_n, 1)
                                if disk_n else 0),
                     "profiles_with_dir": disk_n},
            "activity": [{"action": a.get("action"), "target": a.get("target"),
                          "user": a.get("username"), "ts": a.get("ts"),
                          "detail": a.get("detail")}
                         for a in (recent or [])],
            "issues": issues[:50],
            "issue_count": len(issues),
            # Relay one-line verdicts (#6): proxy dead / site
            # failing / proxy OK per running relayed profile.
            "relays": _analytics_relays(names),
        }
        _analytics_cache["at"] = now
        _analytics_cache["data"] = data
        _analytics_cache["names"] = frozenset(names)
        _analytics_cache["launch_errors"] = launch_errors
        return data

    # -- warmup (Phase 6) --------------------------------------------------
    @app.get("/api/warmup/scenarios")
    def warmup_scenarios():
        """List available warm-up scenarios (id/name/description)."""
        from src.warmup import list_scenarios

        return {"scenarios": list_scenarios()}

    @app.post("/api/warmup/run", status_code=202)
    def warmup_run(body: WarmupRun):
        """Start a warm-up scenario for a profile in a background thread.

        Returns immediately with ``started``; poll GET /api/warmup/status for
        the outcome.
        """
        _require_live_profile(body.profile_name)
        from src.warmup import list_scenarios
        from src.warmup.scenarios import SCENARIO_ALIASES

        key = body.scenario.strip().lower()
        valid = set(SCENARIO_ALIASES) | {s["id"] for s in list_scenarios()}
        if key not in valid:
            raise HTTPException(
                400,
                "unknown scenario '%s'; expected one of %s"
                % (body.scenario, sorted(SCENARIO_ALIASES)),
            )
        with _warmup_lock:
            entry = _warmup_runs.get((body.profile_name, key))
            if entry is not None and entry["status"] == "running":
                raise HTTPException(
                    409,
                    "warm-up already running for profile '%s' (scenario '%s')"
                    % (body.profile_name, body.scenario),
                )
            _warmup_runs[(body.profile_name, key)] = {"status": "running", "result": None}
        # Per-profile lock (#10): warm-up launches its own browser.
        from src.profiles.locks import (
            ProfileLockedError, acquire_profile_lock)
        try:
            warmup_lock = acquire_profile_lock(
                body.profile_name, owner="warmup")
        except ProfileLockedError as exc:
            with _warmup_lock:
                _warmup_runs.pop((body.profile_name, key), None)
            raise HTTPException(409, str(exc))
        threading.Thread(
            target=_warmup_worker,
            args=(body.profile_name, key, warmup_lock,
                  bool(body.headless), bool(body.seed_history)),
            daemon=True
        ).start()
        _activity_log.record(
            "dashboard", "warmup.start", body.profile_name,
            detail="%s headless=%s seed_history=%s"
            % (key, body.headless, body.seed_history))
        return {
            "status": "started",
            "profile": body.profile_name,
            "scenario": key,
            "headless": bool(body.headless),
            "seed_history": bool(body.seed_history),
        }

    @app.get("/api/warmup/status")
    def warmup_status(profile_name: str, scenario: str):
        """Return the status of a warm-up run started via POST /api/warmup/run."""
        with _warmup_lock:
            entry = _warmup_runs.get((profile_name, scenario.strip().lower()))
        if entry is None:
            raise HTTPException(404, "no warm-up run for that profile/scenario")
        return {"profile": profile_name, "scenario": scenario, **entry}

    # -- synchronizer -------------------------------------------------
    @app.post("/api/sync/start", status_code=201)
    def sync_start(body: SyncStart):
        """Start a sync session mirroring the master onto the followers.

        Refuses (409) when any named profile is already running in the GUI:
        a sync session launches its own browser instances, and two
        instances on one profile directory would collide on the browser
        lock.
        """
        names = [body.master, *(body.followers or [])]
        for _n in names:
            _require_live_profile(_n)
        with _running_lock:
            busy = [n for n in names
                    if _running.get(n, {}).get("status")
                    in LIVE_STATUSES]
        if busy:
            raise HTTPException(
                409, "profiles already running: %s; stop them first"
                % ", ".join(busy))
        # Per-profile locks (#10) for every sync participant.
        from src.profiles.locks import (
            ProfileLockedError, acquire_profile_lock)
        sync_locks = []
        try:
            for n in names:
                sync_locks.append(acquire_profile_lock(n, owner="sync"))
        except ProfileLockedError as exc:
            for lock in sync_locks:
                lock.release()
            raise HTTPException(409, str(exc))
        try:
            # Lane D integration: pass this session's locks via the
            # create() param, never the manager-global lock_map (a
            # later session overwriting the global could retarget
            # a live session's locks).
            session_id = _sync_manager.create(
                body.master, body.followers or [],
                headless=body.headless, typing_enabled=body.typing,
                lock_map={lock.profile_name: lock
                          for lock in sync_locks})
        except ValueError as exc:
            for lock in sync_locks:
                lock.release()
            raise HTTPException(400, str(exc))
        with _sync_locks_lock:
            _sync_profile_locks[session_id] = sync_locks
        threading.Thread(target=_sync_lock_reaper,
                         args=(session_id,), daemon=True,
                         name="sync-lock-reaper").start()
        _activity_log.record(
            "dashboard", "sync.start", body.master,
            detail="followers=%s headless=%s"
            % (",".join(body.followers or []), body.headless))
        _record_last_used(body.master)
        for _f in (body.followers or []):
            _record_last_used(_f)
        return {"session_id": session_id,
                "status": _sync_manager.status(session_id)}

    @app.post("/api/sync/stop")
    def sync_stop(body: SyncStop):
        """Stop a sync session and close its browsers.

        Profile locks are released only when the session thread is
        proven dead; a wedged session keeps its locks (and stays
        stoppable for retry) instead of freeing profile dirs under
        possibly-live browsers (Lane F).
        """
        try:
            final = _sync_manager.stop(body.session_id)
        except KeyError:
            # F9: even when the session is already pruned, its
            # locks must be released (reaper may not have run yet)
            # if no recorded browser survives.
            with _sync_locks_lock:
                locks = list(_sync_profile_locks.get(
                    body.session_id, []))
            if locks:
                from src.profiles.locks import (
                    browser_processes_alive, read_lock)
                if not any(browser_processes_alive(
                        read_lock(lock.profile_name) or {})
                        for lock in locks):
                    _release_sync_locks(body.session_id)
                    return {"stopped": True,
                            "status": {"state": "stopped",
                                       "session_id": body.session_id}}
            raise HTTPException(
                404, "no sync session '%s'" % body.session_id)
        if final.get("exit_unconfirmed"):
            _activity_log.record(
                "dashboard", "sync.stop_unconfirmed",
                final.get("master") or body.session_id)
            return {"stopped": False, "exit_unconfirmed": True,
                    "status": final}
        _activity_log.record("dashboard", "sync.stop",
                             final.get("master") or body.session_id)
        _release_sync_locks(body.session_id)
        return {"stopped": True, "status": final}

    @app.get("/api/sync/status")
    def sync_status(session_id: str | None = None):
        """Status of one sync session, or all sessions when omitted."""
        try:
            return _sync_manager.status(session_id)
        except KeyError:
            raise HTTPException(
                404, "no sync session '%s'" % session_id)

    @app.post("/api/sync/typing")
    def sync_typing(body: SyncTyping):
        """Enable/disable keystroke mirroring for a running session."""
        try:
            return _sync_manager.set_typing(body.session_id, body.enabled)
        except KeyError:
            raise HTTPException(
                404, "no sync session '%s'" % body.session_id)

    class SyncNavigate(BaseModel):
        session_id: str
        url: str

    @app.post("/api/sync/navigate")
    def sync_navigate(body: SyncNavigate):
        """Navigate master + followers together (E10: SyncManager.
        navigate existed with no dashboard caller)."""
        from src.agent_guard import GuardError, check_url
        try:
            url = check_url(body.url)
        except GuardError as exc:
            raise HTTPException(400, str(exc))
        try:
            _sync_manager.navigate(body.session_id, url)
        except KeyError:
            raise HTTPException(
                404, "no sync session '%s'" % body.session_id)
        except Exception as exc:
            raise HTTPException(409, "navigate failed: %s" % exc)
        return _sync_manager.status(body.session_id)

    # -- proxies ----------------------------------------------------------
    @app.get("/api/proxies")
    def list_proxies():
        """List proxies; passwords are never exposed."""
        return {"proxies": [
            {"name": p["name"], "host": p["host"], "port": p["port"],
             "type": p["type"]}
            for p in _proxy_manager.list()
        ]}

    @app.post("/api/proxies", status_code=201)
    def create_proxy(payload: dict):
        """Add a new proxy definition."""
        name = (payload.get("name") or "").strip()
        host = (payload.get("host") or "").strip()
        port = payload.get("port")
        if not name or not host or port is None:
            raise HTTPException(
                400, "name, host and port are required")
        try:
            port = int(port)
        except (TypeError, ValueError):
            raise HTTPException(400, "port must be an integer")
        try:
            proxy = _proxy_manager.add(
                name, host, port,
                username=payload.get("username") or None,
                password=payload.get("password") or None,
                ptype=payload.get("type") or "http",
            )
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        proxy.pop("password", None)
        return proxy

    @app.put("/api/proxies/{name}")
    def update_proxy(name: str, payload: dict):
        """Update a proxy definition."""
        fields = {}
        for key in ("host", "port", "username", "password", "type"):
            if key in payload and payload[key] is not None:
                fields["ptype" if key == "type" else key] = payload[key]
        if "port" in fields:
            try:
                fields["port"] = int(fields["port"])
            except (TypeError, ValueError):
                raise HTTPException(400, "port must be an integer")
        try:
            proxy = _proxy_manager.update(name, **fields)
        except KeyError:
            raise HTTPException(404, "no proxy named '%s'" % name)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        # Phase 3 / B12: propagate the edited definition to every
        # persona embedding it (launch also resolves fresh from the
        # store, so display and launch cannot diverge).
        propagated, skipped_busy = 0, []
        for persona in _profile_manager.list(include_deleted=True):
            if _persona_proxy_name(persona) == name:
                if persona.get("deleted_at") is not None:
                    continue  # restore resolves fresh from store
                if _profile_busy(persona["name"]):
                    skipped_busy.append(persona["name"])
                    continue
                try:
                    _profile_manager.update(persona["name"],
                                            proxy=dict(proxy))
                    propagated += 1
                except Exception:
                    skipped_busy.append(persona["name"])
        proxy.pop("password", None)
        proxy["profiles_updated"] = propagated
        proxy["profiles_skipped_busy"] = skipped_busy
        return proxy

    @app.delete("/api/proxies/{name}")
    def delete_proxy(name: str):
        """Delete a proxy definition."""
        # Refuse if any profile currently uses this proxy. The proxy
        # lives at the persona TOP level (Phase 4, audit §C item 9) —
        # the old nested fingerprint.proxy check never fired.
        for persona in _profile_manager.list(include_deleted=True):
            if _persona_proxy_name(persona) == name:
                raise HTTPException(
                    409, "proxy '%s' is in use by profile '%s'%s"
                    % (name, persona["name"],
                       " (in trash)" if persona.get("deleted_at")
                       else ""))
        if not _proxy_manager.delete(name):
            raise HTTPException(404, "no proxy named '%s'" % name)
        return {"deleted": True}

    @app.post("/api/proxies/bulk-delete")
    def bulk_delete_proxies(request: Request, payload: dict):
        """Delete many proxies at once. Body: {"names": [...]}.

        Skips proxies currently assigned to a profile (reported).
        """
        names = payload.get("names") or []
        if not isinstance(names, list) or not all(
                isinstance(n, str) for n in names):
            raise HTTPException(
                400, "names must be a list of strings")
        deleted, skipped = [], []
        in_use = {}
        for persona in _profile_manager.list(include_deleted=True):
            pname = _persona_proxy_name(persona)
            if pname:
                in_use[pname] = persona["name"]
        for name in names:
            name = str(name)
            if name in in_use:
                skipped.append({"name": name,
                                "reason": "in use by " + in_use[name]})
                continue
            try:
                if _proxy_manager.delete(name):
                    deleted.append(name)
                else:
                    skipped.append({"name": name, "reason": "not found"})
            except Exception as e:
                skipped.append({"name": name, "reason": str(e)[:80]})
        _activity_log.record(_actor(request), "proxies.bulk_delete",
                             detail="%d deleted" % len(deleted))
        return {"deleted": deleted, "skipped": skipped}

    @app.get("/api/proxies/pool-stats")
    def proxy_pool_stats():
        """Sticky pool health: {total, healthy, benched, pinned}."""
        return _proxy_manager.sticky_pool.pool_stats()

    @app.get("/api/proxies/pins")
    def proxy_pins():
        """All profile->proxy sticky pins."""
        return _proxy_manager.sticky_pool.pins()

    @app.post("/api/proxies/{name}/test")
    def test_proxy(request: Request, name: str):
        """Test proxy reachability and measure latency."""
        try:
            _saved = _proxy_manager.get(name)
        except KeyError:
            raise HTTPException(404, "no proxy named '%s'" % name)
        _refuse_private_probe(request, _saved.get("host"))
        return _proxy_manager.test_with_latency(name)

    @app.get("/api/fingerprint/random-ua")
    def random_ua(os: str = "windows", browser: str = "chrome"):
        """Generate a fresh random User-Agent (AdsPower shuffle button).

        Query params: os (windows/macos/linux), browser (chrome/firefox).
        Returns a new random UA on every call. Chrome versions are picked
        from recent realistic releases (like AdsPower's kernel list).
        """
        import random as _random
        try:
            from src.fingerprints.generator import (chrome_user_agent,
                                                    firefox_user_agent)
            os = os if os in ("windows", "macos", "linux") else "windows"
            if browser == "firefox":
                # Version from the installed Camoufox binary: a stale
                # shuffle range (120-135 vs installed 150+) fails the
                # launch gate, same class as the Chrome 131-135 bug.
                ua = firefox_user_agent(os)
            else:
                # Chrome UA must match the installed Chromium major:
                # a stale shuffle version (131-135 vs installed 153)
                # made every shuffled profile fail the launch gate.
                ua = chrome_user_agent(os)
            return {"user_agent": ua}
        except Exception as exc:
            raise HTTPException(500, "UA generation failed: %s" % exc)

    @app.get("/api/fingerprint/random-renderer")
    def random_renderer():
        """Pick a WebGL renderer from the OSS spoofer's known-good list.

        Uses vendor/fp-spoofer configs (browser-fingerprint-spoofer, MIT),
        not custom-generated strings.
        """
        import random as _random
        renderers = [
            "ANGLE (Intel, Intel(R) UHD Graphics 620 (0x00005916) Direct3D11 vs_5_0 ps_5_0, D3D11)",
            "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)",
            "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 (0x00002487) Direct3D11 vs_5_0 ps_5_0, D3D11)",
            "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 SUPER (0x000021C4) Direct3D11 vs_5_0 ps_5_0, D3D11)",
            "ANGLE (AMD, AMD Radeon RX 580 (0x000067DF) Direct3D11 vs_5_0 ps_5_0, D3D11)",
            "ANGLE (Intel, Intel(R) HD Graphics 630 (0x00005912) Direct3D11 vs_5_0 ps_5_0, D3D11)",
        ]
        return {"renderer": _random.choice(renderers)}

    @app.post("/api/proxies/test-custom")
    def test_custom_proxy(request: Request, payload: dict):
        """Test a custom proxy (host/port) without saving it.

        Body: {"type", "host", "port", "username", "password"}.
        Returns the check_endpoint result {"ok", "latency_ms", "exit_ip",
        "error", "detected_type"}.

        This used to be a bare TCP connect, which reported green for
        endpoints that accept connections but cannot proxy any traffic —
        the profile editor showed "✓ OK" for dead proxies. It now runs
        the real protocol test like every other proxy check.
        """
        payload = payload or {}
        host = (payload.get("host") or "").strip()
        try:
            port = int(payload.get("port", 0))
        except (ValueError, TypeError):
            port = 0
        if not host or not (1 <= port <= 65535):
            raise HTTPException(400, "valid host and port required")
        _refuse_private_probe(request, host)
        ptype = (payload.get("type") or "http").strip().lower()
        username = (payload.get("username") or "").strip()
        password = payload.get("password") or ""
        auth = f"{username}:{password}" if username else ""
        return _proxy_manager.check_endpoint(host, port, ptype,
                                             timeout=10, auth=auth)

    @app.post("/api/proxies/fetch-free")
    def fetch_free_proxies(request: Request, payload: dict = None):
        """Fetch free proxies for TESTING and add working ones.
        Body: {"max": 20}. WARNING: free proxies are unreliable and
        often flagged — testing only, never for production/client use.
        """
        from src.proxy.free_fetcher import fetch_and_test
        max_n = (payload or {}).get("max", 20)
        try:
            max_n = max(1, min(int(max_n), 50))
        except (TypeError, ValueError):
            raise HTTPException(400, "max must be an integer")
        working = fetch_and_test(max_proxies=max_n)
        added = []
        existing = {p["name"] for p in _proxy_manager.list()}
        n = 1
        for p in working:
            while f"free-{n}" in existing:
                n += 1
            name = f"free-{n}"
            n += 1
            try:
                _proxy_manager.add(name, p["host"], p["port"],
                                   ptype=p["type"])
                existing.add(name)
                added.append({"name": name, **p})
            except ValueError:
                pass
        _activity_log.record(_actor(request), "proxy.fetch_free",
                             detail="%d added" % len(added))
        return {"added": added, "count": len(added),
                "verified": True,
                "verification": "proxy protocol + exit IP",
                "warning": "Free proxies are for testing only; "
                           "only protocol-verified ones were added."}

    # ------------------------------------------------------------------
    # Extensions (per-profile)
    # ------------------------------------------------------------------
    @app.get("/api/profiles/{name}/extensions")
    def list_extensions(name: str, request: Request = None):
        """List extensions installed for a profile."""
        _require_live_profile(name)
        from src.extensions.manager import list_extensions as _list
        try:
            items = _list(name)
        except ValueError as exc:
            raise HTTPException(409, str(exc))
        if _request_role(request) == "viewer":
            # Shape for viewer: no local dir/filename paths (D8).
            items = [{k: i.get(k) for k in
                      ("name", "enabled", "engine", "version",
                       "manifest_version")} for i in items]
        return {"extensions": items}

    @app.post("/api/profiles/{name}/extensions")
    async def upload_extension(name: str, file: UploadFile = File(...)):
        """Upload a .crx/.zip/.xpi extension (extracted at upload, #8)."""
        _require_live_profile(name)
        _require_not_busy(name)
        filename = file.filename or "extension"
        ext = os.path.splitext(filename)[1].lower()
        if ext not in (".crx", ".zip", ".xpi"):
            raise HTTPException(
                400, "only .crx, .zip and .xpi files are supported")
        import tempfile
        from src.extensions.manager import add_extension as _add
        _MAX_EXT_UPLOAD = 200 * 1024 * 1024
        with tempfile.NamedTemporaryFile(
                suffix=ext, delete=False) as tmp:
            written = 0
            while True:
                chunk = file.file.read(1024 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                if written > _MAX_EXT_UPLOAD:
                    tmp.close()
                    os.unlink(tmp.name)
                    raise HTTPException(
                        413, "extension package too large")
                tmp.write(chunk)
            tmp_path = tmp.name
        try:
            # Manifest name wins; filename stem is only a fallback
            # inside add_extension (C12).
            item = _add(name, tmp_path)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        except OSError as exc:
            raise HTTPException(500, "extension install failed: %s" % exc)
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        return item

    @app.delete("/api/profiles/{name}/extensions/{ext_name}")
    def delete_extension(name: str, ext_name: str):
        """Remove an extension from a profile."""
        _require_live_profile(name)
        _require_not_busy(name)
        from src.extensions.manager import remove_extension as _remove
        try:
            _remove(name, ext_name)
        except ValueError as exc:
            raise HTTPException(404, str(exc))
        return {"deleted": True}

    @app.post("/api/profiles/{name}/extensions/{ext_name}/toggle")
    def toggle_extension(name: str, ext_name: str, payload: dict):
        """Enable/disable an extension. Body: {"enabled": bool}."""
        _require_live_profile(name)
        _require_not_busy(name)
        if "enabled" in payload and not isinstance(
                payload["enabled"], bool):
            raise HTTPException(
                422, "enabled must be a JSON boolean")
        from src.extensions.manager import set_enabled as _set
        try:
            _set(name, ext_name, payload.get("enabled", True))
        except ValueError as exc:
            raise HTTPException(404, str(exc))
        return {"updated": True}

    # -- proxy scraper (dedicated page) ----------------------------------
    @app.post("/api/scraper/fetch")
    def scraper_fetch(payload: dict):
        """Fetch verified free proxies for the warm-up tier.

        Body: {"limit": 20, "types": ["http","socks5"], "countries": ["US"],
               "anonymity": "elite", "google_only": true,
               "no_datacenter": true, "max_latency": 2000}.
        STANDING RULE: warm-up/testing only, never for real Gmail sessions.
        """
        limit = payload.get("limit", 20)
        try:
            limit = max(1, min(int(limit), 500))
        except (TypeError, ValueError):
            limit = 20
        types = payload.get("types") or None
        if types is not None:
            if not isinstance(types, list) or not all(
                    isinstance(t, str) for t in types):
                raise HTTPException(400, "types must be a list of strings")
            types = [t.lower() for t in types
                     if t.lower() in ("http", "socks4", "socks5")]
            types = types or None
        countries = payload.get("countries") or None
        if countries is not None:
            if not isinstance(countries, list) or not all(
                    isinstance(c, str) for c in countries):
                raise HTTPException(
                    400, "countries must be a list of strings")
            countries = [c.upper()[:2] for c in countries if c.strip()]
            countries = countries or None
        def _scraper_int(v):
            try:
                return int(v or 0)
            except (TypeError, ValueError):
                raise HTTPException(400, "max_latency must be an integer")
        anonymity = str(payload.get("anonymity") or "").lower()
        if anonymity not in ("elite", "anonymous", "transparent"):
            anonymity = ""
        try:
            proxies = _proxy_manager.fetch_warmup_proxies(
                limit=limit, types=types, countries=countries,
                anonymity=anonymity,
                google_only=bool(payload.get("google_only")),
                no_datacenter=bool(payload.get("no_datacenter")),
                max_latency=_scraper_int(payload.get("max_latency")))
        except ImportError:
            raise HTTPException(500, "proxy-scraper-cli not installed")
        except (ConnectionError, ValueError) as e:
            raise HTTPException(502, str(e))
        return {"proxies": proxies, "count": len(proxies),
                "warning": "Warm-up/testing tier only — never for real Gmail sessions."}

    @app.get("/api/scraper/stats")
    def scraper_stats():
        """Hourly feed totals: max extractable proxies + breakdowns."""
        try:
            return _proxy_manager.warmup_feed_stats()
        except ConnectionError as e:
            raise HTTPException(502, str(e))

    @app.post("/api/scraper/bulk-check")
    def scraper_bulk_check(request: Request, payload: dict):
        """Test a pasted list of proxies in bulk.

        Body: {"proxies": ["host:port", "socks5://host:port", ...],
               "timeout": 10}. Lines: host:port, type://host:port,
        host:port:user:pass. STANDING RULE: warm-up/testing only.
        """
        lines = payload.get("proxies") or []
        if isinstance(lines, str):
            lines = lines.splitlines()
        if not isinstance(lines, list) or not all(
                isinstance(x, str) for x in lines):
            raise HTTPException(400, "proxies must be a list of strings")
        lines = lines[:500]
        dropped_private = 0
        if _request_role(request) != "admin":
            from src.agent_guard import is_private_host
            import re as _re
            kept = []
            for line in lines:
                host = None
                m = _re.search(r"\[([^\]]+)\]:\d+", line)
                if m:
                    host = m.group(1)
                else:
                    m = _re.search(
                        r"(?:://)?(?:[^@/]+@)?([^:/\s]+):\d+", line)
                    host = m.group(1) if m else None
                if host and is_private_host(host):
                    dropped_private += 1
                    continue
                kept.append(line)
            lines = kept
        try:
            timeout = max(3, min(int(payload.get("timeout") or 10), 30))
        except (TypeError, ValueError):
            timeout = 10
        results = _proxy_manager.bulk_check_proxies(lines, timeout=timeout)
        working = [r for r in results if r.get("ok") and not r.get("error")]
        return {"results": results, "total": len(results),
                "working": len(working),
                "dropped_private": dropped_private,
                "warning": "Warm-up/testing tier only — never for real Gmail sessions."}

    @app.post("/api/scraper/check")
    def scraper_check(request: Request, payload: dict):
        """Health-check one scraped proxy endpoint. Body: {host, port, type}."""
        host = (payload.get("host") or "").strip()
        try:
            port = int(payload.get("port", 0))
        except (TypeError, ValueError):
            port = 0
        if not host or not (1 <= port <= 65535):
            raise HTTPException(400, "host and valid port required")
        _refuse_private_probe(request, host)
        ptype = (payload.get("type") or "http").strip().lower()
        return _proxy_manager.check_endpoint(host, port, ptype)

    @app.post("/api/scraper/save")
    def scraper_save(request: Request, payload: dict):
        """Save checked proxies into the proxy store. Body: {"proxies": [...]}.

        Lane C: name allocation must skip names already in the
        store (``n = len(existing)`` regenerated e.g. ``scraped-2``
        after ``scraped-1`` was deleted, so the save silently
        skipped everything); proxy auth in the payload is preserved
        (dropping it stored an authenticated proxy credential-free,
        to 407 at use time — invalid auth skips the item instead of
        saving it bare); malformed items skip instead of 500ing the
        whole batch. Role/private-host rules unchanged: viewer is
        refused by the middleware, member private hosts skip,
        admin keeps full local use.
        """
        items = payload.get("proxies", [])
        if items is None:
            items = []
        if not isinstance(items, list):
            raise HTTPException(400, "proxies must be a list")
        items = items[:100]
        added, skipped = [], []
        existing = {p["name"] for p in _proxy_manager.list()}
        n = 1
        for p in items:
            if not isinstance(p, dict):
                skipped.append(p)
                continue
            host = p.get("host")
            host = host.strip() if isinstance(host, str) else ""
            raw_port = p.get("port", 0)
            if isinstance(raw_port, bool):
                skipped.append(p)
                continue
            try:
                port = int(raw_port)
            except (TypeError, ValueError):
                skipped.append(p)
                continue
            if not host or not (1 <= port <= 65535):
                skipped.append(p)
                continue
            if _request_role(request) != "admin":
                from src.agent_guard import is_private_host
                if is_private_host(host):
                    skipped.append(p)
                    continue
            while "scraped-%d" % n in existing:
                n += 1
            name = "scraped-%d" % n
            try:
                _proxy_manager.add(
                    name, host, port,
                    username=p.get("username") or None,
                    password=p.get("password") or None,
                    ptype=str(p.get("type") or "http").strip().lower())
                existing.add(name)
                n += 1
                added.append(name)
            except ValueError:
                skipped.append(p)
        _activity_log.record(_actor(request), "scraper.save",
                             detail="%d saved" % len(added))
        return {"added": added, "skipped": len(skipped)}

    @app.post("/api/proxies/bulk-import")
    def bulk_import_proxies(payload: dict):
        """Bulk import proxies from text lines.

        Body: {"text": "host:port:user:pass\n...", "type": "http"}.
        Lines may be host:port, host:port:user:pass (password may
        contain ':'), or type://host:port:user:pass. Names
        auto-generated as proxy-N. Phase 3 / B12: error entries are
        line-number + reason only — raw lines (credentials) are
        never echoed; ssh:// is rejected explicitly; https stays
        https.
        """
        text = payload.get("text") or ""
        default_type = (payload.get("type") or "http").lower()
        if default_type not in ("http", "https", "socks5", "socks4"):
            raise HTTPException(400, "bad proxy type '%s'" % default_type)
        import re
        added, skipped, errors = [], 0, []
        existing = {p["name"] for p in _proxy_manager.list()}
        n = 1
        for lineno, raw_line in enumerate(text.splitlines(), 1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            ptype = default_type
            m = re.match(r"^([a-z0-9]+)://(.+)$", line, re.I)
            if m:
                scheme = m.group(1).lower()
                if scheme not in ("http", "https", "socks5", "socks4"):
                    errors.append({"line": lineno,
                                   "error": "unsupported scheme '%s'"
                                            % scheme})
                    continue
                ptype = scheme
                line = m.group(2)
            # user:pass@host:port form
            username = password = None
            if "@" in line:
                auth, line = line.rsplit("@", 1)
                username, _, password = auth.partition(":")
                username = username or None
                password = password or None
                parts = line.split(":")
                if len(parts) != 2:
                    errors.append({"line": lineno,
                                   "error": "invalid format"})
                    continue
                host, port_s = parts[0].strip(), parts[1].strip()
            else:
                parts = line.split(":")
                if len(parts) < 2:
                    errors.append({"line": lineno,
                                   "error": "invalid format"})
                    continue
                host, port_s = parts[0].strip(), parts[1].strip()
                if len(parts) > 2:
                    username = parts[2].strip() or None
                    # Colon-containing passwords kept whole (B12).
                    password = ":".join(parts[3:]).strip() \
                        if len(parts) > 3 else None
                    password = password or None
            try:
                port = int(port_s)
            except ValueError:
                errors.append({"line": lineno,
                               "error": "port is not a number"})
                continue
            while f"proxy-{n}" in existing:
                n += 1
            name = f"proxy-{n}"
            n += 1
            try:
                _proxy_manager.add(name, host, port,
                                   username=username,
                                   password=password,
                                   ptype=ptype)
                existing.add(name)
                added.append(name)
            except ValueError as exc:
                skipped += 1
                errors.append({"line": lineno,
                               "error": str(exc)[:120]})
        return {"added": added, "skipped": skipped,
                "errors": errors[:20], "error_count": len(errors)}

    # -- bulk import ------------------------------------------------------
    @app.post("/api/bulk/import")
    async def bulk_import_endpoint(file: UploadFile = File(...),
                                  client_tag: str | None = Form(None),
                                  template: str | None = Form(None),
                                  dry_run: str | None = Form(None)):
        """Import profiles from an uploaded CSV file.

        ``file`` is the CSV upload; ``client_tag`` (optional form field) is
        the default tag for rows that leave the column blank.
        ``dry_run=true`` returns the per-row preview (#17) and creates
        nothing.
        """
        data = await file.read(10 * 1024 * 1024 + 1)
        if len(data) > 10 * 1024 * 1024:
            raise HTTPException(413, "CSV too large (max 10 MB)")
        tmp_path = None
        try:
            import tempfile
            fd, tmp_path = tempfile.mkstemp(suffix=".csv",
                                            prefix="gui-import-")
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            if str(dry_run).lower() in ("1", "true", "yes"):
                from src.bulk.importer import bulk_import_preview
                return bulk_import_preview(
                    tmp_path, client_tag=client_tag or None,
                    template=template or None,
                    profile_manager=_profile_manager,
                    proxy_manager=_proxy_manager)
            result = bulk_import(
                tmp_path, client_tag=client_tag or None,
                template=template or None,
                profile_manager=_profile_manager,
                proxy_manager=_proxy_manager)
        finally:
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
        return {"created": result.get("created", 0),
                "skipped": result.get("skipped", []),
                "errors": result.get("errors", [])}

    @app.post("/api/profiles/export")
    def export_profiles(request: Request, body: dict):
        """Export profiles as JSON.

        Default export carries NO session secrets (C5: it used to
        be a plaintext credential bundle labelled backup/sharing).
        ``include_cookies: true`` (admin only) adds cookie_json
        with an explicit warning field; the real session backup is
        the encrypted profile backup. Missing/duplicate names are
        reported, never silently omitted/duplicated (C11). TOTP is
        never carried and the result says so.
        """
        from fastapi.responses import JSONResponse
        if "include_cookies" in body and not isinstance(
                body["include_cookies"], bool):
            raise HTTPException(
                422, "include_cookies must be a JSON boolean")
        include_cookies = body.get("include_cookies", False)
        if include_cookies and _request_role(request) != "admin":
            raise HTTPException(
                403, "administrators only: export with cookies")
        names = body.get("names") or []
        if isinstance(names, str) or not isinstance(names, list):
            raise HTTPException(400, "names must be a list")
        profiles, missing, duplicates = [], [], []
        if body.get("all"):
            profiles = _profile_manager.list()
        else:
            seen = set()
            for n in names:
                if n in seen:
                    duplicates.append(n)
                    continue
                seen.add(n)
                try:
                    persona = _profile_manager.get(n)
                except KeyError:
                    missing.append(n)
                    continue
                if persona.get("deleted_at") is not None:
                    missing.append(n)
                    continue
                profiles.append(persona)
        clean = []
        for p in profiles:
            pc = _allowlist_persona(p)
            if include_cookies and p.get("cookie_json"):
                pc["cookie_json"] = p["cookie_json"]
            clean.append(pc)
        _activity_log.record(_actor(request), "profile.export",
                             detail="%d profiles" % len(clean))
        out = {
            "exported_at": time.time(),
            "count": len(clean),
            "profiles": clean,
            "missing": missing,
            "duplicates": duplicates,
            "includes_cookies": include_cookies,
            "totp_carried": False,
            "note": "profile settings only; browser session "
                    "(cookies/logins) lives in the profile folder "
                    "— use an encrypted profile backup for that",
        }
        if include_cookies:
            out["warning"] = ("this file contains live session "
                              "cookies in plaintext; treat it as a "
                              "credential")
        return JSONResponse(out)

    @app.post("/api/profiles/import", status_code=201)
    def import_profiles(request: Request, body: dict):
        """Import profiles from a JSON export.

        Per-item validation with reasons (C11): a malformed row
        never 500s the batch or silently skips; engine aliases
        normalize; tags/startup_urls type-check; unknown fields are
        dropped by the same allowlist export uses; proxy name
        collisions report ``proxy_renamed`` (C8); cookie_json is
        stored pending and applies at first launch (C5).
        """
        items = body.get("profiles")
        if not isinstance(items, list):
            raise HTTPException(400, "profiles must be a list")
        created, skipped, errors = [], [], []
        for item in items:
            if not isinstance(item, dict):
                errors.append({"name": None,
                               "error": "entry is not an object"})
                continue
            name = item.get("name")
            if not isinstance(name, str) or not name.strip():
                errors.append({"name": name,
                               "error": "missing profile name"})
                continue
            name = name.strip()
            try:
                _paths.validate_profile_name(name)
            except ValueError as exc:
                errors.append({"name": name, "error": str(exc)})
                continue
            try:
                existing = _profile_manager.get(name)
                if existing.get("deleted_at") is None:
                    skipped.append({"name": name,
                                    "reason": "already exists"})
                    continue
                skipped.append({"name": name,
                                "reason": "name is in trash; restore "
                                          "or purge it first"})
                continue
            except KeyError:
                pass
            # Type checks before any side effect.
            bad = None
            for key in ("tags", "startup_urls"):
                if item.get(key) is not None and (
                        isinstance(item[key], str)
                        or not isinstance(item[key], list)
                        or not all(isinstance(x, str)
                                   for x in item[key])):
                    bad = "%s must be a list of strings" % key
            if bad:
                errors.append({"name": name, "error": bad})
                continue
            if item.get("startup_urls"):
                try:
                    item["startup_urls"] = _check_startup_urls(
                        item["startup_urls"],
                        _request_role(request))
                except HTTPException as exc:
                    errors.append({"name": name,
                                   "error": str(exc.detail)})
                    continue
            try:
                from src.engines import normalize_engine_name
                engine = normalize_engine_name(
                    item.get("engine") or "camoufox")
            except ValueError as exc:
                errors.append({"name": name, "error": str(exc)})
                continue
            if item.get("os", "windows") not in _VALID_OS:
                errors.append({"name": name,
                               "error": "unknown os %r" % item.get("os")})
                continue
            if item.get("cookie_json") and \
                    _request_role(request) != "admin":
                errors.append({"name": name, "error":
                               "administrators only: cookie_json"})
                continue
            group_name = item.get("group_name")
            if group_name is not None and group_name not in [
                    g["name"] for g in _profile_manager.list_groups()]:
                errors.append({"name": name, "error":
                               "group '%s' not found" % group_name})
                continue
            # Allowlist import fields (unknown/secret-shaped keys
            # never land in fingerprint_json). Identity overrides
            # (validator_override/canvas_seed) are NOT importable:
            # they defeat the fingerprint validator / pin a canvas
            # identity the generator never drew.
            allowed = {k: item[k] for k in _PERSONA_PUBLIC_KEYS
                       if k in item
                       and k not in ("validator_override",
                                     "canvas_seed")}
            made = False
            try:
                proxy, proxy_renamed = _resolve_import_proxy(item, name)
                overrides = _persona_flat_fields(allowed)
                _profile_manager.create(
                    name,
                    os=item.get("os", "windows"),
                    proxy=proxy,
                    client_tag=item.get("client_tag"),
                    template=item.get("template"),
                    engine=engine,
                    tags=item.get("tags") or None,
                    **overrides,
                    **{k: item[k] for k in
                       ("platform_acct", "remark", "group_name",
                        "startup_urls", "cookie_json")
                       if item.get(k) is not None})
                made = True
                _pin_proxy_for_profile(name, proxy)
                entry = {"name": name}
                if proxy_renamed:
                    entry["proxy_renamed"] = proxy_renamed
                if item.get("cookie_json"):
                    entry["cookie_apply"] = "pending first launch"
                entry["totp_carried"] = False
                created.append(entry)
            except Exception as exc:
                if made:
                    _profile_manager.delete(name, permanent=True)
                errors.append({"name": name, "error": str(exc)})
        _activity_log.record(_actor(request), "profile.import",
                             detail="%d created" % len(created))
        return {"created": created, "skipped": skipped,
                "errors": errors}

    # -- trash (soft delete) ------------------------------------------------
    @app.get("/api/trash")
    def list_trash():
        """List trashed (soft-deleted) profiles."""
        return {"trash": [_profile_view(p) for p in
                          _profile_manager.list_trash()]}

    @app.post("/api/trash/{name}/restore")
    def restore_profile(request: Request, name: str):
        """Restore a trashed profile."""
        _require_not_busy(name)
        if not _profile_manager.restore(name):
            raise HTTPException(404, "no trashed profile '%s'" % name)
        _activity_log.record(_actor(request), "profile.restore", name)
        return {"restored": True}

    @app.delete("/api/trash/{name}")
    def purge_profile(request: Request, name: str):
        """Permanently delete a TRASHED profile (never a live one)."""
        _require_not_busy(name)
        try:
            persona = _profile_manager.get(name)
        except KeyError:
            raise HTTPException(404, "no trashed profile '%s'" % name)
        if persona.get("deleted_at") is None:
            raise HTTPException(
                409, "profile '%s' is live, not in trash; "
                     "delete it first" % name)
        if not _profile_manager.delete(name, permanent=True):
            raise HTTPException(404, "no trashed profile '%s'" % name)
        _activity_log.record(_actor(request), "profile.purge", name)
        return {"deleted": True}

    @app.post("/api/trash/purge")
    def purge_old_trash(request: Request):
        """Permanently delete trash older than 30 days."""
        count = _profile_manager.purge_trash(older_than_days=30)
        return {"purged": count}

    # -- global preferences -----------------------------------------------
    # Phase 1 / D2+C3: preferences are an ALLOWLIST, not a dump of
    # the settings table. The old blocklist (drop *_enc/*password*)
    # leaked the plaintext AdsPower API key to the viewer role and
    # let any member write security settings (enable the
    # unauthenticated AdsPower facade, repoint its base URL so the
    # stored key is sent to an attacker server). Now:
    #   * GET returns only the UI-default keys below, to any role;
    #   * POST accepts only those keys from member/admin (viewer is
    #     read-only already), plus the two admin-only AdsPower keys;
    #   * adspower_api_key is write-only here and stored
    #     Fernet-encrypted; adspower_base_url must be loopback;
    #   * the facade toggle (adspower_compat_enabled) and every
    #     other setting are NOT settable here at all — the toggle
    #     has its dedicated admin endpoint.
    _PREFERENCE_KEYS = frozenset({
        "default_engine", "default_os", "default_timezone_mode",
        "default_language_mode", "default_startup_urls",
        "default_dns_mode",
    })
    _PREFERENCE_ADMIN_KEYS = frozenset({
        "adspower_api_key", "adspower_base_url",
        # Agent-guard widening (lane7 F7): admin-only dashboard
        # control instead of env-only; env still overrides.
        "agent_upload_dirs", "agent_upload_extensions",
        "agent_allow_private",
    })
    _PREFERENCE_ADMIN_READABLE = frozenset({
        "adspower_base_url", "agent_upload_dirs",
        "agent_upload_extensions", "agent_allow_private",
    })

    @app.get("/api/preferences")
    def get_preferences(request: Request):
        """Global defaults (allowlisted; admin also sees the
        agent-guard/base-url settings, never the API key)."""
        keys = set(_PREFERENCE_KEYS)
        if _request_role(request) == "admin":
            keys |= _PREFERENCE_ADMIN_READABLE
        prefs = {k: v for k, v in _profile_manager.all_settings().items()
                 if k in keys}
        return {"preferences": prefs}

    # -- update check -----------------------------------------------------
    @app.get("/api/update-check")
    def update_check():
        """Compare local HEAD with GitHub main (Phase 5 / E16).

        Honest semantics: a different remote SHA is reported as
        ``differs`` — it is not proof of "newer" (a rollback also
        differs). ``update_available`` is only claimed when the
        remote commit is a descendant of local HEAD per the GitHub
        compare API; anything unverifiable stays ``differs`` with a
        note. Dirty/ZIP installs are labelled via the build line.
        Best-effort: never raises.
        """
        from src.build_info import get_build_commit
        build = get_build_commit()
        local_sha = ""
        try:
            import subprocess
            out = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                capture_output=True, text=True, timeout=5,
                cwd=os.path.dirname(os.path.dirname(
                    os.path.abspath(__file__))),
            )
            local_sha = out.stdout.strip()
        except Exception:
            pass
        remote_sha = ""
        relation = "unknown"
        try:
            import urllib.request, json as _json
            base = ("https://api.github.com/repos/"
                    "gta6mapx/antidetect-browser-backup")
            headers = {"User-Agent": "antidetect-browser"}
            with urllib.request.urlopen(
                    urllib.request.Request(base + "/commits/main",
                                           headers=headers),
                    timeout=8) as resp:
                remote_sha = _json.load(resp)["sha"]
            if local_sha and remote_sha:
                if local_sha == remote_sha:
                    relation = "same"
                else:
                    with urllib.request.urlopen(
                            urllib.request.Request(
                                base + "/compare/%s...%s"
                                % (local_sha, remote_sha),
                                headers=headers),
                            timeout=8) as resp:
                        status = _json.load(resp).get("status", "")
                    relation = {"ahead": "remote_newer",
                                "behind": "local_newer",
                                "diverged": "diverged"}.get(
                                    status, "differs")
        except Exception:
            pass
        return {
            "build": build,
            "local": local_sha[:7],
            "remote": remote_sha[:7],
            "relation": relation,
            "differs": bool(local_sha and remote_sha
                            and local_sha != remote_sha),
            "update_available": relation == "remote_newer",
            "note": ("run pc\\update.bat with the dashboard closed"
                     if relation == "remote_newer" else
                     "local build differs from GitHub main "
                     "(rollback or local changes)"
                     if relation in ("local_newer", "diverged",
                                     "differs") else ""),
        }

    @app.post("/api/preferences")
    async def set_preferences(request: Request):
        """Save global defaults. Body: {"preferences": {key: value}}.

        Allowlist-enforced (see above): unknown/security keys are
        refused loudly (nothing is saved), AdsPower keys are
        admin-only, the API key is stored encrypted and never
        returned, and the base URL must be loopback.
        """
        body = await request.json()
        prefs = body.get("preferences") or {}
        if not isinstance(prefs, dict):
            raise HTTPException(400, "preferences must be an object")
        role = _request_role(request)
        refused = [k for k in prefs
                   if k not in _PREFERENCE_KEYS
                   and k not in _PREFERENCE_ADMIN_KEYS]
        if refused:
            raise HTTPException(
                403, "preference key(s) not settable here: %s"
                % ", ".join(sorted(str(k) for k in refused)))
        admin_keys = [k for k in prefs if k in _PREFERENCE_ADMIN_KEYS]
        if admin_keys and role != "admin":
            raise HTTPException(
                403, "administrators only: %s"
                % ", ".join(sorted(admin_keys)))
        # Validate EVERYTHING before saving ANYTHING (partial-save
        # lied: a 400 after earlier keys persisted).
        prepared = {}
        for key, value in prefs.items():
            text = "" if value is None else str(value)
            if key == "adspower_api_key":
                if not text:
                    continue  # blank = keep stored key (lane1)
                from src.security.crypto import encrypt_str
                text = "enc:" + encrypt_str(text)
            elif key == "agent_allow_private":
                if isinstance(value, bool):
                    text = "1" if value else "0"
                elif text.lower() in ("1", "true", "yes"):
                    text = "1"
                elif text.lower() in ("0", "false", "no", ""):
                    text = "0"
                else:
                    raise HTTPException(
                        400, "agent_allow_private must be boolean")
            elif key in ("agent_upload_dirs",
                         "agent_upload_extensions"):
                if len(text) > 4096:
                    raise HTTPException(400, "%s too long" % key)
            elif key == "adspower_base_url":
                if text:
                    from urllib.parse import urlsplit
                    parts = urlsplit(text)
                    if parts.scheme not in ("http", "https") \
                            or parts.hostname not in (
                                "127.0.0.1", "localhost", "::1") \
                            or parts.username or parts.password:
                        raise HTTPException(
                            400, "adspower_base_url must be a "
                                 "loopback http(s) URL")
            elif key == "default_os" and text and text not in _VALID_OS:
                raise HTTPException(400, "default_os must be one of %s"
                                    % (list(_VALID_OS),))
            elif key == "default_engine" and text:
                try:
                    from src.engines import normalize_engine_name
                    text = normalize_engine_name(text)
                except ValueError as exc:
                    raise HTTPException(400, str(exc))
            elif key == "default_dns_mode" and text and \
                    text not in ("auto", "doh", "proxy"):
                raise HTTPException(
                    400, "default_dns_mode must be auto|doh|proxy")
            elif key in ("default_timezone_mode",
                         "default_language_mode") and text and \
                    text not in ("ip", "real", "custom"):
                raise HTTPException(
                    400, "%s must be ip|real|custom" % key)
            elif key == "default_startup_urls" and text:
                from src.agent_guard import GuardError, check_url
                urls = [u.strip() for u in
                        text.replace("\n", ";").split(";") if u.strip()]
                try:
                    urls = [check_url(u) for u in urls]
                except GuardError as exc:
                    raise HTTPException(400, str(exc))
                text = ";".join(urls)
            prepared[key] = text
        for key, text in prepared.items():
            _profile_manager.set_setting(key, text)
        _activity_log.record(_actor(request), "preferences.save", "")
        return {"saved": True}

    # -- migration: import profiles from other anti-detect browsers -------
    @app.post("/api/migrate/adspower")
    async def migrate_adspower_endpoint(file: UploadFile = File(...),
                                       source: str | None = Form(None)):
        """Import profiles from an AdsPower/GoLogin/Multilogin JSON export.

        ``file`` is the JSON upload (a dump of the AdsPower Local API
        ``{"data": {"list": [...]}}`` response, a plain list, or a
        hand-built file). ``source`` (optional form field, ``"adspower"``
        or ``"gologin"``) selects the importer; both share the same
        tolerant field aliasing, the choice only documents intent.
        """
        from src.migrate import import_adspower, import_gologin
        data = await file.read(20 * 1024 * 1024 + 1)
        if len(data) > 20 * 1024 * 1024:
            raise HTTPException(413, "export file too large")
        tmp_path = None
        try:
            import tempfile
            fd, tmp_path = tempfile.mkstemp(suffix=".json",
                                            prefix="gui-migrate-")
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            importer = (import_gologin
                        if (source or "").lower() == "gologin"
                        else import_adspower)
            try:
                result = importer(
                    tmp_path, profile_manager=_profile_manager,
                    proxy_manager=_proxy_manager)
            except ValueError as exc:
                raise HTTPException(400, "invalid export: %s" % exc)
        finally:
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
        return {"created": result.get("created", 0),
                "skipped": result.get("skipped", []),
                "errors": result.get("errors", []),
                "issues": result.get("issues", {})}

    # -- migration: FULL session import from a live AdsPower app --------
    @app.get("/api/migrate/adspower/profiles")
    def migrate_adspower_profiles():
        """List the profiles of the AdsPower app running on this PC.

        Powers the "Live AdsPower (full session)" pane of the migrate
        modal. 502 with a plain-language message when AdsPower is not
        reachable (not open / Local API off).
        """
        from src.migrate.full_session import (
            FullSessionError, list_adspower_profiles)
        try:
            profiles = list_adspower_profiles(
                profile_manager=_profile_manager)
        except FullSessionError as exc:
            raise HTTPException(502, str(exc))
        return {"profiles": profiles}

    class FullSessionImportBody(BaseModel):
        """Body for POST /api/migrate/adspower/full-session."""

        profile_id: str | None = None
        profile_no: str | None = None

    @app.post("/api/migrate/adspower/full-session")
    def migrate_adspower_full_session(request: Request,
                                      body: FullSessionImportBody):
        """Import one live AdsPower profile, logins + open tabs included.

        Returns a counts-only summary. 409 when a profile with the same
        name already exists here (imports never overwrite), 404 when
        the id/no is unknown to AdsPower, 502 when AdsPower is
        unreachable or a stage fails.
        """
        from src.migrate.full_session import (
            AdsPowerProfileNotFoundError, FullSessionError,
            ProfileExistsError, run_full_session_import)
        ref = body.profile_id or body.profile_no
        if not ref:
            raise HTTPException(400, "profile_id is required")
        try:
            result = run_full_session_import(
                ref, profile_manager=_profile_manager,
                proxy_manager=_proxy_manager)
        except ProfileExistsError as exc:
            raise HTTPException(409, str(exc))
        except AdsPowerProfileNotFoundError as exc:
            raise HTTPException(404, str(exc))
        except FullSessionError as exc:
            raise HTTPException(502, str(exc))
        _activity_log.record(
            _actor(request), "profile.import_full_session",
            result["profile"],
            detail="%d tabs, %d cookies, %d sites"
                   % (result["tabs"], result["cookies"],
                      result["origins"]))
        return result

    # -- cookies: import/export a profile's live cookie jar ---------------
    @app.post("/api/cookies/export")
    def cookies_export_endpoint(body: CookieExportRequest):
        """Export a profile's cookies; needs the Camoufox binary.

        Body: ``{"profile": name, "fmt": "cookie-editor"|"netscape"|
        "playwright"}``. Returns ``{"path": ...}``; the profile is launched
        headless, so this refuses (409) when the browser binary is missing.
        """
        from src.cookies.manager import export_cookies
        result = export_cookies(body.profile, fmt=body.fmt or "cookie-editor")
        if isinstance(result, dict) and result.get("error"):
            raise HTTPException(409, result["error"])
        from src.cookies.manager import count_exported_cookies
        count = count_exported_cookies(result)
        return {"path": result, "cookie_count": count,
                "warning": ("export contains 0 cookies — the "
                            "profile may never have been logged in"
                            if count == 0 else None)}

    @app.post("/api/migrate/adspower/txt-session")
    async def migrate_adspower_txt_session(
            file: UploadFile = File(...),
            profile_name: str | None = Form(None),
            engine: str | None = Form(None)):
        """AdsPower free-plan .txt session import (#3).

        Counts-only result; ``format_proven`` stays False until a real
        free-plan export pins the parser format.
        """
        from src.migrate.adspower_txt import import_adspower_txt_session
        data = await file.read(20 * 1024 * 1024 + 1)
        if len(data) > 20 * 1024 * 1024:
            raise HTTPException(413, "session file too large (20 MB)")
        text = data.decode("utf-8", "replace")
        import asyncio
        try:
            result = await asyncio.get_running_loop().run_in_executor(
                None, lambda: import_adspower_txt_session(
                    text, profile_manager=_profile_manager,
                    profile_name=profile_name or None,
                    engine=engine or None))
        except ValueError as exc:
            raise HTTPException(422, str(exc))
        return result

    @app.post("/api/cookies/import")
    async def cookies_import_endpoint(file: UploadFile = File(...),
                                      profile: str = Form(...),
                                      clear: bool = Form(False)):
        """Import cookies into a profile's cookie jar.

        ``file`` is the cookie file (Cookie-Editor JSON, Playwright
        storage-state, or Netscape ``cookies.txt`` — auto-detected);
        ``profile`` names the target profile; ``clear`` (form bool)
        empties the jar first when true.
        """
        from src.cookies.manager import import_cookies
        data = await file.read(20 * 1024 * 1024 + 1)
        if len(data) > 20 * 1024 * 1024:
            raise HTTPException(413, "cookie file too large (20 MB)")
        tmp_path = None
        try:
            import tempfile
            fd, tmp_path = tempfile.mkstemp(suffix=".cookies",
                                            prefix="gui-cookies-")
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            # import_cookies launches a browser through the Playwright
            # Sync API, which refuses to run on the event-loop thread
            # ("Sync API inside the asyncio loop") -- offload the whole
            # call to a worker thread, where no loop is running.
            import asyncio
            result = await asyncio.get_running_loop().run_in_executor(
                None,
                lambda: import_cookies(profile, tmp_path,
                                       clear=bool(clear)))
        finally:
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
        if result.get("error"):
            raise HTTPException(409, result["error"])
        out = {"imported": result.get("imported", 0)}
        for k in ("origins_applied", "localstorage_items_applied",
                  "indexeddb_origins_applied",
                  "session_cookies_made_persistent", "origins_skipped",
                  "cookies_verified", "cookies_dropped_expired",
                  "cleared"):
            if k in result:
                out[k] = result[k]
        return out

    # -- RPA (Phase 7) ------------------------------------------------------
    # Additive: recipe CRUD, run control, and live page inspector for the
    # RPA engine (src/rpa). Adapted from python_rpa_ui (Apache-2.0);
    # its unsalted-SHA-256 auth.py is NOT used here.
    def _rpa_manager():
        """Return a process-wide RPAManager (lazy; never at import time)."""
        global _rpa_manager_singleton
        try:
            return _rpa_manager_singleton
        except NameError:
            from src.rpa.manager import RPAManager
            _rpa_manager_singleton = RPAManager()
            return _rpa_manager_singleton

    class RpaRunBody(BaseModel):
        """Body for POST /api/rpa/run."""
        recipe_id: str
        profile_name: str
        data_path: str | None = None
        headless: bool = True

    class RpaAnswerBody(BaseModel):
        """Body for POST /api/rpa/jobs/{id}/answer."""
        answer: str

    class RpaInspectBody(BaseModel):
        """Body for POST /api/rpa/inspect."""
        profile_name: str
        url: str
        login_steps: list | None = None
        headless: bool = True

    @app.get("/api/rpa/recipes")
    def rpa_list_recipes():
        """List RPA recipes (metadata)."""
        return {"recipes": _rpa_manager().list()}

    @app.get("/api/rpa/engine")
    def rpa_engine_info():
        """RPA engine info (RPAForge integration)."""
        try:
            from ..rpa.rpaforge import get_engine_info, list_webui_activities
            info = get_engine_info()
            info["activities"] = list_webui_activities()
            return info
        except Exception as e:
            return {"name": "RPAForge", "available": False, "error": str(e)[:200]}

    @app.post("/api/rpa/recipes", status_code=201)
    def rpa_create_recipe(body: dict):
        """Create an RPA recipe from a full recipe dict; returns its id."""
        try:
            rid = _rpa_manager().create(body.get("name", "untitled"),
                                        body)
        except Exception as exc:
            raise HTTPException(422, "invalid recipe: %s" % exc)
        return {"id": rid}

    @app.get("/api/rpa/recipes/{recipe_id}")
    def rpa_get_recipe(recipe_id: str, request: Request = None):
        """Return a full recipe dict (admin-only: steps can carry
        typed secrets; members get the metadata list only)."""
        if request is not None and _request_role(request) \
                in ("member", "viewer"):
            raise HTTPException(403, "administrators only")
        try:
            return _rpa_manager().get(recipe_id)
        except KeyError:
            raise HTTPException(404, "recipe not found")

    @app.delete("/api/rpa/recipes/{recipe_id}")
    def rpa_delete_recipe(recipe_id: str):
        """Delete a recipe."""
        if not _rpa_manager().delete(recipe_id):
            raise HTTPException(404, "recipe not found")
        return {"deleted": recipe_id}

    @app.post("/api/rpa/run", status_code=202)
    def rpa_run(body: RpaRunBody):
        """Start a recipe run on a profile. Returns immediately with job_id.

        E11: the data file is validated BEFORE the job starts (a
        wrong typed path used to fail only inside the job log).
        """
        try:
            recipe_id = _rpa_manager().resolve_id(body.recipe_id)
        except KeyError:
            raise HTTPException(404, "recipe not found")
        try:
            _profile_manager.get(body.profile_name)
        except KeyError:
            raise HTTPException(
                404, "no profile named '%s'" % body.profile_name)
        if body.data_path:
            _data_root = os.path.realpath(
                os.path.join(_paths.rpa_dir(create=True), "data"))
            _resolved = os.path.realpath(body.data_path)
            if os.path.commonpath([_data_root, _resolved]) != _data_root:
                raise HTTPException(
                    400, "data_path must be a file uploaded via "
                         "data-upload (arbitrary local files refused)")
            if not os.path.isfile(_resolved):
                raise HTTPException(
                    400, "data file not found (upload it with the "
                         "file picker instead)")
        job_id = _rpa_manager().run(recipe_id, body.profile_name,
                                    data_path=body.data_path,
                                    headless=bool(body.headless))
        _activity_log.record("dashboard", "rpa.run", body.profile_name,
                             detail="job %s recipe %s"
                             % (job_id, recipe_id))
        _record_last_used(body.profile_name)
        return {"job_id": job_id}

    @app.post("/api/rpa/data-upload", status_code=201)
    async def rpa_data_upload(file: UploadFile = File(...)):
        """Upload a CSV/XLSX data file; returns its server path.

        E11: typing an absolute Windows path by hand was the only
        route. Uploads land in <data home>/rpa/data/ with a
        sanitized basename; size-capped.
        """
        name = os.path.basename(file.filename or "data.csv")
        if not name.lower().endswith((".csv", ".xlsx", ".xls")):
            raise HTTPException(
                400, "data file must be .csv or .xlsx")
        raw = await file.read(20 * 1024 * 1024 + 1)
        if len(raw) > 20 * 1024 * 1024:
            raise HTTPException(413, "data file too large (20 MB cap)")
        dest_dir = os.path.join(_paths.rpa_dir(create=True), "data")
        os.makedirs(dest_dir, exist_ok=True)
        dest = os.path.join(dest_dir, name)
        if os.path.exists(dest):  # never silently overwrite
            stem, ext = os.path.splitext(name)
            dest = os.path.join(
                dest_dir, "%s-%s%s" % (stem, secrets.token_hex(3), ext))
            name = os.path.basename(dest)
        with open(dest, "wb") as fh:
            fh.write(raw)
        return {"path": dest, "name": name, "bytes": len(raw)}

    @app.post("/api/rpa/jobs/{job_id}/resume", status_code=202)
    def rpa_job_resume(job_id: str):
        """Resume an interrupted/error/stopped job (E11: resume_job
        existed with no GUI/API caller)."""
        try:
            resumed = _rpa_manager().resume_job(job_id)
        except KeyError:
            raise HTTPException(404, "job not found")
        except ValueError as exc:
            raise HTTPException(409, str(exc))
        _activity_log.record("dashboard", "rpa.resume", job_id)
        return {"job_id": resumed, "resumed": True}

    @app.get("/api/rpa/recipes/{recipe_id}/versions")
    def rpa_recipe_versions(recipe_id: str):
        """Snapshot versions of a recipe (E13: promotion history)."""
        try:
            _rpa_manager().get(recipe_id)
        except KeyError:
            raise HTTPException(404, "recipe not found")
        from src.rpa.self_healing import DbRecipeVersionStore
        store = DbRecipeVersionStore(_rpa_manager().db_path)
        return {"recipe_id": recipe_id,
                "versions": store.list_versions(recipe_id)}

    @app.post("/api/rpa/recipes/{recipe_id}/rollback")
    def rpa_recipe_rollback(recipe_id: str, body: dict = None):
        """Restore a snapshot version into the live recipe (E13)."""
        from src.rpa.self_healing import DbRecipeVersionStore
        store = DbRecipeVersionStore(_rpa_manager().db_path)
        version = (body or {}).get("version")
        try:
            recipe = store.rollback(
                recipe_id,
                to_version=int(version) if version else None)
        except KeyError as exc:
            raise HTTPException(404, str(exc))
        _activity_log.record("dashboard", "rpa.rollback", recipe_id,
                             detail="version %s" % version)
        return {"recipe_id": recipe_id, "rolled_back": True,
                "name": recipe.get("name")}

    @app.get("/api/rpa/jobs")
    def rpa_list_jobs():
        """List known RPA jobs (newest first)."""
        return {"jobs": _rpa_manager().jobs()}

    @app.get("/api/rpa/jobs/{job_id}")
    def rpa_job_status(job_id: str):
        """Return a job status snapshot (status, summary, pending action,
        log tail)."""
        try:
            return _rpa_manager().job_status(job_id)
        except KeyError:
            raise HTTPException(404, "job not found")

    @app.get("/api/geoip/{ip}")
    def geoip_lookup(ip: str):
        """GeoIP lookup for profile table (AdsPower-style flags).

        Hostname proxies resolve first (E6: IPv4-literal only
        before, so hostname proxies never got a flag).
        """
        try:
            from ..proxy import geoip
            host = ip.strip()
            from src.agent_guard import is_private_host
            if is_private_host(host):
                raise HTTPException(
                    400, "geoip lookup is for public proxy hosts only")
            try:
                import ipaddress
                ipaddress.ip_address(host)
            except ValueError:
                import socket
                host = socket.gethostbyname(host)
                if is_private_host(host):
                    raise HTTPException(
                        400, "hostname resolves to a private address")
            r = geoip.lookup(host) or {}
            return {
                "country_code": r.get("country_code"),
                "country": r.get("country"),
                "city": r.get("city"),
                "timezone": r.get("timezone"),
            }
        except HTTPException:
            raise
        except Exception as e:
            return {"error": str(e)[:100]}

    @app.get("/api/browsers/status")
    def browsers_status():
        """Browser download status (AdsPower-style download manager)."""
        result = {}
        # Camoufox.
        try:
            from ..engines.camoufox import CamoufoxEngine
            eng = CamoufoxEngine()
            result["camoufox"] = {
                "name": "Firefox (Camoufox)",
                "installed": bool(eng.binary_present()),
                "version": eng.installed_version(),
            }
        except Exception as e:
            result["camoufox"] = {"name": "Firefox (Camoufox)", "installed": False, "error": str(e)[:100]}
        # Patchright/Chromium.
        try:
            from ..engines.patchright_engine import PatchrightEngine
            eng = PatchrightEngine()
            present = eng.binary_present() if hasattr(eng, "binary_present") else False
            result["patchright"] = {
                "name": "Chromium (Patchright)",
                "installed": bool(present),
                "version": eng.installed_version() if hasattr(eng, "installed_version") else None,
            }
        except Exception as e:
            result["patchright"] = {"name": "Chromium (Patchright)", "installed": False, "error": str(e)[:100]}
        for _eng in ("camoufox", "patchright"):
            if _eng in result:
                result[_eng]["download"] = _browser_downloads.get(_eng)
        return result

    _browser_downloads: dict = {}

    @app.post("/api/browsers/download/{engine}")
    def browsers_download(engine: str, background_tasks: BackgroundTasks):
        """Trigger browser download (deduplicated; status + failure
        are visible via GET /api/browsers/status)."""
        if engine not in ("camoufox", "patchright"):
            raise HTTPException(400, "unknown engine")
        if _browser_downloads.get(engine, {}).get("state") == "running":
            return {"started": False, "engine": engine,
                    "state": "already_running"}
        _browser_downloads[engine] = {"state": "running", "error": None}
        def _do():
            try:
                if engine == "camoufox":
                    from ..engines.camoufox import CamoufoxEngine
                    ok = CamoufoxEngine().ensure_binary()
                else:
                    from ..engines.patchright_engine import PatchrightEngine
                    ok = PatchrightEngine().ensure_binary()
                if ok:
                    from src.security.binary_integrity import record_binary
                    record_binary(engine)
                    _browser_downloads[engine] = {
                        "state": "done", "error": None}
                else:
                    _browser_downloads[engine] = {
                        "state": "failed",
                        "error": "binary download did not complete"}
            except Exception as exc:
                _browser_downloads[engine] = {
                    "state": "failed", "error": str(exc)[:200]}
                logger.error("browser download %s failed: %s",
                             engine, exc)
        background_tasks.add_task(_do)
        return {"started": True, "engine": engine, "state": "running"}

    @app.get("/api/profiles/{name}/cache")
    def profile_cache_info(name: str):
        """Cache size info for a profile (no absolute path leaked)."""
        _require_live_profile(name)
        data_dir = str(_paths.profile_dir(name))
        total = 0
        if os.path.isdir(data_dir):
            for root, _, files in os.walk(data_dir):
                for f in files:
                    try: total += os.path.getsize(os.path.join(root, f))
                    except OSError: pass
        return {"size_mb": round(total / 1024 / 1024, 1)}

    @app.delete("/api/profiles/{name}/cache")
    def profile_cache_clear(name: str):
        """Clear cache data for a profile (refuses while busy)."""
        import shutil
        _require_live_profile(name)
        _require_not_busy(name)
        data_dir = str(_paths.profile_dir(name))
        # Only clear cache-like subdirs, never the whole profile.
        cleared = 0
        for sub in ("cache", "Cache", "shader-cache", "blob_storage"):
            p = os.path.join(data_dir, sub)
            if os.path.isdir(p) and not os.path.islink(p):
                shutil.rmtree(p, ignore_errors=True)
                cleared += 1
        return {"cleared": cleared}

    @app.post("/api/rpa/jobs/{job_id}/stop")
    def rpa_job_stop(job_id: str):
        """Ask a running job to stop after the current row.

        Honest verdict (E11): persisted-only jobs report live=False
        instead of a fake {"stopped": id}.
        """
        try:
            return _rpa_manager().stop_job(job_id)
        except KeyError:
            raise HTTPException(404, "job not found")

    @app.post("/api/rpa/jobs/{job_id}/answer")
    def rpa_job_answer(job_id: str, body: RpaAnswerBody):
        """Answer a pending human-handoff question (captcha/human_input/ask)."""
        try:
            ok = _rpa_manager().answer_action(job_id, body.answer)
        except KeyError:
            raise HTTPException(404, "job not found")
        if not ok:
            raise HTTPException(409, "no pending action for this job")
        return {"answered": job_id}

    @app.post("/api/rpa/inspect")
    def rpa_inspect(body: RpaInspectBody):
        """Inspect a live page on a profile: launch, navigate, scrape DOM,
        close. Returns inputs/selects/textareas/buttons (+ final_url)."""
        from src.rpa.inspector import inspect_url
        try:
            return inspect_url(body.profile_name, body.url,
                               login_steps=body.login_steps,
                               headless=bool(body.headless))
        except RuntimeError as exc:
            raise HTTPException(404, str(exc))
        except Exception as exc:
            raise HTTPException(500, "inspect failed: %s" % exc)

    # -- Lane H: bulk proxy tools (preview/apply, spares, verdicts) -----
    def _ndjson(events):
        import json as _json
        for event in events:
            yield _json.dumps(event) + "\n"

    def _parse_proxy_payload(payload):
        from src.proxy.bulk_tools import parse_proxy_lines
        proxies = []
        for item in payload.get("proxies") or []:
            if isinstance(item, dict) and item.get("host"):
                proxies.append(item)
            elif isinstance(item, str):
                parsed, _bad = parse_proxy_lines(item)
                proxies.extend(parsed)
        if payload.get("proxy_text"):
            parsed, _bad = parse_proxy_lines(payload["proxy_text"])
            proxies.extend(parsed)
        # Saved-proxy names resolve through the store.
        for name in payload.get("proxy_names") or []:
            try:
                proxies.append(_proxy_manager.get(str(name)))
            except KeyError:
                pass
        return proxies

    @app.get("/api/proxy-tools/spares")
    def proxy_tools_spares():
        """Saved-spare pool ranked working > unchecked > unstable."""
        return {"spares": _get_bulk_tools().list_spares(prune_used=False)}

    @app.post("/api/proxy-tools/spares", status_code=201)
    def proxy_tools_add_spares(request: Request, payload: dict):
        proxies = _parse_proxy_payload(payload or {})
        if not proxies:
            raise HTTPException(400, "no valid proxies in payload")
        out = _get_bulk_tools().add_spares(proxies)
        _activity_log.record(_actor(request), "proxy_tools.spares_add",
                             detail="%d added" % len(out["added"]))
        return out

    @app.post("/api/proxy-tools/spares/remove")
    def proxy_tools_remove_spare(payload: dict):
        proxies = _parse_proxy_payload(payload or {})
        removed = sum(1 for p in proxies
                      if _get_bulk_tools().remove_spare(p))
        return {"removed": removed}

    @app.post("/api/proxy-tools/check")
    def proxy_tools_check(request: Request, payload: dict):
        """Check proxies (3 attempts each), NDJSON progress stream.

        Body: {proxies|proxy_text|proxy_names, attempts}. Each line is
        one verdict; the last line is {event: "done", results: [...]}.
        Verdicts persist and dead proxies are never handed out again.
        """
        tools = _get_bulk_tools()
        proxies = _parse_proxy_payload(payload or {})
        if (payload or {}).get("spares"):
            proxies = tools._spare_proxies()
        if _request_role(request) != "admin":
            from src.agent_guard import is_private_host
            proxies = [px for px in proxies
                       if not is_private_host(
                           str(px.get("host") or ""))]
        try:
            attempts = int((payload or {}).get("attempts") or 3)
        except (TypeError, ValueError):
            raise HTTPException(400, "attempts must be an integer")
        if not (1 <= attempts <= 10):
            raise HTTPException(400, "attempts must be 1..10")

        def events():
            # Real streaming: worker thread feeds a queue; progress
            # lines reach the client as they happen.
            q: queue.Queue = queue.Queue()
            def _work():
                try:
                    results = tools.check_many(
                        proxies, attempts=attempts, progress=q.put)
                    q.put({"event": "done", "results": results})
                except Exception as exc:
                    q.put({"event": "error", "error": str(exc)[:200]})
                finally:
                    q.put(None)
            threading.Thread(target=_work, daemon=True).start()
            while True:
                item = q.get()
                if item is None:
                    break
                yield item

        return StreamingResponse(_ndjson(events()),
                                 media_type="application/x-ndjson")

    @app.post("/api/proxy-tools/preview")
    def proxy_tools_preview(payload: dict):
        """Build a bulk-proxy plan (writes nothing).

        Body: {mode, names, proxies|proxy_text|proxy_names (omit to
        draw from the spare pool), mapping {old: new-line},
        assignment: order|random, profiles_per_proxy}.
        """
        payload = payload or {}
        from src.proxy.bulk_tools import parse_proxy_lines
        mapping = None
        if payload.get("mapping"):
            mapping = {}
            for old, new in dict(payload["mapping"]).items():
                if isinstance(new, dict):
                    mapping[str(old)] = new
                else:
                    parsed, _bad = parse_proxy_lines(str(new))
                    if parsed:
                        mapping[str(old)] = parsed[0]
        try:
            _ppp = int(payload.get("profiles_per_proxy") or 1)
        except (TypeError, ValueError):
            raise HTTPException(
                400, "profiles_per_proxy must be an integer")
        if not (1 <= _ppp <= 100):
            raise HTTPException(400, "profiles_per_proxy must be 1..100")
        # Lane D integration: proxies=None (spare pool) ONLY when
        # nothing was supplied. Supplied proxies/proxy_text/
        # proxy_names that parse to nothing pass [] through, so
        # preview() refuses (400) instead of silently drawing
        # spares the user never asked for. Empty string/list from
        # the UI form means "not supplied" (spare pool).
        _supplied = bool(
            payload.get("proxies")
            or str(payload.get("proxy_text") or "").strip()
            or payload.get("proxy_names"))
        _parsed = _parse_proxy_payload(payload)
        try:
            return _get_bulk_tools().preview(
                payload.get("mode") or "assign_pool",
                payload.get("names") or [],
                proxies=_parsed if _supplied else None,
                mapping=mapping,
                assignment=payload.get("assignment") or "order",
                profiles_per_proxy=_ppp,
                seed=payload.get("seed"))
        except ValueError as exc:
            raise HTTPException(400, str(exc))

    @app.post("/api/proxy-tools/apply")
    def proxy_tools_apply(request: Request, payload: dict):
        """Apply a preview with apply-time re-validation, NDJSON."""
        tools = _get_bulk_tools()
        preview_id = (payload or {}).get("preview_id") or ""

        def events():
            q: queue.Queue = queue.Queue()
            def _work():
                try:
                    out = tools.apply(preview_id, progress=q.put)
                except KeyError:
                    q.put({"event": "error",
                           "error": "unknown or already-applied "
                                    "preview_id"})
                    q.put(None)
                    return
                except Exception as exc:
                    q.put({"event": "error", "error": str(exc)[:200]})
                    q.put(None)
                    return
                _activity_log.record(
                    _actor(request), "proxy_tools.apply",
                    detail="%d applied, %d skipped"
                    % (out["applied"], out["skipped"]))
                q.put({"event": "done", **out})
                q.put(None)
            threading.Thread(target=_work, daemon=True).start()
            while True:
                item = q.get()
                if item is None:
                    break
                yield item

        return StreamingResponse(_ndjson(events()),
                                 media_type="application/x-ndjson")

    # -- Lane H: scheduled backups + restore-as-new ----------------------
    @app.get("/api/backups")
    def backups_overview():
        from src.sessions.profile_backup import (
            backup_due, get_backup_password, list_backups)
        profiles = []
        for persona in _profile_manager.list():
            backups = list_backups(persona["name"])
            profiles.append({
                "profile": persona["name"],
                "running": _is_running(persona["name"]),
                "due": backup_due(persona["name"]),
                "backups": [{k: b[k] for k in
                             ("filename", "kind", "created_at",
                              "encrypted", "size_bytes")}
                            for b in backups]})
        from src.sessions.profile_backup import backup_password_state
        state = backup_password_state(_profile_manager)
        return {"profiles": profiles,
                "encrypted_backups": state == "set",
                "backup_password_state": state,
                "backup_password_error": (
                    "backup password is set but cannot be "
                    "decrypted; backups are paused (never written "
                    "plaintext) until it is re-set"
                    if state == "undecryptable" else None),
                "scheduler_enabled":
                    _profile_manager.get_setting(
                        "backups_enabled", "1") != "0"}

    @app.post("/api/backups/run-due")
    def backups_run_due(request: Request):
        from src.sessions.profile_backup import (
            BackupError, get_backup_password, run_due_backups)
        try:
            _pw = get_backup_password(_profile_manager)
        except BackupError as exc:
            raise HTTPException(409, str(exc))
        out = run_due_backups(
            _profile_manager, running_fn=_is_running,
            password=_pw)
        _activity_log.record(_actor(request), "backups.run_due",
                             detail="%d created" % out["created"])
        return out

    @app.post("/api/backups/checkpoint")
    def backups_checkpoint(request: Request):
        """Before-update checkpoint for every stopped profile."""
        from src.sessions.profile_backup import (
            BackupError, create_backup, get_backup_password)
        try:
            password = get_backup_password(_profile_manager)
        except BackupError as exc:
            raise HTTPException(409, str(exc))
        results = []
        for persona in _profile_manager.list():
            try:
                info = create_backup(
                    persona["name"], _profile_manager, kind="checkpoint",
                    password=password, running_fn=_is_running)
                results.append({"profile": persona["name"],
                                "action": "created",
                                "filename": info["filename"]})
            except Exception as exc:
                results.append({"profile": persona["name"],
                                "action": "skipped",
                                "reason": str(exc)[:160]})
        _activity_log.record(_actor(request), "backups.checkpoint",
                             detail="%d created" % sum(
                                 1 for r in results
                                 if r["action"] == "created"))
        return {"results": results}

    @app.post("/api/profiles/{name}/backup", status_code=201)
    def profile_backup_now(request: Request, name: str,
                           payload: dict = None):
        from src.sessions.profile_backup import (
            BackupError, create_backup, get_backup_password)
        try:
            info = create_backup(
                name, _profile_manager,
                kind=(payload or {}).get("kind") or "manual",
                password=get_backup_password(_profile_manager),
                running_fn=_is_running)
        except KeyError:
            raise HTTPException(404, "no profile named '%s'" % name)
        except BackupError as exc:
            raise HTTPException(409, str(exc))
        _activity_log.record(_actor(request), "backups.create",
                             detail=name)
        return {k: info[k] for k in ("profile", "filename", "kind",
                                     "created_at", "encrypted",
                                     "size_bytes")}

    @app.post("/api/backups/restore", status_code=201)
    def backups_restore(request: Request, payload: dict):
        """Restore a backup as a NEW profile (never overwrites).

        Body: {profile, filename, new_name?, password?}. The file is
        resolved inside that profile's backup folder only.
        """
        from src.sessions.profile_backup import (
            BackupError, _backup_dir, get_backup_password,
            restore_backup)
        payload = payload or {}
        profile = str(payload.get("profile") or "")
        filename = os.path.basename(str(payload.get("filename") or ""))
        path = os.path.join(_backup_dir(profile), filename)
        password = payload.get("password") \
            or get_backup_password(_profile_manager)
        try:
            out = restore_backup(
                path, _profile_manager, proxy_manager=_proxy_manager,
                new_name=(payload.get("new_name") or None),
                password=password)
        except BackupError as exc:
            raise HTTPException(400, str(exc))
        _activity_log.record(_actor(request), "backups.restore",
                             detail=out["profile"])
        return out

    @app.post("/api/backups/password")
    def backups_set_password(request: Request, payload: dict):
        """Set/clear the backup encryption password (never echoed)."""
        from src.sessions.profile_backup import set_backup_password
        out = set_backup_password(
            _profile_manager, (payload or {}).get("password") or "")
        _activity_log.record(_actor(request), "backups.password",
                             detail="set" if out["encrypted_backups"]
                             else "cleared")
        return out

    @app.post("/api/backups/scheduler")
    def backups_scheduler_toggle(payload: dict):
        if "enabled" in (payload or {}) and not isinstance(
                payload["enabled"], bool):
            raise HTTPException(
                422, "enabled must be a JSON boolean")
        enabled = (payload or {}).get("enabled", True)
        _profile_manager.set_setting("backups_enabled",
                                     "1" if enabled else "0")
        return {"scheduler_enabled": enabled}

    # -- Lane H: per-profile TOTP ----------------------------------------
    @app.put("/api/profiles/{name}/totp")
    def profile_totp_set(request: Request, name: str, payload: dict):
        """Store a profile's 2FA secret (encrypted; never echoed)."""
        _require_live_profile(name)
        try:
            out = _totp_store().set_secret(
                name, (payload or {}).get("secret") or "",
                digits=(payload or {}).get("digits"),
                period=(payload or {}).get("period"),
                algorithm=(payload or {}).get("algorithm"),
                label=(payload or {}).get("label"))
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        _activity_log.record(_actor(request), "profile.totp_set",
                             detail=name)
        return out

    @app.get("/api/profiles/{name}/totp")
    def profile_totp_info(name: str, request: Request = None):
        _require_live_profile(name)
        return _totp_store().public_info(
            name, include_label=_request_role(request) == "admin")

    @app.delete("/api/profiles/{name}/totp")
    def profile_totp_delete(request: Request, name: str):
        _require_live_profile(name)
        deleted = _totp_store().delete_secret(name)
        _activity_log.record(_actor(request), "profile.totp_delete",
                             detail=name)
        return {"deleted": deleted}

    @app.post("/api/profiles/{name}/totp/code")
    def profile_totp_code(name: str):
        """Current 2FA code for the copy button (response only).

        POST on purpose: the viewer role is GET-only, and a live
        2FA code is a credential, not a read.
        """
        _require_live_profile(name)
        try:
            return _totp_store().code_for(name)
        except KeyError:
            raise HTTPException(
                404, "no TOTP secret stored for '%s'" % name)
        except ValueError as exc:
            raise HTTPException(409, str(exc))

    # -- Lane H: competitor importer dry-run -----------------------------
    @app.post("/api/migrate/competitor/dry-run")
    async def migrate_competitor_dry_run(
            file: UploadFile = File(...)):
        """Header-mapping + dry-run plan; creates nothing."""
        from src.migrate.competitor import dry_run
        data = await file.read(20 * 1024 * 1024 + 1)
        if len(data) > 20 * 1024 * 1024:
            raise HTTPException(413, "export file too large")
        try:
            return dry_run(
                data, filename=file.filename or "",
                existing_names=[p["name"] for p in
                                _profile_manager.list(
                                    include_deleted=True)])
        except Exception as exc:
            raise HTTPException(400, "could not parse export: %s"
                                % str(exc)[:160])

    @app.post("/api/migrate/competitor/apply")
    async def migrate_competitor_apply(
            file: UploadFile = File(...)):
        """Apply a competitor import (C18: dry-run had no apply)."""
        from src.migrate.competitor import apply_plan
        data = await file.read(20 * 1024 * 1024 + 1)
        if len(data) > 20 * 1024 * 1024:
            raise HTTPException(413, "export file too large")
        try:
            return apply_plan(
                data, filename=file.filename or "",
                profile_manager=_profile_manager,
                proxy_manager=_proxy_manager)
        except Exception as exc:
            raise HTTPException(400, "could not import: %s"
                                % str(exc)[:160])

    # -- frontend statics -------------------------------------------------
    # Mounted LAST so /api/* routes always win. The directory may be empty
    # (frontend worker creates the bundle later); makedirs keeps StaticFiles
    # from failing on a missing directory.
    os.makedirs(static_dir, exist_ok=True)

    # No-cache for JS/CSS during active development (prevents stale UI).
    from fastapi.staticfiles import StaticFiles as _SF

    class NoCacheStatic(_SF):
        async def get_response(self, path, scope):
            resp = await super().get_response(path, scope)
            if path.endswith((".js", ".css", ".html")) or path in (
                    "", ".", "index.html"):
                resp.headers["Cache-Control"] = (
                    "no-store, no-cache, must-revalidate")
            return resp

    app.mount("/", NoCacheStatic(directory=static_dir, html=True),
              name="static")

    # Worker A integration: external automation API (keys + webhooks).
    # Mounted last so its Bearer-auth middleware runs before the dashboard
    # session middleware. Adapters close over the nested endpoints above.
    def _v1_launch(name):
        try:
            return launch_profile_endpoint(_v1_request(), name)["status"]
        except HTTPException as exc:
            if exc.status_code == 404:
                raise KeyError(name)
            raise ValueError(exc.detail)

    def _v1_stop(name):
        try:
            return stop_profile(_v1_request(), name)["status"]
        except HTTPException as exc:
            if exc.status_code == 404:
                raise KeyError(name)
            raise ValueError(exc.detail)

    def _v1_profile_view(name_or_persona):
        """Adapter for v1's ``profile_view`` hook: the shaped PUBLIC view.

        v1 calls the hook with the persona dict (see ``src/api/v1._view``),
        not with a name — the old adapter treated the argument as a name
        and looked it up, which always failed on a dict and made every
        v1 GET /profiles/{name} fall back to the minimal view without
        the proxy. Accept both shapes (a name is resolved through the
        profile manager first).

        The result is ALWAYS :func:`_public_profile_view` — never the
        raw persona: v1 list/get (and therefore the hosted MCP tools,
        which delegate to the v1 handlers) must not receive the proxy
        password or ``cookie_json`` on a mere ``profiles:read`` key
        (Phase 3 credential-leak fix). Internal flows that need the
        real persona (launch, drive open, PATCH handling) fetch it
        from the profile manager, never from this view.
        """
        if isinstance(name_or_persona, dict):
            persona = name_or_persona
        else:
            try:
                persona = _profile_manager.get(name_or_persona)
            except KeyError:
                return None
        return _public_profile_view(persona)

    def _v1_browser_launcher(persona):
        """Launch a browser for an agent drive session (src/drive.py).

        Runs on the drive session's own thread; auto-downloads the
        browser binary first, like the dashboard launch worker.
        Holds the per-profile on-disk lock (#10) for the session's
        lifetime and verifies the executable hash (#22).
        """
        from src.profiles.locks import (
            ProfileLockedError, acquire_profile_lock)
        try:
            profile_lock = acquire_profile_lock(
                persona["name"], owner="drive",
                engine=persona.get("engine") or "camoufox")
        except ProfileLockedError as exc:
            raise RuntimeError(str(exc))
        try:
            engine = _engine_for(persona)
            if not engine.binary_present():
                if not engine.ensure_binary():
                    raise RuntimeError(
                        "browser binary download failed; check your "
                        "internet connection and try again")
                try:
                    from src.security.binary_integrity import record_binary
                    record_binary(getattr(engine, "name", None)
                              or persona.get("engine")
                              or "camoufox")
                except Exception as exc:
                    logger.warning("binary record failed: %s", exc)
            try:
                from src.security.binary_integrity import verify_binary
                verdict = verify_binary(
                    getattr(engine, "name", None)
                    or persona.get("engine") or "camoufox")
            except Exception as exc:
                logger.warning("binary verify failed to run: %s", exc)
                verdict = {"status": "verify_error",
                           "error": str(exc)[:200]}
            if verdict.get("status") in ("mismatch", "verify_error"):
                raise RuntimeError(
                    "browser executable failed SHA-256 verification "
                    "(%s); re-download the browser before launching"
                    % verdict.get("status"))
            persona = dict(persona, _profile_lock=profile_lock)
            launched = engine.launch_profile(persona, headless=False)
        except BaseException:
            _record_launch_outcome(persona, ok=False)
            profile_lock.release()
            raise
        _record_launch_outcome(persona, ok=True)
        # Tree captured+recorded inside launch (F10); close via
        # the shared close-and-confirm (F11/F19): lock released
        # only on proven exit, else retained for retry Stop.
        from src.profiles.lifecycle import (
            attach_tree_and_record, close_and_confirm)
        tree = getattr(launched, "_process_tree", None)
        if tree is None:
            tree = attach_tree_and_record(launched, profile_lock)
        original_close = launched.close
        _closed_once = {"done": False}

        def _close_and_release():
            if _closed_once["done"]:
                return True
            # close_and_confirm calls launched.close — restore the
            # original first to avoid recursion.
            launched.close = original_close
            ok = close_and_confirm(
                launched, lock=profile_lock, tree=tree,
                grace_s=STOP_TREE_GRACE_S,
                label="drive profile '%s'" % persona["name"])
            _closed_once["done"] = ok
            if not ok:
                with _drive_exit_lock:
                    _drive_exit_unconfirmed[persona["name"]] = (
                        tree, profile_lock)
                launched.close = _close_and_release
            return ok

        launched.close = _close_and_release
        return launched

    from src.api import mount_api
    mount_api(app, lambda: _profile_manager,
              launch_profile=_v1_launch, stop_profile=_v1_stop,
              profile_status=_v1_status, profile_view=_v1_profile_view,
              browser_launcher=_v1_browser_launcher)

    # Hosted MCP server at /mcp (src/mcp_host.py): any MCP-capable AI
    # connects with just this URL + its API key — no local script.
    # Mounted after mount_api so the Bearer-bypass middleware (added by
    # mount_api) already treats /mcp like /api/v1; the lifespan above
    # runs its session manager.
    from src.mcp_host import mount_mcp
    mount_mcp(app)

    # Added LAST = outermost (lane6): security headers on every
    # response, including Bearer/session/body-limit rejections,
    # redirects, static files and /mcp.
    app.add_middleware(_SecurityHeadersMiddleware)

    return app


if __name__ == "__main__":
    import uvicorn

    # Logging FIRST, before anything that can fail: the logs folder
    # (<data home>/logs/) must exist and the console must name it,
    # even if app construction later dies.
    try:
        from src.app_logging import setup_logging
        setup_logging()
    except Exception as exc:
        print("[LOG] WARNING: logging setup failed: %r" % (exc,),
              flush=True)

    # Scheduled backups run only in the real dashboard process, never
    # when create_app() is imported by tests/tools.
    if os.environ.get("ANTIDETECT_BACKUP_SCHEDULER", "1") != "0":
        threading.Thread(target=_backup_scheduler_loop, daemon=True,
                         name="backup-scheduler").start()

    # F7: bind-check BEFORE create_app side effects (orphan sweep,
    # admin seed) and identify any existing listener honestly.
    import socket as _socket
    _probe = _socket.socket()
    try:
        _probe.bind(("127.0.0.1", 8765))
    except OSError:
        _probe.close()
        _identity = None
        try:
            import urllib.request as _urlreq
            with _urlreq.urlopen(
                    "http://127.0.0.1:8765/health", timeout=3) as _r:
                import json as _json
                _identity = _json.loads(_r.read().decode())
        except Exception:
            pass
        if _identity and _identity.get("app") == \
                "antidetect-browser":
            print("Dashboard PEHLE SE CHAL RAHA HAI (pid %s, "
                  "build: %s) — doosra start nahi hoga. Purani "
                  "window band karke dobara chalao."
                  % (_identity.get("pid"), _identity.get("build")),
                  flush=True)
        else:
            print("Port 8765 kisi AUR program ke paas hai "
                  "(dashboard nahi) — us program ko band karo ya "
                  "port free karo, phir dobara chalao.", flush=True)
        raise SystemExit(1)
    _probe.close()
    # Dec 17: backend exited by itself and the terminal closed,
    # hiding the cause. Log every exit path (signal / crash /
    # clean) to antidetect.log + console before dying.
    import faulthandler
    import signal as _signal
    import traceback as _traceback
    try:
        from src import paths as _paths
        _crash_path = os.path.join(_paths.data_dir(), "logs",
                                   "crash.log")
        os.makedirs(os.path.dirname(_crash_path), exist_ok=True)
        _crash_fh = open(_crash_path, "a", encoding="utf-8")
        faulthandler.enable(file=_crash_fh)
    except Exception:
        pass

    def _log_signal(signum, _frame):
        msg = ("[SHUTDOWN] signal %s received; dashboard exiting"
               % signum)
        print(msg, flush=True)
        logger.error(msg)
        raise KeyboardInterrupt(msg)

    for _sig in ("SIGBREAK", "SIGTERM"):
        _num = getattr(_signal, _sig, None)
        if _num is not None:
            try:
                _signal.signal(_num, _log_signal)
            except Exception:
                pass
    try:
        uvicorn.run(create_app(), host="127.0.0.1", port=8765,
                    proxy_headers=False)
    except KeyboardInterrupt:
        print("[SHUTDOWN] KeyboardInterrupt (Ctrl+C / console "
              "signal); dashboard exiting", flush=True)
        logger.error("[SHUTDOWN] KeyboardInterrupt; exiting")
        raise
    except BaseException:
        print("[SHUTDOWN] dashboard crashed:\n%s"
              % _traceback.format_exc(), flush=True)
        logger.exception("[SHUTDOWN] dashboard crashed")
        raise
    print("[SHUTDOWN] dashboard exited cleanly", flush=True)
    logger.error("[SHUTDOWN] dashboard exited cleanly")
