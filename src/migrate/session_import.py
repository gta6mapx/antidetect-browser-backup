"""Import a session package into one of our own profiles.

Creates a NEW profile (engine ``patchright`` — Chromium, like the
AdsPower source, which maximizes session compatibility), records the
package's tab URLs as the profile's ``startup_urls``, then performs one
controlled first launch of the profile's persistent context to apply
the captured storage state:

* cookies are added to the context (Playwright ``add_cookies``), and
* each origin is visited so its localStorage items can be written.

Closing that launch flushes cookies + localStorage into the profile
folder, so later normal launches are simply "logged in".

SESSION COOKIES: Chromium does NOT persist session cookies (no expiry)
across a browser restart — verified experimentally against the
patchright build in this repo. A migrated login would therefore die on
first close. To keep the session alive, cookies whose ``expires`` is
missing/<=0 are made persistent with a 30-day expiry during import;
the count is reported in the result as
``session_cookies_made_persistent`` (names/values are never logged).

IndexedDB: package v2 origins may carry ``indexedDB`` payloads; when
present they are restored via ``context.set_storage_state()`` (merged
over the fresh profile's state — verified on this VM against real
Patchright/Camoufox, readback after relaunch included). Packages
extracted live from AdsPower over CDP carry no IndexedDB (CDP returns
no origins — see :mod:`src.migrate.session_extract`), so sites that
keep auth state only in IndexedDB may still ask for a fresh login
after a live import. Same-IP/proxy matters too: the package's proxy
hint is reused for the new profile when present, because many sites
bind sessions to the egress IP.
"""

import src._vendor  # noqa: F401  (must stay first: keeps vendored deps importable)

import json
import os
import time

from src.cookies.manager import SESSION_COOKIE_TTL_SECONDS  # noqa: F401
from src.cookies.manager import apply_storage_state
from src.engines import get_engine
from src.migrate.session_package import load_package, validate_package
from src.profiles.manager import ProfileManager

#: How long a converted session cookie stays valid after import.
#: (Defined in the cookie lane, which owns the conversion; re-exported
#: here for existing importers.)


def _playwright_cookies(cookies):
    """Prepare storage-state cookies for ``context.add_cookies``.

    Returns ``(ready, made_persistent)``. Cookies lacking both a domain
    and a URL are dropped (Playwright would reject them). Session
    cookies get a 30-day expiry — see the module docstring.
    """
    ready, made_persistent = [], 0
    deadline = int(time.time()) + SESSION_COOKIE_TTL_SECONDS
    for cookie in cookies:
        c = dict(cookie)
        if not c.get("domain") and not c.get("url"):
            continue
        expires = c.get("expires")
        if expires is None or (isinstance(expires, (int, float))
                               and expires <= 0):
            c["expires"] = deadline
            made_persistent += 1
        ready.append(c)
    return ready, made_persistent


def _set_startup_urls(profile_manager, name, urls):
    """Persist ``startup_urls`` through the manager (M8: direct SQL
    bypassed validation and trash rules)."""
    profile_manager.update(name, startup_urls=list(urls))


def _apply_storage_state(context, storage_state, engine_name="patchright"):
    """Apply cookies + localStorage (+ IndexedDB) to an open context.

    Delegates to the cookie lane's
    :func:`src.cookies.manager.apply_storage_state`: per-engine cookie
    conversion (Chromium session cookies made persistent), origins via
    ``set_storage_state`` merged over the current state (carries
    IndexedDB, navigates nowhere), localStorage origin-replay as the
    fallback. The launch here keeps the profile's proxy, so navigation
    fallback is allowed. Returns counts only — values are never logged
    or returned.
    """
    return apply_storage_state(
        context, storage_state.get("cookies") or [],
        storage_state.get("origins") or [], engine_name=engine_name,
        clear=False, allow_navigation=True)


def _apply_to_persona(pkg, pm, persona, headless=True) -> dict:
    """Record the package's tabs on ``persona`` and apply its storage
    state on one controlled launch of the persona's own engine.

    Returns the counts-only summary shared by both import modes.
    """
    if persona.get("deleted_at") is not None:
        raise ValueError(
            "profile '%s' is in trash; restore it before applying "
            "a session" % persona["name"])
    tab_urls = [t["url"] for t in pkg["tabs"]]
    if tab_urls:
        _set_startup_urls(pm, persona["name"], tab_urls)
        persona["startup_urls"] = tab_urls
    engine_name = persona.get("engine") or "patchright"
    engine = get_engine(engine_name)
    # Session launches hold the profile lock (C10).
    from src.profiles.locks import ProfileLockedError, acquire_profile_lock
    try:
        lock = acquire_profile_lock(persona["name"], owner="migrate")
    except ProfileLockedError as exc:
        raise ValueError(str(exc))
    try:
        launched = engine.launch_profile(persona, headless=headless)
        try:
            summary = _apply_storage_state(launched.browser,
                                           pkg["storage_state"],
                                           engine_name=engine_name)
        finally:
            launched.close()
    finally:
        lock.release()
    notes = []
    if not pkg["storage_state"].get("origins"):
        notes.append(
            "package carried no origins: IndexedDB/localStorage "
            "auth state (if any) was not transferred")
    return {"profile": persona["name"], "engine": engine_name,
            "tabs": len(tab_urls), "notes": notes, **summary}


def import_session_package(package, profile_manager=None, headless=True) -> dict:
    """Import ``package`` (a dict, or a path to a package JSON file).

    Creates the profile, records startup URLs, applies the storage
    state on one controlled launch, and closes cleanly so the state
    persists. Returns a summary dict with COUNTS ONLY (never values):
    ``{profile, engine, tabs, cookies_applied,
    session_cookies_made_persistent, origins_applied,
    localstorage_items_applied}``.

    :raises ValueError: on an invalid package or a duplicate profile
        name (from :meth:`ProfileManager.create`).
    """
    if isinstance(package, (str, os.PathLike)):
        package = load_package(str(package))
    pkg = validate_package(package)
    pm = profile_manager or ProfileManager()

    profile_info = pkg["profile"]
    # H4: importing over a trashed name refuses (never purges trash).
    try:
        _existing = pm.get(profile_info["name"])
    except KeyError:
        _existing = None
    if _existing is not None:
        if _existing.get("deleted_at") is not None:
            raise ValueError(
                "profile '%s' is in trash; restore or permanently "
                "delete it before importing over the name"
                % profile_info["name"])
        raise ValueError(
            "profile '%s' already exists" % profile_info["name"])
    proxy_hint = profile_info.get("proxy")
    proxy_dict = None
    if proxy_hint:
        # validate_package already shape-checked host/port/type.
        proxy_dict = {"host": proxy_hint["host"],
                      "port": int(proxy_hint["port"]),
                      "type": proxy_hint.get("type", "http"),
                      "username": proxy_hint.get("username"),
                      "password": proxy_hint.get("password")}

    overrides = {}
    for key in ("remark", "group_name", "platform_acct"):
        if profile_info.get(key):
            overrides[key] = profile_info[key]
    if profile_info.get("group_name"):
        try:
            pm.create_group(profile_info["group_name"])
        except ValueError:
            pass
    if isinstance(profile_info.get("fingerprint"), dict):
        overrides.update(profile_info["fingerprint"])
    engine_name = profile_info.get("engine") or "patchright"
    if engine_name not in ("patchright", "camoufox"):
        raise ValueError("unknown engine %r in session package"
                         % (engine_name,))
    persona = pm.create(profile_info["name"],
                        os=profile_info.get("os", "windows"),
                        proxy=proxy_dict, engine=engine_name,
                        client_tag=profile_info.get("client_tag"),
                        tags=profile_info.get("tags") or None,
                        **overrides)
    try:
        return _apply_to_persona(pkg, pm, persona, headless=headless)
    except Exception as exc:
        # Half-created import (C16): roll the profile back so a
        # retry is not blocked as a duplicate, and say so. The
        # session dir created by the failed launch goes with it
        # (permanent delete purges exactly that profile's dir).
        rolled_back = False
        try:
            rolled_back = bool(pm.delete(
                profile_info["name"], permanent=True))
        except Exception:
            rolled_back = False
        if rolled_back:
            raise ValueError(
                "session import failed and the half-created profile "
                "was rolled back (retry is safe): %s" % exc)
        raise ValueError(
            "session import failed AND rollback failed; profile "
            "'%s' may still exist — delete it before retrying: %s"
            % (profile_info["name"], exc))


def apply_session_package(package, profile_manager=None, profile_name=None,
                          headless=True) -> dict:
    """Apply ``package``'s session into an EXISTING profile.

    The twin of :func:`import_session_package` for callers that create
    the profile themselves first (the full-session service creates it
    from the source app's settings mapping, then applies the live
    session on top). The target profile is ``profile_name`` or the
    package's own profile name; its recorded startup URLs are replaced
    by the package's tabs. Returns the same counts-only summary.

    :raises ValueError: on an invalid package.
    :raises KeyError: when the target profile does not exist.
    """
    if isinstance(package, (str, os.PathLike)):
        package = load_package(str(package))
    pkg = validate_package(package)
    pm = profile_manager or ProfileManager()
    persona = pm.get(profile_name or pkg["profile"]["name"])
    if persona.get("deleted_at") is not None:
        raise ValueError(
            "profile '%s' is in trash; restore it before applying "
            "a session" % persona["name"])
    return _apply_to_persona(pkg, pm, persona, headless=headless)
