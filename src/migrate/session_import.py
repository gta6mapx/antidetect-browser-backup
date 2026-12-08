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

IndexedDB is not restored (Playwright storage state does not carry
it); sites that keep auth state only in IndexedDB may still ask for a
fresh login. Same-IP/proxy matters too: the package's proxy hint is
reused for the new profile when present, because many sites bind
sessions to the egress IP.
"""

import src._vendor  # noqa: F401  (must stay first: keeps vendored deps importable)

import json
import os
import time

from src.engines import get_engine
from src.migrate.session_package import load_package, validate_package
from src.profiles.manager import ProfileManager

#: How long a converted session cookie stays valid after import.
SESSION_COOKIE_TTL_SECONDS = 30 * 24 * 60 * 60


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
    """Persist ``startup_urls`` on the profile row (mirrors the GUI/API
    edit path, which writes the column directly)."""
    with profile_manager._connect() as conn:
        conn.execute("UPDATE profiles SET startup_urls = ? WHERE name = ?",
                     (json.dumps(list(urls)), name))
        conn.commit()


def _apply_storage_state(context, storage_state):
    """Apply cookies + localStorage to an open persistent context.

    Returns counts only — values are never logged or returned.
    """
    cookies, made_persistent = _playwright_cookies(
        storage_state.get("cookies") or [])
    if cookies:
        context.add_cookies(cookies)
    origins_applied = 0
    items_applied = 0
    for entry in storage_state.get("origins") or []:
        items = entry.get("localStorage") or []
        if not items:
            continue
        page = context.new_page()
        try:
            page.goto(entry["origin"], wait_until="domcontentloaded",
                      timeout=30000)
            page.evaluate(
                """(items) => {
                    for (const it of items) {
                        try { localStorage.setItem(it.name, it.value); }
                        catch (e) { /* origin may deny storage */ }
                    }
                }""",
                items)
            origins_applied += 1
            items_applied += len(items)
        except Exception:
            pass  # one unreachable origin must not sink the whole import
        finally:
            try:
                page.close()
            except Exception:
                pass
    return {"cookies_applied": len(cookies),
            "session_cookies_made_persistent": made_persistent,
            "origins_applied": origins_applied,
            "localstorage_items_applied": items_applied}


def _apply_to_persona(pkg, pm, persona, headless=True) -> dict:
    """Record the package's tabs on ``persona`` and apply its storage
    state on one controlled launch of the persona's own engine.

    Returns the counts-only summary shared by both import modes.
    """
    tab_urls = [t["url"] for t in pkg["tabs"]]
    if tab_urls:
        _set_startup_urls(pm, persona["name"], tab_urls)
        persona["startup_urls"] = tab_urls
    engine_name = persona.get("engine") or "patchright"
    engine = get_engine(engine_name)
    launched = engine.launch_profile(persona, headless=headless)
    try:
        summary = _apply_storage_state(launched.browser,
                                       pkg["storage_state"])
    finally:
        launched.close()  # flush cookies/storage into the profile folder
    return {"profile": persona["name"], "engine": engine_name,
            "tabs": len(tab_urls), **summary}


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
    proxy_hint = profile_info.get("proxy")
    proxy_dict = None
    if proxy_hint and proxy_hint.get("host") and proxy_hint.get("port"):
        proxy_dict = {"host": proxy_hint["host"],
                      "port": int(proxy_hint["port"]),
                      "type": proxy_hint.get("type", "http"),
                      "username": proxy_hint.get("username"),
                      "password": proxy_hint.get("password")}

    persona = pm.create(profile_info["name"],
                        os=profile_info.get("os", "windows"),
                        proxy=proxy_dict, engine="patchright")
    return _apply_to_persona(pkg, pm, persona, headless=headless)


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
    return _apply_to_persona(pkg, pm, persona, headless=headless)
