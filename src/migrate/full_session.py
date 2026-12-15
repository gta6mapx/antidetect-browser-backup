"""Full Session Import service: live AdsPower profile -> our profile,
logins and open tabs included.

One shared orchestration used by every surface (dashboard GUI API,
the v1 agent API and the hosted MCP tools):

1. list the profiles in the AdsPower app running on THIS PC (Local
   API) and find the requested one;
2. create OUR profile from that item's settings + proxy via the
   existing settings mapping (:func:`src.migrate.importers
   .profile_from_export`), with the engine forced to ``patchright``
   (Chromium, like the AdsPower source — the combination the spike
   proved restores sessions). A name that already exists here fails
   cleanly: profiles are NEVER overwritten or deleted by an import;
3. if the AdsPower profile is not running, start it (and remember we
   started it); if it is already running, only borrow its debug port
   and leave it running afterwards;
4. extract the live session (tabs + cookies + localStorage) over CDP
   into a session package, written to disk with 0600 permissions;
5. apply the package into the created profile (startup tabs recorded,
   storage state applied on one controlled launch);
6. stop the AdsPower profile again — only when this service started
   it — and DELETE the on-disk package (it holds session secrets).

SECURITY: cookie / storage VALUES never leave the package. Results,
notes and errors carry COUNTS and profile names only.

Configuration: the AdsPower base URL defaults to
``http://127.0.0.1:50325`` and can be overridden with the app setting
``adspower_base_url``; the API key (only needed when the user enabled
AdsPower's API-key security) comes from the ``api_key`` argument, the
app setting ``adspower_api_key``, or the ``ADSPOWER_API_KEY``
environment variable (handled inside the client).
"""

import src._vendor  # noqa: F401  (must stay first: keeps vendored deps importable)

import os
import re

from src.migrate.adspower_live import (
    DEFAULT_BASE_URL,
    AdsPowerClient,
    AdsPowerError,
)
from src.migrate.importers import _first, profile_from_export
from src.migrate.session_extract import extract_session
from src.migrate.session_import import apply_session_package
from src.profiles.manager import ProfileManager
from src.proxy.manager import ProxyManager

#: App-settings keys (ProfileManager settings store).
SETTING_BASE_URL = "adspower_base_url"
SETTING_API_KEY = "adspower_api_key"

UNREACHABLE_HINT = (
    "AdsPower is not reachable on this PC. Open the AdsPower app, make "
    "sure it is signed in, and enable its Local API (AdsPower -> "
    "Settings -> API), then try again.")


class FullSessionError(RuntimeError):
    """A full-session import failed (message is safe to show users)."""


class ProfileExistsError(FullSessionError):
    """Our app already has a profile with the AdsPower profile's name."""


class AdsPowerProfileNotFoundError(FullSessionError):
    """The requested profile id/no does not exist in AdsPower."""


# ---------------------------------------------------------------------------
# Configuration / client
# ---------------------------------------------------------------------------

def _resolve_config(profile_manager, base_url, api_key):
    """Explicit argument > app setting > default/env (client-side)."""
    pm = profile_manager
    if base_url is None and pm is not None:
        base_url = pm.get_setting(SETTING_BASE_URL) or None
    if api_key is None and pm is not None:
        api_key = pm.get_setting(SETTING_API_KEY) or None
        if api_key:
            # Phase 1 / D2+C3: the key is stored Fernet-encrypted
            # ("enc:" prefix, like the backup password). A legacy
            # plaintext value still works and is migrated to
            # encrypted form on first read.
            from src.security.crypto import (
                decrypt_str, encrypt_str, is_encrypted)
            if is_encrypted(api_key):
                try:
                    api_key = decrypt_str(api_key[len("enc:"):]) or None
                except Exception:
                    api_key = None
            else:
                try:
                    pm.set_setting(SETTING_API_KEY,
                                   "enc:" + encrypt_str(api_key))
                except Exception:
                    pass
    return base_url or DEFAULT_BASE_URL, api_key


def _client(profile_manager, base_url, api_key, client=None):
    if client is not None:
        return client
    base, key = _resolve_config(profile_manager, base_url, api_key)
    return AdsPowerClient(base_url=base, api_key=key)


def _wrap_ads_error(exc: AdsPowerError) -> FullSessionError:
    """Translate a client error; transport failures get the how-to hint."""
    msg = str(exc)
    if " failed:" in msg:  # transport-level failure (URLError/OSError)
        return FullSessionError("%s (%s)" % (UNREACHABLE_HINT, msg))
    return FullSessionError(msg)


# ---------------------------------------------------------------------------
# Listing (shared by the "Connect" step of every surface)
# ---------------------------------------------------------------------------

def _profile_ref(item) -> tuple:
    """(id, no) of a raw AdsPower list item, as strings (either may be
    empty when the export shape lacks it)."""
    pid = _first(item, "user_id", "profile_id", "id", default="")
    pno = _first(item, "profile_no", "serial_number", "no", default="")
    return str(pid or ""), str(pno or "")


def list_adspower_profiles(*, base_url=None, api_key=None,
                           profile_manager=None, client=None) -> list:
    """List AdsPower profiles: ``[{id, no, name, group_name, running}]``.

    :raises FullSessionError: when AdsPower is unreachable or errors.
    """
    pm = profile_manager or ProfileManager()
    ads = _client(pm, base_url, api_key, client=client)
    try:
        items = []
        page = 1
        while page <= 100:  # 10k cap; a full page means keep paging
            batch = ads.list_profiles(page=page, page_size=100)
            items.extend(batch)
            if len(batch) < 100:
                break
            page += 1
    except AdsPowerError as exc:
        raise _wrap_ads_error(exc)
    out = []
    for item in items:
        pid, pno = _profile_ref(item)
        running = False
        if pid:
            try:
                data = ads.active_profile(pid)
                running = str(data.get("status") or "").lower() == "active"
            except AdsPowerError:
                running = False
        out.append({
            "id": pid,
            "no": pno,
            "name": _first(item, "name", "title", "profile_name",
                           default="imported profile"),
            "group_name": _first(item, "group_name", "group", default="")
                        or "",
            "running": running,
        })
    return out


def _find_item(items, ref):
    ref = str(ref)
    for item in items:
        pid, pno = _profile_ref(item)
        if ref and (ref == pid or ref == pno):
            return item
    return None


# ---------------------------------------------------------------------------
# The import itself
# ---------------------------------------------------------------------------

_SAFE_NOTE_RE = re.compile(r"server='[^']*'")


def _safe_notes(issues, summary, started_by_us, was_running):
    """User-facing notes: counts and safe text only, never values.

    ``profile_from_export`` issues are human-readable by design, except
    one that embeds the proxy server string — that detail is scrubbed.
    """
    notes = ["IndexedDB auth state cannot be captured from a "
             "running AdsPower profile; sites keeping auth only "
             "there may ask for a fresh login."]
    for issue in issues or []:
        notes.append(_SAFE_NOTE_RE.sub("server='...'", str(issue)))
    made = summary.get("session_cookies_made_persistent") or 0
    if made:
        notes.append(
            "%d session cookie(s) were given a 30-day expiry so the "
            "login survives restarts." % made)
    if started_by_us:
        notes.append("The AdsPower profile was started for this import "
                     "and stopped again afterwards.")
    elif was_running:
        notes.append("The AdsPower profile was already running and "
                     "was left running.")
    return notes


def _cdp_browser_identity(endpoint):
    """Browser GUID from CDP /json/version, or None.

    L6-13: /browser/active may carry no debug_port, so endpoint
    comparison alone cannot prove the running instance is the one
    we started. The webSocketDebuggerUrl embeds a per-launch
    browser GUID — same GUID = same instance, even if the user
    restarted the profile onto the same port.
    """
    if not endpoint:
        return None
    try:
        import json as _json
        import urllib.request
        with urllib.request.urlopen(
                endpoint.rstrip("/") + "/json/version",
                timeout=2) as resp:
            data = _json.loads(resp.read().decode("utf-8", "replace"))
        ws = str(data.get("webSocketDebuggerUrl") or "")
        return ws.rsplit("/", 1)[-1] or None
    except Exception:
        return None


def run_full_session_import(profile_ref, *, base_url=None, api_key=None,
                            profile_manager=None, proxy_manager=None,
                            client=None, headless=True) -> dict:
    """Import one live AdsPower profile, session and tabs included.

    :param profile_ref: the AdsPower profile's id (``user_id``) or its
        profile number (``profile_no``), as shown by
        :func:`list_adspower_profiles`.
    :return: counts-only ``{profile, tabs, cookies, origins, notes}``.
    :raises ProfileExistsError: our app already has that profile name.
    :raises AdsPowerProfileNotFoundError: no such profile in AdsPower.
    :raises FullSessionError: AdsPower unreachable or a stage failed.
        When a later stage fails, the settings-created profile is
        KEPT (imports never delete) and the message says so.
    """
    pm = profile_manager or ProfileManager()
    pxm = proxy_manager or ProxyManager()
    ads = _client(pm, base_url, api_key, client=client)

    # -- 1: find the AdsPower profile ----------------------------------
    item = None
    try:
        page = 1
        while page <= 100 and item is None:
            batch = ads.list_profiles(page=page, page_size=100)
            item = _find_item(batch, profile_ref)
            if len(batch) < 100:
                break
            page += 1
    except AdsPowerError as exc:
        raise _wrap_ads_error(exc)
    if item is None:
        raise AdsPowerProfileNotFoundError(
            "AdsPower profile '%s' was not found. Refresh the AdsPower "
            "profile list and try again." % profile_ref)
    ads_id, _ads_no = _profile_ref(item)
    # Strip once, use everywhere (M7: " Foo " created Foo then
    # applied to " Foo ").
    name = str(_first(item, "name", "title", "profile_name",
                      default="imported profile")).strip() \
        or "imported profile"
    item = dict(item)
    item["name"] = name

    # -- 2: create OUR profile from its settings (never overwrite) -----
    try:
        _existing = pm.get(name)
        if _existing.get("deleted_at") is not None:
            raise ProfileExistsError(
                "A profile named '%s' is in trash here. Restore or "
                "permanently delete it first — a full-session import "
                "never overwrites or purges trash." % name)
        raise ProfileExistsError(
            "A profile named '%s' already exists here. Rename or "
            "delete it first — a full-session import never overwrites "
            "an existing profile." % name)
    except KeyError:
        pass
    try:
        persona, issues = profile_from_export(
            item, profile_manager=pm, proxy_manager=pxm,
            engine="patchright")
    except ValueError as exc:
        if "already exists" in str(exc) or "in trash" in str(exc):
            raise ProfileExistsError(
                "A profile named '%s' already exists here. Rename or "
                "delete it first — a full-session import never "
                "overwrites an existing profile." % name)
        raise FullSessionError("Could not create profile '%s': %s"
                               % (name, exc))

    started_by_us = False
    was_running = None  # tri-state: unknown != not running (M7)
    start_endpoint = None
    start_identity = None
    try:
        # -- 3: make sure the AdsPower profile is running -------------
        try:
            active = ads.active_profile(ads_id)
            was_running = (str(active.get("status") or "").lower()
                           == "active")
        except AdsPowerError:
            was_running = None  # unknown: never stop it afterwards
        try:
            # Start also returns the endpoints of an already-running
            # profile, which is the only way to learn its debug port.
            start_data = ads.start_profile(ads_id)
        except AdsPowerError as exc:
            raise _wrap_ads_error(exc)
        started_by_us = was_running is False
        try:
            endpoint = ads.cdp_endpoint(start_data)
            start_endpoint = endpoint
        except AdsPowerError as exc:
            raise FullSessionError(str(exc))
        if started_by_us:
            start_identity = _cdp_browser_identity(start_endpoint)

        # -- 4: extract the live session (memory only, M5: no
        # plaintext package file left in migrations/ on crash) ----
        pkg = extract_session(endpoint, source="adspower",
                              profile_name=name,
                              profile_os=persona.get("os", "windows"))

        # -- 5: apply the session into the created profile ------------
        summary = apply_session_package(pkg, profile_manager=pm,
                                        profile_name=name,
                                        headless=headless)
    except FullSessionError as exc:
        raise FullSessionError(
            "%s (The profile '%s' was created from its AdsPower "
            "settings and kept; delete it before retrying.)"
            % (exc, name))
    except Exception as exc:
        raise FullSessionError(
            "Full-session import of '%s' failed: %s (The profile was "
            "created from its AdsPower settings and kept; delete it "
            "before retrying.)" % (name, exc))
    finally:
        # -- 6+7: stop AdsPower (only if we started it), drop package -
        if started_by_us:
            # Re-check immediately before stop (M7): compare the
            # debug endpoint — if it changed, the user restarted
            # the profile themselves; never stop THEIR instance.
            # Unknown endpoint/status also means do not stop.
            try:
                still = ads.active_profile(ads_id)
                still_running = (str(still.get("status") or "")
                                 .lower() == "active")
                still_endpoint = None
                if still.get("debug_port"):
                    try:
                        still_endpoint = ads.cdp_endpoint(still)
                    except Exception:
                        still_endpoint = None
                # L6-13: unknown endpoint (no debug_port) means
                # do NOT stop on endpoint evidence alone — it may
                # be the user's restarted instance. Stop only a
                # proven-same instance: same endpoint, or same
                # CDP browser GUID at the start endpoint.
                proven_same = (
                    still_endpoint is not None
                    and still_endpoint == start_endpoint) or (
                    start_identity is not None
                    and _cdp_browser_identity(start_endpoint)
                    == start_identity)
                if still_running and proven_same:
                    ads.stop_profile(ads_id)
            except Exception:
                pass  # never mask the import's own outcome

    return {
        "profile": name,
        "tabs": summary.get("tabs", len(pkg["tabs"])),
        "cookies": summary.get("cookies_applied", 0),
        "origins": summary.get("origins_applied", 0),
        "notes": _safe_notes(issues, summary, started_by_us, was_running),
    }
