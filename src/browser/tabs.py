"""Startup-URL opening and open-tab persistence, shared by both engines.

Two features live here so the Camoufox launcher
(:mod:`src.browser.launcher`) and the Patchright engine
(:mod:`src.engines.patchright_engine`) share ONE implementation:

1. **Startup URLs** — the persona field ``startup_urls`` is stored and
   editable (GUI textarea, one URL per line; the preferences default is
   ``";"``-joined; the profile DB stores a JSON list) but historically
   no engine ever read it, so every launch landed on a blank page.
   :func:`open_startup_and_saved_tabs` navigates the initial page to
   the first URL and opens the rest in new pages.

2. **Tab persistence** (the CloutFox ``tabs.json`` pattern) — on
   ``close()`` the launched wrappers snapshot the URLs of all open
   pages to ``tabs.json`` inside the profile's user-data dir; on the
   next launch those tabs are restored after the startup URLs
   (deduped against them).

Failure policy: a dead startup/saved URL must never fail a launch, and
a failed snapshot must never break ``close()``. Every navigation and
file operation here swallows its own errors (logging a ``print``) —
callers can rely on these helpers not raising.
"""

import json
import os
import re
import secrets
import time
from datetime import datetime, timezone

#: File (inside a profile's user_data_dir) holding the saved open tabs.
TABS_FILENAME = "tabs.json"

#: Maximum number of tabs persisted / restored.
MAX_TABS = 25

#: Per-navigation timeout (ms) for startup / restored tabs.
NAV_TIMEOUT_MS = 8000

#: Overall restore budget (seconds). Phase 3 / B9: sequential
#: 15s x 25 tabs could block launch ~6 minutes before the owner
#: loop/watchdog even started. Restore now stops opening further
#: tabs once the budget is spent (logged, tabs stay saved for the
#: next launch) and each navigation's timeout is capped by the
#: remaining budget.
RESTORE_BUDGET_S = 30.0

_SPLIT_RE = re.compile(r"[;\r\n]+")


def normalize_startup_urls(value) -> list:
    """Normalize a ``startup_urls`` value to a clean list of http(s) URLs.

    Accepts every shape the codebase writes:

    * a list/tuple of strings (DB JSON, GUI create/edit payloads),
    * a single string, possibly ``";"``- or newline-joined (the GUI
      preferences default is ``";"``-joined; textareas are
      newline-joined),
    * ``None`` / empty -> ``[]``.

    Entries are stripped, non-http(s) entries dropped, and duplicates
    removed (first occurrence wins, order preserved).
    """
    if value is None:
        return []
    raw_items = []
    if isinstance(value, str):
        raw_items = _SPLIT_RE.split(value)
    elif isinstance(value, (list, tuple)):
        for item in value:
            if isinstance(item, str):
                # A list entry may itself be ";"- or newline-joined.
                raw_items.extend(_SPLIT_RE.split(item))
            elif item is not None:
                raw_items.append(str(item))
    else:
        raw_items = _SPLIT_RE.split(str(value))
    urls = []
    seen = set()
    for item in raw_items:
        url = (item or "").strip()
        if not url or url in seen:
            continue
        lowered = url.lower()
        if not (lowered.startswith("http://")
                or lowered.startswith("https://")):
            continue
        seen.add(url)
        urls.append(url)
        if len(urls) >= MAX_TABS:
            break
    return urls


def tabs_file_path(user_data_dir):
    """Return the ``tabs.json`` path for a profile dir (or None)."""
    if not user_data_dir:
        return None
    return os.path.join(user_data_dir, TABS_FILENAME)


def load_saved_tabs(user_data_dir) -> list:
    """Load saved tab URLs from ``tabs.json`` in ``user_data_dir``.

    Returns ``[]`` when the file is missing, unreadable, or corrupt —
    silently, by design (a bad tabs file must never block a launch).
    Saved entries go through the same http(s)/dedupe normalization as
    startup URLs and are capped at :data:`MAX_TABS`.
    """
    path = tabs_file_path(user_data_dir)
    if not path:
        return []
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        return []
    if isinstance(data, dict):
        tabs = data.get("tabs")
    else:
        tabs = data
    return normalize_startup_urls(tabs)[:MAX_TABS]


def collect_tab_urls(pages) -> list:
    """Collect persistable URLs from an iterable of pages.

    Skips ``about:blank`` and empty URLs and pages whose ``url`` cannot
    be read; dedupes (order preserved) and caps at :data:`MAX_TABS`.
    """
    urls = []
    seen = set()
    for page in pages or []:
        try:
            url = page.url
        except Exception:
            continue
        url = (url or "").strip() if isinstance(url, str) else ""
        if not url or url == "about:blank" or url in seen:
            continue
        if not url.lower().startswith(("http://", "https://")):
            continue
        seen.add(url)
        urls.append(url)
        if len(urls) >= MAX_TABS:
            break
    return urls


def save_tabs(user_data_dir, urls, allow_empty=False) -> bool:
    """Write ``urls`` to ``tabs.json`` in ``user_data_dir`` atomically.

    Phase 3 / B9: (1) an empty ``urls`` never overwrites a non-empty
    saved set unless ``allow_empty`` — closing after an X-close/crash
    (pages already gone) or a partway-failed launch used to erase the
    previous session's tabs; (2) the write is tmp-file + fsync +
    ``os.replace`` so a crash mid-write cannot corrupt the JSON.
    Returns True on success. Any failure is swallowed (returns
    False): persisting tabs is best-effort and must never break
    ``close()``.
    """
    path = tabs_file_path(user_data_dir)
    if not path:
        return False
    urls = list(urls or [])[:MAX_TABS]
    if not urls and not allow_empty:
        saved = load_saved_tabs(user_data_dir)
        if saved:
            print("[TABS] empty snapshot ignored; keeping %d saved tab(s)"
                  % len(saved))
            return False
    tmp = "%s.tmp-%s" % (path, secrets.token_hex(6))
    try:
        payload = {
            "tabs": urls,
            "saved_at": datetime.now(timezone.utc).isoformat(),
        }
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        return True
    except Exception as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        print("[TABS] could not save tabs.json: %s" % exc)
        return False


# URLs that restore failed/timed out on, per profile dir (M3): a close
# snapshot must not erase a tab that never got restored this launch.
_PENDING_RESTORE = {}


def _pending_key(user_data_dir):
    return os.path.abspath(user_data_dir) if user_data_dir else None


def snapshot_tabs(context_or_pages, user_data_dir) -> bool:
    """Snapshot the open pages' URLs to ``tabs.json``. Never raises.

    Empty-snapshot rule: only pages that are provably live AND whose
    URL is readable count as "user blanked every tab". Pages whose
    ``url`` raises, or that report closed, are a dying browser
    (X-close/crash race, M4) — the saved set is kept. Tabs whose
    restore failed this launch (M3) are merged back so a close
    snapshot cannot permanently lose them.
    """
    try:
        pages = getattr(context_or_pages, "pages", None)
        if pages is None:
            pages = context_or_pages
        pages = list(pages or [])
        readable_live = 0
        for page in pages:
            try:
                if hasattr(page, "is_closed") and page.is_closed():
                    continue
                _ = page.url
                readable_live += 1
            except Exception:
                continue
        urls = collect_tab_urls(pages)
        pending = _PENDING_RESTORE.pop(_pending_key(user_data_dir), [])
        for url in pending:
            if url not in urls and len(urls) < MAX_TABS:
                urls.append(url)
        if not urls and pages and readable_live == 0:
            # Dying browser: never erase saved tabs (M4).
            return save_tabs(user_data_dir, [], allow_empty=False)
        return save_tabs(user_data_dir, urls,
                         allow_empty=bool(readable_live) and not urls)
    except Exception as exc:
        print("[TABS] tab snapshot failed: %s" % exc)
        return False


def open_startup_and_saved_tabs(context, initial_page, startup_urls,
                                user_data_dir=None, restore_tabs=True):
    """Open startup URLs, then restore saved tabs. Never raises.

    Args:
        context: The launched ``BrowserContext`` (``.pages`` /
            ``.new_page()``).
        initial_page: The page the engine created for this launch. The
            first URL is navigated in this page.
        startup_urls: Raw persona ``startup_urls`` value (any shape
            accepted by :func:`normalize_startup_urls`).
        user_data_dir: Profile dir holding ``tabs.json``; saved tabs
            are opened after the startup URLs, deduped against them
            (and against pages already showing that URL, e.g. a
            browser-restored session). May be None to skip restore.

    Returns:
        The page showing the first opened URL, or ``initial_page``
        when there was nothing to open (behaviour is then exactly the
        pre-feature behaviour: no navigation calls at all).
    """
    try:
        startup = normalize_startup_urls(startup_urls)
        saved = (load_saved_tabs(user_data_dir)
                 if user_data_dir and restore_tabs is not False else [])
        urls = (startup + [u for u in saved if u not in startup])[:MAX_TABS]
        if not urls:
            return initial_page
        failed = []

        def _record_pending():
            if failed and user_data_dir:
                key = _pending_key(user_data_dir)
                merged = list(dict.fromkeys(
                    _PENDING_RESTORE.get(key, []) + failed))
                _PENDING_RESTORE[key] = merged[:MAX_TABS]
        deadline = time.monotonic() + RESTORE_BUDGET_S

        try:
            pages = list(context.pages)
        except Exception:
            pages = []
        if initial_page is not None and initial_page not in pages:
            pages.insert(0, initial_page)

        used = set()          # id(page) already assigned a URL
        first_page = None

        def _claim(page):
            used.add(id(page))
            return page

        for index, url in enumerate(urls):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                print("[TABS] restore budget %.0fs spent; %d tab(s) "
                      "left for next launch"
                      % (RESTORE_BUDGET_S, len(urls) - index))
                failed.extend(u for u in urls[index:] if u in saved)
                break
            # Already open (e.g. session restore): claim it, don't
            # navigate again.
            already = None
            for page in pages:
                if id(page) in used:
                    continue
                try:
                    if page.url == url:
                        already = page
                        break
                except Exception:
                    continue
            if already is not None:
                _claim(already)
                if first_page is None:
                    first_page = already
                continue

            target = None
            if first_page is None and not used \
                    and initial_page is not None:
                # First URL goes into the launch's initial page.
                target = initial_page
            else:
                # Reuse an existing blank page before creating one
                # (Patchright leaves an extra initial blank page).
                for page in pages:
                    if id(page) in used:
                        continue
                    try:
                        if (page.url or "") in ("", "about:blank"):
                            target = page
                            break
                    except Exception:
                        continue
                if target is None:
                    try:
                        target = context.new_page()
                        pages.append(target)
                    except Exception as exc:
                        print("[TABS] could not open new page for "
                              "%s: %s" % (url, exc))
                        if url in saved:
                            failed.append(url)
                        continue
            _claim(target)
            try:
                remaining_ms = int(max(
                    250.0, (deadline - time.monotonic()) * 1000))
                target.goto(url, wait_until="domcontentloaded",
                            timeout=min(NAV_TIMEOUT_MS, remaining_ms))
            except Exception as exc:
                # A dead startup URL must never fail the launch.
                # But target-closed means the BROWSER died during
                # startup navigation — say so loudly; this was the
                # only trace of Husnain's auto-close (Dec 12).
                if "has been closed" in str(exc) \
                        or "TargetClosed" in type(exc).__name__:
                    print("[TABS] BROWSER DIED during startup "
                          "navigation to %s: %s" % (url, exc),
                          flush=True)
                else:
                    print("[TABS] startup navigation failed for "
                          "%s: %s" % (url, exc), flush=True)
                if url in saved:
                    failed.append(url)
                continue
            if first_page is None:
                first_page = target
        _record_pending()
        return first_page or initial_page
    except Exception as exc:
        print("[TABS] opening startup/saved tabs failed: %s" % exc)
        return initial_page
