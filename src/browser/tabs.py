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
from datetime import datetime, timezone

#: File (inside a profile's user_data_dir) holding the saved open tabs.
TABS_FILENAME = "tabs.json"

#: Maximum number of tabs persisted / restored.
MAX_TABS = 25

#: Per-navigation timeout (ms) for startup / restored tabs.
NAV_TIMEOUT_MS = 15000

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
        seen.add(url)
        urls.append(url)
        if len(urls) >= MAX_TABS:
            break
    return urls


def save_tabs(user_data_dir, urls) -> bool:
    """Write ``urls`` to ``tabs.json`` in ``user_data_dir``.

    Returns True on success. Any failure is swallowed (returns False):
    persisting tabs is best-effort and must never break ``close()``.
    """
    path = tabs_file_path(user_data_dir)
    if not path:
        return False
    try:
        payload = {
            "tabs": list(urls or [])[:MAX_TABS],
            "saved_at": datetime.now(timezone.utc).isoformat(),
        }
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        return True
    except Exception as exc:
        print("[TABS] could not save tabs.json: %s" % exc)
        return False


def snapshot_tabs(context_or_pages, user_data_dir) -> bool:
    """Snapshot the open pages' URLs to ``tabs.json``. Never raises.

    ``context_or_pages`` may be a Playwright ``BrowserContext`` (its
    ``.pages`` is read) or a plain iterable of pages.
    """
    try:
        pages = getattr(context_or_pages, "pages", None)
        if pages is None:
            pages = context_or_pages
        return save_tabs(user_data_dir, collect_tab_urls(pages))
    except Exception as exc:
        print("[TABS] tab snapshot failed: %s" % exc)
        return False


def open_startup_and_saved_tabs(context, initial_page, startup_urls,
                                user_data_dir=None):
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
        saved = load_saved_tabs(user_data_dir) if user_data_dir else []
        urls = startup + [u for u in saved if u not in startup]
        if not urls:
            return initial_page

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

        for url in urls:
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
                        continue
            _claim(target)
            try:
                target.goto(url, wait_until="domcontentloaded",
                            timeout=NAV_TIMEOUT_MS)
            except Exception as exc:
                # A dead startup URL must never fail the launch.
                print("[TABS] startup navigation failed for %s: %s"
                      % (url, exc))
                continue
            if first_page is None:
                first_page = target
        return first_page or initial_page
    except Exception as exc:
        print("[TABS] opening startup/saved tabs failed: %s" % exc)
        return initial_page
