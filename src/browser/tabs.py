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

#: Maximum leftover tabs persisted in tabs.json ``pending`` (Lane A):
#: saved tabs that could not open this launch (startup URLs filled
#: the cap, restore budget spent, restore_tabs=off) are kept here
#: across backend restarts instead of living only in memory, where
#: the next close snapshot erased them for good.
MAX_PENDING_TABS = 100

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


def _normalize_uncapped(items) -> list:
    """Normalize URL items without the MAX_TABS cap (chunked)."""
    items = items if isinstance(items, list) else [items]
    out = []
    for i in range(0, len(items), MAX_TABS):
        for url in normalize_startup_urls(items[i:i + MAX_TABS]):
            if url not in out:
                out.append(url)
    return out


def _load_tabs_payload(user_data_dir) -> dict:
    path = tabs_file_path(user_data_dir)
    if not path:
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        return {}
    if isinstance(data, dict):
        return data
    return {"tabs": data}


def _load_saved_tabs_uncapped(user_data_dir) -> list:
    """All saved tabs without the MAX_TABS cap (F22 accounting)."""
    return _normalize_uncapped(
        _load_tabs_payload(user_data_dir).get("tabs"))


def _load_pending_tabs(user_data_dir) -> list:
    """Persisted leftover tabs (Lane A), oldest first, capped."""
    pending = _normalize_uncapped(
        _load_tabs_payload(user_data_dir).get("pending"))
    return pending[:MAX_PENDING_TABS]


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


def save_tabs(user_data_dir, urls, allow_empty=False, pending=None) -> bool:
    """Write ``urls`` to ``tabs.json`` in ``user_data_dir`` atomically.

    Phase 3 / B9: (1) an empty ``urls`` never overwrites a non-empty
    saved set unless ``allow_empty`` — closing after an X-close/crash
    (pages already gone) or a partway-failed launch used to erase the
    previous session's tabs; (2) the write is tmp-file + fsync +
    ``os.replace`` so a crash mid-write cannot corrupt the JSON.
    Returns True on success. Any failure is swallowed (returns
    False): persisting tabs is best-effort and must never break
    ``close()``.

    Lane A: ``pending`` is the persisted leftover set (saved tabs
    that did not open this launch). ``pending=None`` preserves the
    on-disk pending set, so unrelated saves (launcher merges) never
    wipe it; pass an explicit list (possibly empty) to replace it.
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
    if pending is None:
        pending = _load_pending_tabs(user_data_dir)
    else:
        pending = _normalize_uncapped(list(pending or []))
        if len(pending) > MAX_PENDING_TABS:
            print("[TABS] pending leftover capped at %d; %d tab(s) "
                  "dropped" % (MAX_PENDING_TABS,
                               len(pending) - MAX_PENDING_TABS))
            pending = pending[:MAX_PENDING_TABS]
    tmp = "%s.tmp-%s" % (path, secrets.token_hex(6))
    try:
        payload = {
            "tabs": urls,
            "pending": pending,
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
# F22: keyed by dir identity (path + inode/ctime) with an expiry —
# a deleted+recreated profile at the same path must not resurrect
# the old profile's pending tabs, and entries never live forever.
_PENDING_RESTORE = {}  # key -> (expires_at, [urls])
_PENDING_TTL_S = 3600.0


def _pending_key(user_data_dir):
    if not user_data_dir:
        return None
    ident = ""
    try:
        st = os.stat(user_data_dir)
        ident = "%s:%s" % (st.st_ino, int(st.st_ctime))
    except OSError:
        pass
    return (os.path.abspath(user_data_dir), ident)


def _pending_get(key):
    entry = _PENDING_RESTORE.get(key)
    if entry is None:
        return []
    expires, urls = entry
    if time.time() > expires:
        _PENDING_RESTORE.pop(key, None)
        return []
    return list(urls)


def _pending_set(key, urls):
    if key is None:
        return
    if urls:
        _PENDING_RESTORE[key] = (time.time() + _PENDING_TTL_S,
                                 list(urls))
    else:
        _PENDING_RESTORE.pop(key, None)


def snapshot_tabs(context_or_pages, user_data_dir) -> bool:
    """Snapshot the open pages' URLs to ``tabs.json``. Never raises.

    Empty-snapshot rule: only pages that are provably live AND whose
    URL is readable count as "user blanked every tab". Pages whose
    ``url`` raises, or that report closed, are a dying browser
    (X-close/crash race, M4) — the saved set is kept. Tabs whose
    restore failed this launch (M3) are merged back so a close
    snapshot cannot permanently lose them.

    Lane5: a MIXED snapshot (one readable blank page + one closing
    page whose URL is already unreadable) used to count as a
    deliberate blank session and erase every saved tab. Any page
    whose URL could not be captured makes the snapshot partial:
    saved tabs are merged back (never erased by a partial view),
    and an empty partial snapshot never overwrites a non-empty
    saved set. A snapshot where every page is provably live and
    readable-blank still clears, as before.
    """
    try:
        pages = getattr(context_or_pages, "pages", None)
        if pages is None:
            pages = context_or_pages
        pages = list(pages or [])
        readable_live = 0
        uncaptured = 0
        for page in pages:
            try:
                closed = bool(hasattr(page, "is_closed")
                              and page.is_closed())
                url = page.url
            except Exception:
                uncaptured += 1
                continue
            if closed:
                # A closing page whose http(s) URL is still readable
                # is captured by collect_tab_urls below; a closing
                # blank/unreadable one may have held a real tab.
                if not (isinstance(url, str)
                        and url.lower().startswith(
                            ("http://", "https://"))):
                    uncaptured += 1
                continue
            readable_live += 1
        urls = collect_tab_urls(pages)
        if not urls and uncaptured:
            # Empty partial snapshot: never overwrite saved tabs.
            return save_tabs(user_data_dir, [], allow_empty=False)
        key = _pending_key(user_data_dir)
        # Lane A: leftover tabs persist in tabs.json ``pending``,
        # so a backend restart between launch and close cannot
        # lose them; memory is only a same-process supplement.
        pending = list(dict.fromkeys(
            _pending_get(key) + _load_pending_tabs(user_data_dir)))
        if uncaptured:
            # Partial view of a dying/closing browser: tabs we
            # could not read may be among the saved set — merge it
            # back rather than snapshot a subset over it.
            pending = list(dict.fromkeys(
                pending + _load_saved_tabs_uncapped(user_data_dir)))
        leftover = []
        for url in pending:
            if url in urls:
                continue
            if len(urls) < MAX_TABS:
                urls.append(url)
            else:
                leftover.append(url)  # F22: stays pending, not dropped
        _pending_set(key, leftover)
        if not urls and (uncaptured or not readable_live):
            # Dying/partial browser: never erase saved tabs (M4).
            return save_tabs(user_data_dir, [], allow_empty=False)
        # Leftover pending is persisted, not just remembered: a
        # snapshot at the MAX_TABS cap (e.g. 25 startup tabs open)
        # must not erase the saved tabs that never got to open.
        # A deliberate all-blank close has urls==[] only when no
        # pending existed to merge back, so pending=[] is exact.
        return save_tabs(user_data_dir, urls,
                         allow_empty=bool(readable_live) and not urls
                         and not uncaptured,
                         pending=leftover)
    except Exception as exc:
        print("[TABS] tab snapshot failed: %s" % exc)
        return False


def _url_equiv_key(url):
    """Equivalence key for native-restore vs tabs.json matching.

    Native Firefox session restore and the tabs.json snapshot are
    two records of the same tabs; exact-string matching missed
    equivalent spellings (``https://a.example`` saved vs
    ``https://a.example/`` restored, host case, default port) and
    opened a duplicate. Only spelling differences that cannot be
    a different resource are folded: scheme/host case, default
    port, and empty-vs-``/`` root path. Path/query/fragment stay
    exact.
    """
    try:
        from urllib.parse import urlsplit
        parts = urlsplit(str(url or ""))
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        if scheme not in ("http", "https") or not host:
            return None
        port = parts.port
        if (scheme, port) in (("http", 80), ("https", 443)):
            port = None
        path = parts.path or "/"
        return (scheme, host, port, path, parts.query, parts.fragment)
    except Exception:
        return None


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
        disk_tabs = (_load_saved_tabs_uncapped(user_data_dir)
                     if user_data_dir else [])
        disk_pending = (_load_pending_tabs(user_data_dir)
                        if user_data_dir else [])
        # Lane A: pending leftover restores BEFORE the snapshot
        # tabs (it is the older, never-opened set); deduped.
        saved_all = list(dict.fromkeys(disk_pending + disk_tabs))
        if restore_tabs is False:
            # Restore off must not erase saved tabs: they move to
            # persisted pending and the close snapshot preserves
            # them until a restore-on launch actually opens them.
            saved = []
            combined = list(startup)
            failed = [u for u in saved_all if u not in startup]
        else:
            saved = saved_all
            combined = startup + [u for u in saved if u not in startup]
            # F22: saved tabs truncated by the cap are pending,
            # never silently dropped (next snapshot erased them).
            failed = [u for u in combined[MAX_TABS:] if u in saved]
        urls = combined[:MAX_TABS]

        def _persist_pending(pending):
            if not user_data_dir:
                return
            key = _pending_key(user_data_dir)
            _pending_set(key, list(dict.fromkeys(
                _pending_get(key) + pending)))
            if list(pending) != disk_pending:
                save_tabs(user_data_dir, disk_tabs[:MAX_TABS],
                          allow_empty=True, pending=pending)

        # Persist the known leftover BEFORE opening anything, so a
        # crash/backend restart mid-launch cannot lose it.
        if failed:
            _persist_pending(list(dict.fromkeys(
                [u for u in disk_pending if u not in startup]
                + failed)))
        if not urls:
            return initial_page

        def _record_pending():
            if not user_data_dir:
                return
            # Opened pending tabs stay pending until the close
            # snapshot re-captures them (its merge drops pending
            # URLs present in the snapshot): clearing them here
            # would lose them if the browser crashes before close.
            pending_after = list(dict.fromkeys(
                failed
                + [u for u in disk_pending if u not in startup]
                + [u for u in disk_tabs[MAX_TABS:]
                   if u not in startup]))
            _persist_pending(pending_after)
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
            # Native session restore may surface pages after we
            # started; refresh so a late-appearing restored tab is
            # claimed instead of duplicated from tabs.json.
            try:
                for page in list(context.pages):
                    if page not in pages:
                        pages.append(page)
            except Exception:
                pass
            # Already open (e.g. session restore): claim it, don't
            # navigate again. Equivalent spellings count (above).
            already = None
            want = _url_equiv_key(url)
            for page in pages:
                if id(page) in used:
                    continue
                try:
                    if page.url == url or (
                            want is not None
                            and _url_equiv_key(page.url) == want):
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
                if "not restoring" in str(exc).lower():
                    # The target is a native session-restore tab
                    # that is not ready to navigate ("Given tab is
                    # not restoring"). Leave it to finish restoring
                    # (never close/navigate it) and open this URL
                    # in a fresh page instead of losing it.
                    try:
                        retry = context.new_page()
                        pages.append(retry)
                        _claim(retry)
                        remaining_ms = int(max(
                            250.0,
                            (deadline - time.monotonic()) * 1000))
                        retry.goto(
                            url, wait_until="domcontentloaded",
                            timeout=min(NAV_TIMEOUT_MS, remaining_ms))
                    except Exception as retry_exc:
                        print("[TABS] startup navigation failed for "
                              "%s: %s" % (url, retry_exc), flush=True)
                        if url in saved:
                            failed.append(url)
                        continue
                    if first_page is None:
                        first_page = retry
                    continue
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
