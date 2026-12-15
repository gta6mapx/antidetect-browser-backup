"""Extract a live session from a running Chromium over CDP.

Connects to a Chromium that is already running with a remote-debugging
port (e.g. an AdsPower profile started through its Local API) and reads
everything a session migration needs:

* every context's open pages -> the package's ``tabs`` list, and
* each context's Playwright ``storage_state()`` -> cookies +
  per-origin localStorage.

The source browser is treated as READ-ONLY: this module never closes
its pages, contexts or the browser itself. When it started its own
Playwright driver it stops that driver (which merely detaches from a
CDP-connected browser); when the caller lends its driver via
``playwright=`` the driver is left running.

CDP LIMITATIONS (verified experimentally against the patchright build
in this repo — they shape the implementation below):

* ``storage_state()`` through a CDP connection returns the persistent
  context's COOKIES correctly, but its ``origins`` (localStorage) list
  comes back EMPTY — and ``storage_state(indexed_db=True)`` over CDP
  returns no origins either, so IndexedDB is NOT captured from a live
  AdsPower profile (both verified experimentally on this VM,
  2026-12-12, against the vendored Patchright + Chromium: direct
  persistent context returns localStorage+IndexedDB and
  ``set_storage_state`` restores them across a relaunch; the CDP
  handle returns cookies only). localStorage is therefore harvested by
  evaluating ``Object.entries(localStorage)`` on each open page
  instead. Consequence: localStorage is captured only for origins
  that have an open tab at extraction time, and IndexedDB-only auth
  state does not survive a live import. The extractor still asks for
  ``indexed_db=True`` and merges whatever origins come back, so if a
  future driver returns them over CDP they are carried automatically
  (package v2).
* A NON-persistent context (``browser.new_context()``) reports no
  cookies at all through the CDP handle. Extraction therefore assumes
  the source is a persistent profile context — true for AdsPower,
  whose profiles are persistent Chromium user-data dirs.
* Page order over CDP follows target-discovery order, not the visual
  tab order; the package's tab list is unordered.
* ``sessionStorage`` is never captured (storage state has no
  representation for it); sites keeping auth only there need a
  fresh login after import.

Cookie values are session secrets: nothing here logs or prints them.
"""

import src._vendor  # noqa: F401  (must stay first: keeps vendored deps importable)

from src.migrate.session_package import build_package


def _origin_of(url):
    """Return the ``scheme://host[:port]`` origin of an http(s) URL."""
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    return "%s://%s" % (parts.scheme, parts.netloc)


def _harvest_local_storage(pages):
    """Read localStorage from open pages, grouped by origin.

    The working route over CDP (see the module docstring): evaluate on
    each page. Returns storage-state-shaped origin entries.
    """
    by_origin = {}
    for page in pages:
        url = page.url
        if not url or not (url.startswith("http://")
                           or url.startswith("https://")):
            continue
        try:
            entries = page.evaluate("() => Object.entries(localStorage)")
        except Exception:
            continue  # page may deny access (chrome pages, crashed, ...)
        if not entries:
            continue
        origin = _origin_of(url)
        bucket = by_origin.setdefault(origin, {})
        for name, value in entries:
            bucket[str(name)] = str(value)
    return [{"origin": origin,
             "localStorage": [{"name": n, "value": v}
                               for n, v in sorted(items.items())]}
            for origin, items in sorted(by_origin.items())]


def _merge_origins(cdp_origins, harvested):
    """Merge CDP-returned origins with page-harvested localStorage.

    Harvested localStorage wins per key (it is read live from the
    page); IndexedDB payloads from the CDP state are preserved.
    """
    from src.cookies.manager import normalize_origins
    return normalize_origins(list(cdp_origins or []) + list(harvested or []))


def extract_session(cdp_endpoint, source="adspower", profile_name=None,
                    profile_os="windows", proxy=None, playwright=None) -> dict:
    """Extract a session package from the Chromium at ``cdp_endpoint``.

    :param cdp_endpoint: ``http://127.0.0.1:<debug_port>`` of a running
        Chromium (AdsPower's start response carries the port).
    :param source: label stored in the package (e.g. ``"adspower"``).
    :param profile_name: name for the imported profile; defaults to the
        source browser's first page title, else ``"imported session"``.
    :param profile_os: OS hint stored in the package profile.
    :param proxy: optional proxy hint dict (host/port/type/...) stored
        in the package profile so the import can reuse the same proxy.
    :param playwright: an already-started sync Playwright instance to
        borrow (left running); when None a private one is started and
        stopped (detach only — the source browser keeps running).
    :return: a validated session-package dict (see
        :mod:`src.migrate.session_package`).
    """
    own_driver = playwright is None
    if own_driver:
        from patchright.sync_api import sync_playwright
        playwright = sync_playwright().start()
    try:
        browser = playwright.chromium.connect_over_cdp(cdp_endpoint)
        tabs, cookies, all_pages, cdp_origins = [], [], [], []
        for context in browser.contexts:
            for page in context.pages:
                url = page.url
                if not url or not (url.startswith("http://")
                                   or url.startswith("https://")):
                    continue  # skip about:blank / chrome:// internals
                try:
                    title = page.title()
                except Exception:
                    title = ""
                tabs.append({"url": url, "title": title or ""})
                all_pages.append(page)
            state = None
            for kwargs in ({"indexed_db": True}, {}):
                try:
                    state = context.storage_state(**kwargs)
                    break
                except Exception:
                    continue
            if state:
                # Cookies DO come through storage_state() over CDP (for
                # persistent contexts); its origins do not (verified,
                # incl. indexed_db=True) — localStorage is harvested
                # from the pages below instead. Any origins that ever
                # do come back are merged in, IndexedDB included.
                cookies.extend(state.get("cookies") or [])
                cdp_origins.extend(state.get("origins") or [])
        # Dedupe across contexts (L9): same tab/cookie in two
        # contexts was duplicated. sessionStorage is NOT captured
        # (no storage-state representation) — documented in the
        # module docstring; import notes flag missing origins.
        _seen_tabs, _tabs = set(), []
        for _t in tabs:
            if _t["url"] not in _seen_tabs:
                _seen_tabs.add(_t["url"])
                _tabs.append(_t)
        tabs = _tabs
        from src.cookies.manager import _cookie_identity
        _by_cookie = {}
        for _c in cookies:
            if isinstance(_c, dict):
                # L6-14: partitioned cookies are distinct.
                _by_cookie[_cookie_identity(_c)] = _c
        cookies = list(_by_cookie.values())
        storage_state = {"cookies": cookies,
                         "origins": _merge_origins(
                             cdp_origins,
                             _harvest_local_storage(all_pages))}
    finally:
        if own_driver:
            try:
                playwright.stop()  # detaches; source browser keeps running
            except Exception:
                pass
    profile = {"name": profile_name or "imported session", "os": profile_os}
    if proxy:
        profile["proxy"] = dict(proxy)
    return build_package(source=source, profile=profile, tabs=tabs,
                         storage_state=storage_state)
