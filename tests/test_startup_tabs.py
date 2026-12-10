#!/usr/bin/env python3
"""Tests for startup-URL opening + tab persistence (tabs.json).

Phase 2 of the Dec 10 2026 fix plan: the persona field ``startup_urls``
was stored/editable but no engine ever read it, so a GUI launch landed
on a blank page. The shared logic lives in :mod:`src.browser.tabs` and
is wired into both engines (Camoufox via
:func:`src.browser.launcher.launch_profile`, Patchright via
``PatchrightEngine.launch_profile``); the launched wrappers snapshot
open tabs to ``tabs.json`` on ``close()`` and the next launch restores
them (deduped against the startup URLs).

All tests use fake contexts/pages — no real browser.

Covered:
(a) startup_urls list: first URL in the initial page, rest in new pages
(b) string-shaped startup_urls (";"-joined, newline-joined) normalize
(c) no startup_urls -> no navigation calls at all (old behaviour)
(d) a failing URL does not raise and the next URL still opens
(e) close() writes tabs.json with the open page URLs, skipping
    about:blank (both launched wrappers)
(f) an existing tabs.json is restored at launch, deduped vs startup
(g) a corrupt tabs.json is ignored silently
(h) Patchright shape: existing blank pages are reused before new ones
    are created (the engine leaves an extra initial blank page)
"""

import json
import os

from src.browser.tabs import (
    load_saved_tabs,
    normalize_startup_urls,
    open_startup_and_saved_tabs,
    snapshot_tabs,
)


class FakePage:
    def __init__(self, url="about:blank", fail_urls=()):
        self.url = url
        self.fail_urls = set(fail_urls)
        self.goto_calls = []
        self.closed = False

    def goto(self, url, wait_until=None, timeout=None):
        self.goto_calls.append(url)
        if url in self.fail_urls:
            raise RuntimeError("net::ERR_NAME_NOT_RESOLVED")
        self.url = url

    def close(self):
        self.closed = True


class FakeContext:
    def __init__(self, pages=(), fail_urls=()):
        self.pages = list(pages)
        self.fail_urls = set(fail_urls)
        self.new_page_calls = 0

    def new_page(self):
        self.new_page_calls += 1
        page = FakePage(fail_urls=self.fail_urls)
        self.pages.append(page)
        return page


# (b) normalization of every stored shape -------------------------------

def test_normalize_list_and_string_shapes():
    assert normalize_startup_urls(
        ["https://a.example", " https://b.example "]) == [
        "https://a.example", "https://b.example"]
    assert normalize_startup_urls(
        "https://a.example;https://b.example") == [
        "https://a.example", "https://b.example"]
    assert normalize_startup_urls(
        "https://a.example\nhttps://b.example\r\n") == [
        "https://a.example", "https://b.example"]
    assert normalize_startup_urls(None) == []
    assert normalize_startup_urls("") == []
    assert normalize_startup_urls([]) == []
    # Non-http(s) entries and duplicates are dropped.
    assert normalize_startup_urls(
        ["about:blank", "ftp://x.example", "https://a.example",
         "https://a.example"]) == ["https://a.example"]


# (a) startup list: first in initial page, rest in new pages ------------

def test_startup_list_opens_first_in_initial_rest_in_new_pages(tmp_path):
    initial = FakePage()
    ctx = FakeContext([initial])
    first = open_startup_and_saved_tabs(
        ctx, initial,
        ["https://one.example", "https://two.example",
         "https://three.example"],
        user_data_dir=str(tmp_path))
    assert first is initial
    assert initial.goto_calls == ["https://one.example"]
    assert ctx.new_page_calls == 2
    assert [p.url for p in ctx.pages] == [
        "https://one.example", "https://two.example",
        "https://three.example"]


def test_startup_string_shape_opens_tabs(tmp_path):
    initial = FakePage()
    ctx = FakeContext([initial])
    open_startup_and_saved_tabs(
        ctx, initial, "https://one.example; https://two.example",
        user_data_dir=str(tmp_path))
    assert [p.url for p in ctx.pages] == [
        "https://one.example", "https://two.example"]


# (c) no startup URLs -> no navigation calls ----------------------------

def test_no_startup_urls_makes_no_navigation_calls(tmp_path):
    initial = FakePage()
    ctx = FakeContext([initial])
    result = open_startup_and_saved_tabs(
        ctx, initial, [], user_data_dir=str(tmp_path))
    assert result is initial
    assert initial.goto_calls == []
    assert ctx.new_page_calls == 0
    # Same for a persona with the field missing/None.
    result = open_startup_and_saved_tabs(
        ctx, initial, None, user_data_dir=str(tmp_path))
    assert result is initial
    assert initial.goto_calls == []
    assert ctx.new_page_calls == 0


# (d) a failing URL never raises; the next URL still opens --------------

def test_failing_url_does_not_raise_and_next_opens(tmp_path):
    initial = FakePage(fail_urls={"https://dead.example"})
    ctx = FakeContext([initial], fail_urls={"https://dead.example"})
    first = open_startup_and_saved_tabs(
        ctx, initial,
        ["https://dead.example", "https://alive.example"],
        user_data_dir=str(tmp_path))
    assert "https://alive.example" in [p.url for p in ctx.pages]
    assert first.url == "https://alive.example"


# (h) blank pages are reused before creating new ones -------------------

def test_existing_blank_pages_are_reused_first(tmp_path):
    # Patchright shape: the context's own initial blank page plus the
    # page launch created — two blanks for two URLs, zero new pages.
    blank_a = FakePage()
    blank_b = FakePage()
    ctx = FakeContext([blank_a, blank_b])
    first = open_startup_and_saved_tabs(
        ctx, blank_b,
        ["https://one.example", "https://two.example"],
        user_data_dir=str(tmp_path))
    assert ctx.new_page_calls == 0
    assert first is blank_b  # the launch's initial page gets URL #1
    assert blank_b.url == "https://one.example"
    assert blank_a.url == "https://two.example"


# (e) close() snapshot: tabs.json written, about:blank skipped ----------

def test_snapshot_tabs_writes_tabs_json_skipping_blank(tmp_path):
    ctx = FakeContext([
        FakePage("https://one.example"),
        FakePage("about:blank"),
        FakePage(""),
        FakePage("https://two.example"),
        FakePage("https://one.example"),  # duplicate
    ])
    assert snapshot_tabs(ctx, str(tmp_path)) is True
    data = json.loads((tmp_path / "tabs.json").read_text())
    assert data["tabs"] == ["https://one.example", "https://two.example"]
    assert data["saved_at"]


def test_patchright_close_writes_tabs_json(tmp_path):
    from src.engines.patchright_engine import LaunchedPatchrightProfile

    class _PW:
        def stop(self):
            pass

    class _Ctx(FakeContext):
        def close(self):
            pass

    pages = [FakePage("https://one.example"), FakePage("about:blank"),
             FakePage("https://two.example")]
    ctx = _Ctx(pages)
    launched = LaunchedPatchrightProfile(
        _PW(), ctx, pages[0], user_data_dir=str(tmp_path))
    launched.close()
    data = json.loads((tmp_path / "tabs.json").read_text())
    assert data["tabs"] == ["https://one.example", "https://two.example"]
    # close() is idempotent and never breaks on a second call.
    launched.close()


def test_camoufox_close_writes_tabs_json(tmp_path):
    from src.browser.launcher import LaunchedProfile

    class _Ctx(FakeContext):
        pass

    class _Camoufox:
        _user_data_dir = str(tmp_path)

        def __exit__(self, *args):
            return False

    pages = [FakePage("https://one.example"), FakePage("about:blank")]
    ctx = _Ctx(pages)
    launched = LaunchedProfile(_Camoufox(), ctx, pages[0])
    launched.close()
    data = json.loads((tmp_path / "tabs.json").read_text())
    assert data["tabs"] == ["https://one.example"]
    launched.close()


def test_close_snapshot_failure_never_breaks_close(tmp_path):
    from src.engines.patchright_engine import LaunchedPatchrightProfile

    class _PW:
        def stop(self):
            pass

    class _ExplodingCtx:
        @property
        def pages(self):
            raise RuntimeError("context gone")

        def close(self):
            pass

    launched = LaunchedPatchrightProfile(
        _PW(), _ExplodingCtx(), FakePage(),
        user_data_dir=str(tmp_path / "no-such-dir" / "deep"))
    launched.close()  # must not raise
    assert launched._closed is True


# (f) tabs.json restore at launch, deduped against startup URLs ---------

def test_saved_tabs_restored_and_deduped_against_startup(tmp_path):
    (tmp_path / "tabs.json").write_text(json.dumps({
        "tabs": ["https://two.example", "https://three.example"],
        "saved_at": "2026-12-10T00:00:00+00:00",
    }))
    initial = FakePage()
    ctx = FakeContext([initial])
    first = open_startup_and_saved_tabs(
        ctx, initial,
        ["https://one.example", "https://two.example"],
        user_data_dir=str(tmp_path))
    assert first is initial
    # Startup URLs first, then the one saved tab that is not a dupe.
    assert [p.url for p in ctx.pages] == [
        "https://one.example", "https://two.example",
        "https://three.example"]
    assert load_saved_tabs(str(tmp_path)) == [
        "https://two.example", "https://three.example"]


def test_saved_tab_already_open_is_not_renavigated(tmp_path):
    (tmp_path / "tabs.json").write_text(json.dumps(
        {"tabs": ["https://one.example"]}))
    initial = FakePage("https://one.example")  # session-restored page
    ctx = FakeContext([initial])
    first = open_startup_and_saved_tabs(
        ctx, initial, [], user_data_dir=str(tmp_path))
    assert first is initial
    assert initial.goto_calls == []
    assert ctx.new_page_calls == 0


# (g) corrupt / missing tabs.json is ignored ----------------------------

def test_corrupt_tabs_json_ignored(tmp_path):
    (tmp_path / "tabs.json").write_text("{not json!!")
    assert load_saved_tabs(str(tmp_path)) == []
    initial = FakePage()
    ctx = FakeContext([initial])
    result = open_startup_and_saved_tabs(
        ctx, initial, [], user_data_dir=str(tmp_path))
    assert result is initial
    assert initial.goto_calls == []
    assert ctx.new_page_calls == 0
    # Missing file is equally silent.
    assert load_saved_tabs(str(tmp_path / "missing")) == []
    assert os.path.basename(str(tmp_path))  # tmp_path itself exists
