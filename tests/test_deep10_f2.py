#!/usr/bin/env python3
"""Deep10 lane F2 (UI) regression contracts.

Static id/handler contracts for the lane-2 audit fixes: every
function app.js calls must exist, filters must be wired end-to-end,
Cancel must cancel, and no duplicate ids/blocks may creep back.
Runnable: .venv/bin/python -m pytest tests/test_deep10_f2.py
"""
import os
import re
from collections import Counter

STATIC = os.path.join(os.path.dirname(__file__), "..", "src", "gui", "static")


def _read(name):
    with open(os.path.join(STATIC, name), encoding="utf-8") as fh:
        return fh.read()


JS = _read("app.js")
HTML = _read("index.html")
CSS = _read("style.css")
LOGIN = _read("login.html")


def test_no_duplicate_ids():
    for name, text in (("index.html", HTML), ("login.html", LOGIN)):
        ids = re.findall(r'id="([^"]+)"', text)
        dup = [i for i, n in Counter(ids).items() if n > 1]
        assert not dup, f"{name} duplicate ids: {dup}"


def test_overview_once_per_form():
    assert HTML.count('id="np-overview"') == 1
    assert HTML.count('id="edit-overview"') == 1


def test_previously_undefined_functions_exist():
    for fn in ("clearProfileFilters", "applyGeo"):
        assert re.search(rf"function {fn}\(", JS), fn
    # Empty-filter row spans all 11 columns.
    assert 'colspan="9"' not in JS
    assert 'colspan="11"' in JS


def test_no_undefined_bare_calls():
    defined = set(re.findall(r"(?:async\s+)?function\s+([A-Za-z_$][\w$]*)", JS))
    defined |= set(re.findall(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=", JS))
    for params in re.findall(r"function\s*[A-Za-z_$]*\s*\(([^)]*)\)", JS):
        defined |= {x.strip().split("=")[0].strip()
                    for x in params.split(",") if x.strip()}
    # Bare calls of camelCase names that look like app helpers.
    called = set(re.findall(r"(?<![\w$.])([a-z][A-Za-z0-9]*)\s*\(", JS))
    builtins = {
        "if", "for", "while", "switch", "catch", "return", "typeof",
        "parseInt", "parseFloat", "isNaN", "encodeURIComponent",
        "decodeURIComponent", "setTimeout", "setInterval",
        "clearTimeout", "clearInterval", "fetch", "require",
    }
    missing = {c for c in called - defined - builtins
               if any(ch.isupper() for ch in c)}
    assert not missing, f"called but never defined: {sorted(missing)}"


def test_multi_tag_filter_wired_end_to_end():
    assert "multi_tag: state.multiTag" in JS          # refresh passes it
    assert "state.multiTag" in JS.split("function matches")[1].split("}")[0] \
        or "(p.tags || []).includes(state.multiTag)" in JS
    assert "state.multiTag = null" in JS              # clear filters resets


def test_edit_tags_not_autosaved():
    # No PUT to /tags from the edit form; Save diff carries tags.
    assert '"/tags"' not in JS and "/tags`" not in JS
    assert 'addEventListener("input"' in JS.split('id="edit-multi-tags"')[0][-200:] \
        or '$("edit-multi-tags").addEventListener("input"' in JS


def test_silent_proxy_drop_guards():
    assert 'type is \\"No Proxy\\"' in JS or 'type is "No Proxy"' in JS
    # Edit collect never falls through to the saved dropdown in custom mode.
    collect = JS.split("function collectEditPayload")[1].split("function ")[0]
    assert "never fall through to the hidden saved dropdown" in collect


def test_workflow_name_and_unknown_activity():
    assert '$("wf-name").addEventListener("input", updateWfJson)' in JS \
        or 'nameInput.addEventListener("input", updateWfJson)' in JS
    assert 'typeMap[s.name] || "click"' not in JS     # no silent click map
    assert "wfProblems" in JS


def test_rpa_poll_preserves_operator_input():
    assert "__rpaJobsSig" in JS
    assert "savedAnswers" in JS and "savedLogs" in JS
    # Run-list race: no fixed-timeout selection.
    assert 'setTimeout(() => { $("rpa-recipe").value' not in JS
    assert "populateRpaRun(b.getAttribute" in JS


def test_refresh_no_stale_wedge():
    assert "_pendingPromise" in JS                    # trailing refresh
    assert "rendered ? sig : null" in JS              # sig only on success
    sig = JS.split("function profilesSignature")[1].split("function ")[0]
    for token in ("p.tags", "platform_acct", "held_by", "aggregates",
                  "total_pages", "multiTag"):
        assert token in sig, token


def test_escape_topmost_and_enter_routing():
    assert "openSeq" in JS
    assert 'querySelectorAll(".ps-overlay").forEach(bd => bd.hidden = true)' not in JS
    for fid in ("sync-nav-url", "rpa-inspect-url", "migrate-live-key"):
        assert fid in JS


def test_paste_proxy_uses_shared_parser():
    assert 'pasteProxyInto("edit-px-")' in JS
    assert 'pasteProxyInto("np-proxy-")' in JS
    assert JS.count('.split(":")') <= 3               # parser internals only


def test_coordinates_zero_preserved():
    assert "numOrNull" in JS
    assert 'parseFloat($("np-lat").value) || null' not in JS
    assert 'parseFloat($("edit-lat").value) || null' not in JS


def test_sidebar_tags_reachable_css():
    assert ".ps-nav { flex: 1 1 auto; min-height: 0; overflow-y: auto; }" in CSS
    assert "min-height: 110px" in CSS
    assert ".ps-nav-item" not in CSS                  # dead class gone
    for cls in (".ps-error", ".ps-glist-row", ".ps-pager-info",
                "#view-analytics", "#view-scraper"):
        assert cls in CSS, cls


def test_header_matches_status_cell():
    assert "<th>Status</th>" in HTML
    assert "<th>ID</th>" not in HTML


def test_cache_bust_pair_matches():
    css_v = re.search(r'style\.css\?v=([^"]+)', HTML).group(1)
    js_v = re.search(r'app\.js\?v=([^"]+)', HTML).group(1)
    assert css_v == js_v


def test_login_required_attrs():
    assert 'id="username"' in LOGIN and "required" in LOGIN


def test_boot_wires_forms_before_await():
    boot = JS.split("(async function boot()")[1]
    assert boot.index("wireBootForms()") < boot.index("await requireAuth()")


def test_selected_uses_raw_name():
    assert "state.selected.has(p.name)" in JS
    assert "state.selected.has(name)" not in JS.split("function renderTable")[1].split("function renderPagination")[0]
