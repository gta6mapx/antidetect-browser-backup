#!/usr/bin/env python3
"""Dec 12 regression: profile list render error (null textContent).

Husnain, after applying the f440e57 ZIP: "Profiles load nahi hue:
render error: Cannot set properties of null (setting 'textContent')".

Root cause: Phase 5 (E6 stats rework) added
``$("list-count").textContent = ...`` to renderStats() but never added
a #list-count element to index.html. renderStats runs inside
renderAll(), so every profile-list render threw and the list never
rendered — for everyone, not a cache mix (cache-bust + no-store were
already in place). No test loaded the dashboard DOM, so the suite
stayed green while the list was broken.

This contract test fails if app.js references an element id that
exists neither in index.html nor as a JS-created element, so a
renamed/removed/forgotten id is caught before shipping. It also pins
the null-safe render helpers and renderAll step isolation that keep
one missing element from wedging the whole list.

Runnable: ``.venv/bin/python -m pytest tests/test_gui_id_contract.py``
"""

import os
import re

STATIC = os.path.join(os.path.dirname(__file__), "..", "src", "gui", "static")


def _read(name):
    with open(os.path.join(STATIC, name), encoding="utf-8") as fh:
        return fh.read()


def test_every_js_referenced_id_exists():
    js = _read("app.js")
    html = _read("index.html")
    html_ids = set(re.findall(r'id="([^"]+)"', html))
    # Elements the JS creates itself: id="x" inside template strings and
    # el.id = "x" assignments (e.g. the profiles-pager footer).
    js_created = set(re.findall(r'id=\\?"([A-Za-z0-9_-]+)\\?"', js))
    js_created |= set(re.findall(r'\.id\s*=\s*"([A-Za-z0-9_-]+)"', js))
    refs = {}
    for pat in (r'\$\("([A-Za-z0-9_-]+)"\)',
                r'getElementById\("([A-Za-z0-9_-]+)"\)',
                r'setText\("([A-Za-z0-9_-]+)"',
                r'setHtml\("([A-Za-z0-9_-]+)"'):
        for m in re.finditer(pat, js):
            line = js[:m.start()].count("\n") + 1
            refs.setdefault(m.group(1), []).append(line)
    missing = {k: v for k, v in refs.items()
               if k not in html_ids and k not in js_created}
    assert not missing, (
        "app.js references element ids that exist neither in "
        f"index.html nor as JS-created elements: {missing}. "
        "Add the element or remove the reference — an unguarded "
        "write to a missing id wedges profile-list rendering.")


def test_list_count_element_present():
    # The exact element whose absence broke Husnain's profile list.
    assert 'id="list-count"' in _read("index.html")


def test_status_cell_defined():
    # Same Phase-5 class, caught by headless render proof: renderTable
    # called ${statusCell(p)} but the function had been removed in the
    # AdsPower redesign — ReferenceError on every row.
    js = _read("app.js")
    assert "statusCell(p)" in js
    assert "function statusCell(" in js


def test_render_path_null_safety():
    js = _read("app.js")
    # Null-safe write helpers exist and renderStats uses them.
    assert "const setText = " in js
    assert "const setHtml = " in js
    stats = js[js.index("function renderStats()"):]
    stats = stats[:stats.index("\nfunction ")]
    assert '$("list-count").textContent' not in stats
    assert 'setText("list-count"' in stats
    # renderAll isolates steps so tags/stats can never block the table.
    render_all = js[js.index("function renderAll()"):]
    render_all = render_all[:render_all.index("\n}\n")]
    assert "try" in render_all and "renderTable" in render_all
