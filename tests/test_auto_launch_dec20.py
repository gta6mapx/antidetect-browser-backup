#!/usr/bin/env python3
"""Dec 20: 'ma ak open karta hon bake kud hote han 1 by 1'.

Bulk launch waves (JS, 3 per 2s) + server launch-slot queue make
profiles start one by one long after the click; stopping did not
cancel pending waves. Bulk must always confirm naming profiles,
and Stop must cancel pending waves/queue.
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import src._vendor  # noqa: F401

APP_JS = os.path.join(os.path.dirname(__file__), "..",
                      "src", "gui", "static", "app.js")


def _bulk_launch_src():
    src = open(APP_JS, encoding="utf-8").read()
    m = re.search(r"async function bulkLaunchWaves\(names\) \{.*?\n\}\n",
                  src, re.S)
    assert m
    return m.group(0)


def test_bulk_launch_always_confirms_naming_profiles():
    body = _bulk_launch_src()
    # No bypass for a single selected profile via the bulk bar.
    assert "names.length > 1 &&" not in body
    assert "psConfirm" in body
    assert "names.slice(0, 10).join" in body


def test_bulk_stop_cancels_pending_waves():
    src = open(APP_JS, encoding="utf-8").read()
    body = _bulk_launch_src()
    # Generation token checked before each wave launches.
    assert "_bulkLaunchGen" in body
    assert re.search(r"gen !== .*_bulkLaunchGen|_bulkLaunchGen !== gen",
                     body)
    # bulkStop bumps the generation, cancelling pending waves.
    m = re.search(r"async function bulkStop\(\) \{.*?\n\}\n", src, re.S)
    assert m and "_bulkLaunchGen" in m.group(0)


def test_watch_probe_transient_failure_does_not_close():
    # One poll cycle of TargetClosedError must not declare the
    # browser gone; require consecutive cycles.
    import src.gui.server as srv
    src = open(srv.__file__, encoding="utf-8").read()
    assert "probe_fail_polls" in src


def test_reconcile_owner_done_any_live_status_and_lock_pids():
    import src.gui.server as srv
    src = open(srv.__file__, encoding="utf-8").read()
    body = src[src.index("def _reconcile_dead_entries"):]
    body = body[:body.index("\ndef _live_status_map")]
    # Owner returned => dead regardless of starting/running.
    assert 'owner_done.is_set() \\\n                and entry.get("status")' not in body
    # Recorded browser pids all dead => proven dead even when the
    # process tree is uncertain (Windows capture).
    assert "browser_processes_alive" in body


def test_starting_shows_cancel_not_close():
    src = open(APP_JS, encoding="utf-8").read()
    assert "⏹ Cancel" in src
