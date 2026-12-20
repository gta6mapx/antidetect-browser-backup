#!/usr/bin/env python3
"""Dec 21: one launch request, baqi windows khud khul jate hain.

8526ca6 log evidence: ONLY ONE [LAUNCH] requested source=single, but
startup swept dedo's orphan lock and launch then printed
"[LOCK] browser for this profile still running; keeping lock" and
launched anyway. Root chain: previous session's Camoufox survived
(detached), its recorded browser identities were dead/empty so the
lock looked stale and was swept, then a second launch on the same
user_data_dir remoted into the orphan Firefox instance, opening new
window(s) + session-restore windows. Other profiles with orphans
behave the same / already sit on the taskbar.

Fix contract: a live process whose cmdline pins the EXACT profile
dir (-profile / --user-data-dir) is a live owner regardless of
recorded identities: lock is not stale, sweep keeps it, acquire
refuses, and the launcher aborts instead of opening a second window.
Nothing is signalled, no data deleted.
"""

import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401

import pytest


def _orphan(profile_dir):
    """Sleeper whose cmdline pins profile_dir like Firefox -profile."""
    return subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)",
         "-profile", profile_dir])


def _clear_scan_cache():
    from src.profiles import locks
    clear = getattr(locks, "_live_scan_cache_clear", None)
    if clear:
        clear()


@pytest.fixture()
def orphan(tmp_path):
    base = str(tmp_path / "profiles")
    profile_dir = os.path.join(base, "dedo proxy test")
    os.makedirs(profile_dir)
    proc = _orphan(profile_dir)
    _clear_scan_cache()
    yield base, profile_dir, proc
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except Exception:
        proc.kill()
    _clear_scan_cache()


def _write_stale_lock(base, name="dedo proxy test"):
    from src.profiles.locks import lock_path
    info = {"profile": name, "pid": 999999, "owner": "gui",
            "engine": "camoufox", "acquired_at": time.time() - 600,
            "process_create_time": None,
            # Recorded identities dead/empty: the Dec 21 hole.
            "browser_processes": [],
            "token": "deadbeef"}
    path = lock_path(name, base_dir=base)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(info, fh)
    return path, info


def test_live_exact_dir_process_found(orphan):
    from src.profiles.locks import live_browser_processes
    _base, profile_dir, proc = orphan
    found = live_browser_processes(profile_dir)
    assert proc.pid in [p["pid"] for p in found]


def test_lock_not_stale_while_orphan_alive(orphan):
    from src.profiles.locks import lock_is_stale
    base, _dir, _proc = orphan
    _path, info = _write_stale_lock(base)
    assert lock_is_stale(info, base_dir=base) is False


def test_sweep_keeps_lock_while_orphan_alive(orphan):
    from src.profiles.locks import sweep_orphan_locks
    base, _dir, _proc = orphan
    path, _info = _write_stale_lock(base)
    swept = sweep_orphan_locks(base_dir=base)
    assert "dedo proxy test" not in swept
    assert os.path.exists(path)


def test_acquire_refused_while_orphan_alive(orphan):
    from src.profiles.locks import (
        ProfileLockedError, acquire_profile_lock)
    base, _dir, _proc = orphan
    _write_stale_lock(base)
    with pytest.raises(ProfileLockedError):
        acquire_profile_lock("dedo proxy test", base_dir=base)


def test_acquire_refused_orphan_without_any_lock(orphan):
    # Lock already swept in a previous start: orphan still owns dir.
    from src.profiles.locks import (
        ProfileLockedError, acquire_profile_lock)
    base, _dir, _proc = orphan
    with pytest.raises(ProfileLockedError):
        acquire_profile_lock("dedo proxy test", base_dir=base)


def test_launcher_guard_aborts_on_live_orphan(orphan):
    from src.browser.launcher import _assert_no_live_profile_browser
    _base, profile_dir, _proc = orphan
    with pytest.raises(RuntimeError, match="still running"):
        _assert_no_live_profile_browser(profile_dir)


def test_other_profile_dir_not_blocked(orphan):
    from src.browser.launcher import _assert_no_live_profile_browser
    base, _dir, _proc = orphan
    other = os.path.join(base, "dedo proxy test 2")
    os.makedirs(other)
    _assert_no_live_profile_browser(other)  # exact match only, no raise


def test_dead_orphan_releases_everything(tmp_path):
    from src.profiles.locks import (
        acquire_profile_lock, sweep_orphan_locks)
    base = str(tmp_path / "profiles")
    profile_dir = os.path.join(base, "dedo proxy test")
    os.makedirs(profile_dir)
    proc = _orphan(profile_dir)
    proc.terminate()
    proc.wait(timeout=5)
    _clear_scan_cache()
    path, _info = _write_stale_lock(base)
    assert "dedo proxy test" in sweep_orphan_locks(base_dir=base)
    assert not os.path.exists(path)
    lock = acquire_profile_lock("dedo proxy test", base_dir=base)
    lock.release()
