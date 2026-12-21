#!/usr/bin/env python3
"""Lane A persistence regressions.

1. Plain create over a trashed name must refuse (never silently
   purge); purge-recreate is explicit opt-in only.
2. Tabs: startup-25 + saved-25 and restore_tabs=off must not lose
   saved tabs across a backend restart (leftover persisted).
3. Pending cookie_json with an invalid entry: invalid entries are
   quarantined, the valid part landing clears the pending payload
   (no stale re-apply overwriting rotated cookies).
4. Secrets-at-rest migration must not lost-update a concurrent
   writer (conditional writes).
"""
import json
import os
import sqlite3

import pytest


@pytest.fixture()
def pm():
    from src.profiles.manager import ProfileManager
    return ProfileManager()


# ---------------------------------------------------------- 1. trash create

def test_plain_create_over_trashed_name_refuses_and_keeps_trash(pm):
    from src import paths
    pm.create("victim", remark="keep me")
    pm.set_tags("victim", ["t1"])
    live = os.path.join(paths.profile_dir("victim"), "live.txt")
    os.makedirs(os.path.dirname(live), exist_ok=True)
    open(live, "w").write("session")
    assert pm.delete("victim") is True  # soft -> trash

    with pytest.raises(ValueError, match="in trash"):
        pm.create("victim")

    # Nothing was purged: row, remark, tags, session dir all intact.
    trashed = pm.get("victim")
    assert trashed["deleted_at"] is not None
    assert trashed["remark"] == "keep me"
    assert pm.get_tags("victim") == ["t1"]
    assert open(live).read() == "session"
    # And it is still restorable.
    assert pm.restore("victim") is True
    assert pm.get("victim")["deleted_at"] is None


def test_explicit_purge_trashed_opt_in_recreates_fresh(pm):
    from src import paths
    pm.create("victim", remark="old")
    pm.set_tags("victim", ["t1"])
    live = os.path.join(paths.profile_dir("victim"), "live.txt")
    os.makedirs(os.path.dirname(live), exist_ok=True)
    open(live, "w").write("session")
    pm.delete("victim")

    made = pm.create("victim", _purge_trashed=True)
    assert made["deleted_at"] is None
    assert made["remark"] is None
    assert pm.get_tags("victim") == []
    assert not os.path.exists(live)


def test_bulk_create_cannot_opt_into_purge(pm):
    pm.create("victim", remark="keep me")
    pm.delete("victim")
    out = pm.bulk_create([{"name": "victim", "_purge_trashed": True}])
    assert out["created"] == 0
    assert pm.get("victim")["deleted_at"] is not None
    assert pm.get("victim")["remark"] == "keep me"


# ------------------------------------------------------------------- 2. tabs

class _Page:
    def __init__(self, url="about:blank"):
        self.url = url

    def goto(self, url, wait_until=None, timeout=None):
        self.url = url

    def is_closed(self):
        return False


class _Ctx:
    def __init__(self):
        self.pages = [_Page()]

    def new_page(self):
        page = _Page()
        self.pages.append(page)
        return page


def _restart_backend():
    """Simulate a backend restart: in-memory pending state is gone."""
    from src.browser import tabs
    tabs._PENDING_RESTORE.clear()


def test_startup25_plus_saved25_survives_restart(tmp_path):
    from src.browser.tabs import (open_startup_and_saved_tabs, save_tabs,
                                  snapshot_tabs)
    d = str(tmp_path)
    saved = ["https://saved%02d.example/" % i for i in range(25)]
    startup = ["https://start%02d.example/" % i for i in range(25)]
    save_tabs(d, saved)

    ctx = _Ctx()
    open_startup_and_saved_tabs(ctx, ctx.pages[0], startup,
                                user_data_dir=d, restore_tabs=True)
    assert [p.url for p in ctx.pages] == startup
    assert snapshot_tabs(ctx, d) is True

    _restart_backend()
    # Startup URLs later removed: the saved 25 must still restore.
    ctx2 = _Ctx()
    open_startup_and_saved_tabs(ctx2, ctx2.pages[0], [],
                                user_data_dir=d, restore_tabs=True)
    assert [p.url for p in ctx2.pages] == saved


def test_restore_tabs_off_preserves_saved_tabs(tmp_path):
    from src.browser.tabs import (open_startup_and_saved_tabs, save_tabs,
                                  snapshot_tabs)
    d = str(tmp_path)
    saved = ["https://a.example/", "https://b.example/",
             "https://c.example/"]
    save_tabs(d, saved)

    ctx = _Ctx()
    open_startup_and_saved_tabs(ctx, ctx.pages[0],
                                ["https://home.example/"],
                                user_data_dir=d, restore_tabs=False)
    assert [p.url for p in ctx.pages] == ["https://home.example/"]
    assert snapshot_tabs(ctx, d) is True

    _restart_backend()
    ctx2 = _Ctx()
    open_startup_and_saved_tabs(ctx2, ctx2.pages[0], [],
                                user_data_dir=d, restore_tabs=True)
    urls = [p.url for p in ctx2.pages]
    for url in saved:
        assert url in urls


def test_restore_tabs_off_blank_close_preserves_saved_tabs(tmp_path):
    from src.browser.tabs import (open_startup_and_saved_tabs, save_tabs,
                                  snapshot_tabs)
    d = str(tmp_path)
    save_tabs(d, ["https://a.example/", "https://b.example/"])

    ctx = _Ctx()  # blank initial page, restore off, user just closes
    open_startup_and_saved_tabs(ctx, ctx.pages[0], [],
                                user_data_dir=d, restore_tabs=False)
    snapshot_tabs(ctx, d)

    _restart_backend()
    ctx2 = _Ctx()
    open_startup_and_saved_tabs(ctx2, ctx2.pages[0], [],
                                user_data_dir=d, restore_tabs=True)
    assert [p.url for p in ctx2.pages] == ["https://a.example/",
                                           "https://b.example/"]


# ---------------------------------------------------------------- 3. cookies

class _Jar:
    def __init__(self):
        self.jar = []

    def cookies(self):
        return list(self.jar)

    def add_cookies(self, entries):
        for e in entries:
            self.jar.append({"name": e["name"], "value": e["value"],
                             "domain": e.get("domain", "example.com"),
                             "path": e.get("path", "/")})


def test_pending_cookie_invalid_entry_quarantined_valid_clears(pm):
    from src.cookies.manager import apply_pending_cookie_json
    payload = json.dumps([
        {"name": "s", "value": "v1", "domain": "example.com",
         "path": "/", "expires": -1},
        {"name": "bad", "value": "quarantine-secret-marker"},
        "garbage-entry",
    ])
    pm.create("alpha", engine="patchright", cookie_json=payload)
    ctx = _Jar()
    counts = apply_pending_cookie_json(
        pm.get("alpha"), ctx, "patchright", profile_manager=pm)
    assert counts["cookies_verified"] == 1
    assert counts["pending_cookie_json_kept"] is False
    assert counts.get("cookies_quarantined") == 2

    after = pm.get("alpha")
    assert after["cookie_json"] is None
    quarantine = json.loads(after["cookie_json_quarantine"])
    assert {"name": "bad",
            "value": "quarantine-secret-marker"} in quarantine
    assert "garbage-entry" in quarantine
    # Quarantine is encrypted at rest, not plaintext in the blob.
    with sqlite3.connect(pm.db_path) as conn:
        blob = conn.execute(
            "SELECT fingerprint_json FROM profiles WHERE name='alpha'"
        ).fetchone()[0]
    assert "quarantine-secret-marker" not in blob

    # No stale re-apply: a rotated cookie is never overwritten.
    ctx.jar[0]["value"] = "rotated"
    assert apply_pending_cookie_json(
        pm.get("alpha"), ctx, "patchright", profile_manager=pm) is None
    assert ctx.jar[0]["value"] == "rotated"


def test_pending_cookie_all_invalid_quarantined_and_cleared(pm):
    from src.cookies.manager import apply_pending_cookie_json
    payload = json.dumps([{"name": "bad", "value": "x"}, 42])
    pm.create("alpha", engine="patchright", cookie_json=payload)
    counts = apply_pending_cookie_json(
        pm.get("alpha"), _Jar(), "patchright", profile_manager=pm)
    assert counts["pending_cookie_json_kept"] is False
    assert counts.get("cookies_quarantined") == 2
    after = pm.get("alpha")
    assert after["cookie_json"] is None
    assert json.loads(after["cookie_json_quarantine"]) == [
        {"name": "bad", "value": "x"}, 42]


# ------------------------------------------------- 4. secrets migration race

def _seed_legacy(pm):
    blob = json.dumps({"name": "legacy", "os": "windows",
                       "proxy": {"host": "h", "port": 1,
                                 "password": "plain-pw"}})
    with sqlite3.connect(pm.db_path) as conn:
        conn.execute(
            "INSERT INTO profiles (name, os, fingerprint_json, "
            "cookie_json, engine) VALUES ('legacy', 'windows', ?, "
            "'plain-cookie', 'camoufox')", (blob,))
        conn.execute(
            "INSERT INTO settings (key, value) VALUES "
            "('api_key', 'plain-setting')")


def test_secrets_migration_does_not_lost_update_concurrent_write(
        pm, monkeypatch):
    from src.security import crypto
    _seed_legacy(pm)
    real_encrypt = crypto.encrypt_value
    fired = []

    def encrypt_with_concurrent_write(value):
        if not fired:
            fired.append(True)
            # A concurrent writer commits while migration is
            # between its read and its write.
            with sqlite3.connect(pm.db_path) as conn:
                conn.execute(
                    "UPDATE profiles SET fingerprint_json = ?, "
                    "cookie_json = 'concurrent-cookie' "
                    "WHERE name = 'legacy'",
                    (json.dumps({"name": "legacy",
                                 "concurrent": True}),))
                conn.execute(
                    "UPDATE settings SET value = 'concurrent-setting' "
                    "WHERE key = 'api_key'")
        return real_encrypt(value)

    monkeypatch.setattr(crypto, "encrypt_value",
                        encrypt_with_concurrent_write)
    pm._migrate_secrets_at_rest()

    with sqlite3.connect(pm.db_path) as conn:
        blob, cookie = conn.execute(
            "SELECT fingerprint_json, cookie_json FROM profiles "
            "WHERE name = 'legacy'").fetchone()
        setting = conn.execute(
            "SELECT value FROM settings WHERE key = 'api_key'"
        ).fetchone()[0]
    assert json.loads(blob) == {"name": "legacy", "concurrent": True}
    assert cookie == "concurrent-cookie"
    # Settings are read after the concurrent commit, so migration
    # may encrypt the NEW value — but never resurrect the old one.
    assert setting != "plain-setting"
    assert pm.get_setting("api_key") == "concurrent-setting"


def test_secrets_migration_still_encrypts_without_race(pm):
    _seed_legacy(pm)
    pm._migrate_secrets_at_rest()
    with sqlite3.connect(pm.db_path) as conn:
        blob, cookie = conn.execute(
            "SELECT fingerprint_json, cookie_json FROM profiles "
            "WHERE name = 'legacy'").fetchone()
        setting = conn.execute(
            "SELECT value FROM settings WHERE key = 'api_key'"
        ).fetchone()[0]
    assert "plain-pw" not in blob
    assert cookie.startswith("enc:")
    assert setting.startswith("enc:")
    # Reads still decrypt transparently.
    assert pm.get("legacy")["proxy"]["password"] == "plain-pw"
    assert pm.get("legacy")["cookie_json"] == "plain-cookie"
    assert pm.get_setting("api_key") == "plain-setting"
