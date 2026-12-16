#!/usr/bin/env python3
"""Lane5 persistence fixes: data loss must be impossible.

Cookie-import rollback, tabs snapshot/restore coherence, profile
update lost-update race, stray-file legacy hiding, rename lock,
legacy backup Windows-alias members. Temp dirs / fake contexts
only (conftest gives every test a throwaway ANTIDETECT_HOME).
"""
import os
import threading
import zipfile

import pytest


# --------------------------------------------------------------- 1 cookies

class _Jar:
    """Context whose set_storage_state wipes then fails, and whose
    add_cookies rejects the NEW batch (known-good old cookies
    re-add fine, as with a real engine rejecting a bad import)."""

    def __init__(self, with_set=True):
        self.state = {
            "cookies": [{"name": "old", "value": "v",
                         "domain": "a.example", "path": "/"}],
            "origins": [{"origin": "https://a.example",
                         "localStorage": [{"name": "k",
                                           "value": "v"}]}],
        }
        if not with_set:
            self.set_storage_state = None

    def storage_state(self, **kw):
        import copy
        return copy.deepcopy(self.state)

    def set_storage_state(self, state):
        self.state = {"cookies": [], "origins": []}
        raise RuntimeError("boom mid-set")

    def clear_cookies(self):
        self.state["cookies"] = []

    def add_cookies(self, cookies):
        if any(c.get("name") == "new" for c in cookies):
            raise RuntimeError("add boom")
        self.state["cookies"].extend(cookies)

    def cookies(self):
        return list(self.state["cookies"])


_NEW = [{"name": "new", "value": "x", "domain": "b.example",
         "path": "/"}]


def test_cookie_clear_import_failure_restores_existing():
    from src.cookies.manager import apply_storage_state
    jar = _Jar()
    with pytest.raises(RuntimeError, match="restored"):
        apply_storage_state(jar, _NEW, [], clear=True)
    assert [c["name"] for c in jar.cookies()] == ["old"]


def test_cookie_clear_import_failure_restores_without_set_state():
    from src.cookies.manager import apply_storage_state

    class Jar3:
        def __init__(self):
            self.cs = [{"name": "old", "value": "v",
                        "domain": "a.example", "path": "/"}]

        def clear_cookies(self):
            self.cs = []

        def add_cookies(self, cookies):
            if any(c.get("name") == "new" for c in cookies):
                raise RuntimeError("add boom")
            self.cs.extend(cookies)

        def cookies(self):
            return list(self.cs)

    jar = Jar3()
    with pytest.raises(RuntimeError, match="restored"):
        apply_storage_state(jar, _NEW, [], clear=True)
    assert [c["name"] for c in jar.cookies()] == ["old"]


def test_cookie_clear_refused_when_snapshot_unreadable():
    from src.cookies.manager import apply_storage_state

    class Blind:
        cleared = False

        def storage_state(self, **kw):
            raise RuntimeError("no read")

        def cookies(self):
            raise RuntimeError("no read")

        def set_storage_state(self, state):
            raise AssertionError("must not be called")

        def clear_cookies(self):
            Blind.cleared = True

        def add_cookies(self, cookies):
            raise AssertionError("must not be called")

    with pytest.raises(RuntimeError, match="refusing clear"):
        apply_storage_state(Blind(), _NEW, [], clear=True)
    assert Blind.cleared is False


def test_cookie_additive_failure_leaves_existing():
    from src.cookies.manager import apply_storage_state
    jar = _Jar()
    with pytest.raises(RuntimeError):
        apply_storage_state(jar, _NEW, [], clear=False)
    assert [c["name"] for c in jar.cookies()] == ["old"]


# ------------------------------------------------------------------ 2 tabs

def test_tabs_blank_plus_closing_never_erases_saved(tmp_path):
    from src.browser.tabs import (load_saved_tabs, save_tabs,
                                  snapshot_tabs)
    d = str(tmp_path)
    save_tabs(d, ["https://a.example/", "https://b.example/"])

    class Blank:
        url = "about:blank"

        def is_closed(self):
            return False

    class Closing:
        @property
        def url(self):
            raise RuntimeError("closed")

        def is_closed(self):
            return True

    assert snapshot_tabs([Blank(), Closing()], d) is False
    assert load_saved_tabs(d) == ["https://a.example/",
                                  "https://b.example/"]


def test_tabs_partial_snapshot_merges_saved_subset(tmp_path):
    from src.browser.tabs import (load_saved_tabs, save_tabs,
                                  snapshot_tabs)
    d = str(tmp_path)
    save_tabs(d, ["https://a.example/", "https://b.example/"])

    class Live:
        url = "https://a.example/"

        def is_closed(self):
            return False

    class Closing:
        @property
        def url(self):
            raise RuntimeError("closed")

        def is_closed(self):
            return True

    assert snapshot_tabs([Live(), Closing()], d) is True
    assert load_saved_tabs(d) == ["https://a.example/",
                                  "https://b.example/"]


# ------------------------------------------------- 3 native restore coherence

class _Page:
    def __init__(self, url="about:blank", fail=None):
        self.url = url
        self.fail = fail
        self.gotos = []

    def goto(self, url, **kw):
        self.gotos.append(url)
        if self.fail:
            raise RuntimeError(self.fail)
        self.url = url


class _Ctx:
    def __init__(self, pages):
        self.pages = pages

    def new_page(self):
        page = _Page()
        self.pages.append(page)
        return page


def test_native_restored_tab_not_duplicated_by_spelling(tmp_path):
    from src.browser.tabs import (open_startup_and_saved_tabs,
                                  save_tabs)
    d = str(tmp_path)
    save_tabs(d, ["https://a.example", "https://b.example/"])
    native = _Page("https://a.example/")  # Firefox session restore
    ctx = _Ctx([native])
    open_startup_and_saved_tabs(ctx, native, [], user_data_dir=d)
    assert [p.url for p in ctx.pages] == ["https://a.example/",
                                          "https://b.example/"]
    assert native.gotos == []  # claimed, never re-navigated


def test_not_restoring_tab_retries_in_fresh_page(tmp_path):
    from src.browser.tabs import (open_startup_and_saved_tabs,
                                  save_tabs)
    d = str(tmp_path)
    save_tabs(d, ["https://b.example/"])
    initial = _Page("about:blank",
                    fail="Given tab is not restoring")
    ctx = _Ctx([initial])
    open_startup_and_saved_tabs(ctx, initial, [], user_data_dir=d)
    assert [p.url for p in ctx.pages] == ["about:blank",
                                          "https://b.example/"]


# ------------------------------------------------------- 4 update race

def test_concurrent_profile_updates_both_survive():
    from src.profiles.manager import ProfileManager
    pm = ProfileManager()
    pm.create("race1")
    managers = [ProfileManager(), ProfileManager()]
    barrier = threading.Barrier(2)
    errors = []

    def edit(manager, **fields):
        # Force the read-merge windows to overlap as much as the
        # store allows: both threads start together; the write
        # lock must serialize read+merge+write.
        try:
            barrier.wait(timeout=10)
            manager.update("race1", **fields)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [
        threading.Thread(target=edit,
                         args=(managers[0],),
                         kwargs={"remark": "A"}),
        threading.Thread(target=edit,
                         args=(managers[1],),
                         kwargs={"platform_acct": "B"}),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert not errors
    got = ProfileManager().get("race1")
    assert got["remark"] == "A"
    assert got["platform_acct"] == "B"


def test_concurrent_add_tags_both_survive():
    from src.profiles.manager import ProfileManager
    pm = ProfileManager()
    pm.create("tagrace")
    managers = [ProfileManager(), ProfileManager()]
    barrier = threading.Barrier(2)
    errors = []

    def add(manager, tag):
        try:
            barrier.wait(timeout=10)
            manager.add_tags("tagrace", [tag])
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=add, args=(managers[0], "x")),
               threading.Thread(target=add, args=(managers[1], "y"))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert not errors
    assert ProfileManager().get_tags("tagrace") == ["x", "y"]


# ------------------------------------------------- 5 stray file / legacy

def test_stray_file_in_default_home_does_not_hide_legacy(
        tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("ANTIDETECT_HOME", raising=False)
    (tmp_path / ".antidetect").mkdir()
    (tmp_path / ".antidetect" / "stray.txt").write_text("x")
    (tmp_path / ".antidetect" / ".DS_Store").write_text("x")
    legacy = tmp_path / ".antidetect-browser"
    legacy.mkdir()
    (legacy / "profiles.db").write_text("x")
    from src import paths
    assert paths.data_dir() == str(legacy)
    # Established default data still wins over a later legacy dir.
    (tmp_path / ".antidetect" / "profiles.db").write_text("x")
    assert paths.data_dir() == str(tmp_path / ".antidetect")


# ------------------------------------------------------------ 6 rename lock

def test_rename_refused_while_profile_locked():
    from src import paths
    from src.profiles.locks import acquire_profile_lock
    from src.profiles.manager import ProfileManager
    pm = ProfileManager()
    pm.create("ren1")
    live = os.path.join(paths.profile_dir("ren1"), "live.txt")
    os.makedirs(os.path.dirname(live), exist_ok=True)
    with open(live, "w") as fh:
        fh.write("session")
    lock = acquire_profile_lock("ren1", owner="gui")
    try:
        with pytest.raises(ValueError, match="in use"):
            pm.rename("ren1", "ren2")
    finally:
        lock.release()
    assert pm.get("ren1")["name"] == "ren1"
    with open(live) as fh:
        assert fh.read() == "session"
    # Unlocked rename still works and carries the session dir.
    pm.rename("ren1", "ren2")
    moved = os.path.join(paths.profile_dir("ren2"), "live.txt")
    with open(moved) as fh:
        assert fh.read() == "session"


def test_rename_under_callers_mutation_lock_still_works():
    # GUI edit route holds owner="mutation" across update+rename.
    from src.profiles.locks import acquire_profile_lock
    from src.profiles.manager import ProfileManager
    pm = ProfileManager()
    pm.create("mutold")
    lock = acquire_profile_lock("mutold", owner="mutation")
    try:
        pm.rename("mutold", "mutnew")
    finally:
        lock.release()
    assert pm.get("mutnew")["name"] == "mutnew"


def test_rename_refused_while_target_locked():
    from src.profiles.locks import acquire_profile_lock
    from src.profiles.manager import ProfileManager
    pm = ProfileManager()
    pm.create("srcname")
    lock = acquire_profile_lock("dstname", owner="gui")
    try:
        with pytest.raises(ValueError, match="in use"):
            pm.rename("srcname", "dstname")
    finally:
        lock.release()
    assert pm.get("srcname")["name"] == "srcname"


# ------------------------------------------------- 7 legacy backup members

@pytest.mark.parametrize("member", [
    "..\\escape.txt",
    "../escape.txt",
    "CON",
    "con.txt",
    "a:ads",
    "cookies.sqlite.",
    "cookies.sqlite ",
    "C:\\evil.txt",
    "/abs.txt",
    "a//b.txt",
    "./x.txt",
    "dir/../x.txt",
])
def test_legacy_backup_rejects_windows_alias_members(member):
    from src import paths
    from src.sessions.backup import restore_profile
    root = paths.backups_dir(create=True)
    zip_path = os.path.join(root, "evil.zip")
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("cookies.sqlite", "good")
        zf.writestr(member, "evil")
    with pytest.raises(ValueError):
        restore_profile("leg1", zip_path)
    # Nothing extracted, no target dir created.
    assert not os.path.exists(paths.profile_dir("leg1"))


def test_legacy_backup_rejects_aliasing_duplicates():
    from src import paths
    from src.sessions.backup import restore_profile
    root = paths.backups_dir(create=True)
    zip_path = os.path.join(root, "dup.zip")
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("Cookies", "one")
        zf.writestr("cookies", "two")
    with pytest.raises(ValueError):
        restore_profile("leg2", zip_path)
    assert not os.path.exists(paths.profile_dir("leg2"))


def test_legacy_backup_normal_members_still_restore():
    from src import paths
    from src.sessions.backup import restore_profile
    root = paths.backups_dir(create=True)
    zip_path = os.path.join(root, "good.zip")
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("cookies.sqlite", "good")
        zf.writestr("storage/default/https+++a.com/data.txt", "x")
    target = restore_profile("leg3", zip_path)
    with open(os.path.join(target, "cookies.sqlite")) as fh:
        assert fh.read() == "good"
