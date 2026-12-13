#!/usr/bin/env python3
"""Improvement items #2 / #16 / #7: cookie I/O engine routing,
running-profile guard, full storage-state round-trip, IndexedDB.

Fake engines/contexts only — the real-browser proof (Patchright import
-> relaunch readback, localStorage/IndexedDB round-trip) is run as an
experiment, not in the suite. Cookie values are throwaway constants.

Runnable: ``.venv/bin/python -m pytest tests/test_cookie_engine_origins.py``
"""

import json
import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401

import pytest

from src.cookies import manager as ck

STATE = {
    "cookies": [
        {"name": "sess", "value": "s1", "domain": ".example.com",
         "path": "/", "expires": -1, "httpOnly": True, "secure": True,
         "sameSite": "Lax"},
        {"name": "perm", "value": "p1", "domain": "example.com",
         "path": "/", "expires": 1893456000, "httpOnly": False,
         "secure": False, "sameSite": "Lax"},
    ],
    "origins": [
        {"origin": "https://example.com",
         "localStorage": [{"name": "ls_key", "value": "ls_val"}],
         "indexedDB": [{"name": "app-db", "version": 2, "stores": [
             {"name": "kv", "autoIncrement": False,
              "records": [{"key": "k", "value": "v"}], "indexes": []}]}]},
    ],
}


class FakePage:
    def __init__(self, context):
        self.context = context
        self.closed = False

    def goto(self, url, **kwargs):
        self.context.visited.append(url)

    def evaluate(self, script, items):
        self.context.replayed.extend(items)

    def close(self):
        self.closed = True


class FakeContext:
    """Context with set_storage_state (modern Playwright shape)."""

    def __init__(self, current=None):
        self.current = current or {"cookies": [], "origins": []}
        self.added = None
        self.cleared = False
        self.applied_state = None
        self.visited = []
        self.replayed = []

    def cookies(self):
        return list(self.current["cookies"])

    def clear_cookies(self):
        self.cleared = True
        self.current["cookies"] = []

    def add_cookies(self, cookies):
        self.added = cookies

    def storage_state(self, indexed_db=None):
        return json.loads(json.dumps(self.current))

    def set_storage_state(self, state):
        self.applied_state = state
        self.current = state

    def new_page(self):
        return FakePage(self)


class LegacyContext(FakeContext):
    """Context without set_storage_state (fallback path)."""

    storage_state = None
    set_storage_state = None


class FakeLaunched:
    def __init__(self, context):
        self.browser = context
        self.closed = False

    def close(self):
        self.closed = True


class FakeEngine:
    def __init__(self, name, context=None, binary=True, fail_first=None):
        self.name = name
        self.context = context or FakeContext()
        self.binary = binary
        self.fail_first = fail_first
        self.launches = []

    def binary_present(self):
        return self.binary

    def launch_profile(self, persona, headless=True):
        self.launches.append(dict(persona))
        if self.fail_first is not None:
            exc, self.fail_first = self.fail_first, None
            raise exc
        return FakeLaunched(self.context)


def _install_engines(monkeypatch, engines):
    import src.engines as engines_mod
    monkeypatch.setattr(engines_mod, "get_engine",
                        lambda name="camoufox": engines[name])


def _pm(persona):
    return SimpleNamespace(get=lambda name: dict(persona))


@pytest.fixture()
def state_file(tmp_path):
    path = tmp_path / "state.json"
    path.write_text(json.dumps(STATE))
    return str(path)


@pytest.fixture(autouse=True)
def _no_global_guard():
    ck.set_running_check(None)
    yield
    ck.set_running_check(None)


# ---------------------------------------------------------- #16 parsing

def test_parse_storage_state_keeps_origins_and_indexeddb():
    state = ck.parse_storage_state(json.dumps(STATE))
    assert [c["name"] for c in state["cookies"]] == ["sess", "perm"]
    assert state["origins"][0]["localStorage"] == [
        {"name": "ls_key", "value": "ls_val"}]
    assert state["origins"][0]["indexedDB"][0]["name"] == "app-db"
    # parse() keeps its historic cookies-only contract
    assert [c["name"] for c in ck.parse(json.dumps(STATE))] == \
        ["sess", "perm"]


def test_dumps_carries_real_origins():
    out = json.loads(ck.dumps(STATE["cookies"], origins=STATE["origins"]))
    assert out["origins"][0]["origin"] == "https://example.com"
    assert out["origins"][0]["indexedDB"][0]["name"] == "app-db"
    assert json.loads(ck.dumps([]))["origins"] == []


def test_normalize_origins_merges_and_drops_junk():
    origins = ck.normalize_origins([
        {"origin": "https://a.com/", "localStorage": [
            {"name": "k", "value": "old"}, {"name": "n", "value": 3},
            {"name": 1, "value": "x"}]},
        {"origin": "https://a.com", "localStorage": [
            {"name": "k", "value": "new"}],
         "indexedDB": [{"name": "db", "version": 1, "stores": []},
                       {"version": 1}]},
        {"origin": "chrome://extensions", "localStorage": []},
        "junk",
    ])
    assert origins == [{
        "origin": "https://a.com",
        "localStorage": [{"name": "k", "value": "new"},
                         {"name": "n", "value": "3"}],
        "indexedDB": [{"name": "db", "version": 1, "stores": []}],
    }]


# ------------------------------------------------------- #2 engine routing

def test_import_patchright_profile_uses_chromium_store(
        state_file, monkeypatch):
    ctx = FakeContext()
    patchright = FakeEngine("patchright", ctx)
    camoufox = FakeEngine("camoufox")
    _install_engines(monkeypatch,
                     {"patchright": patchright, "camoufox": camoufox})
    persona = {"name": "pr", "engine": "patchright", "proxy": None}
    result = ck.import_cookies("pr", state_file, profile_manager=_pm(persona))
    assert camoufox.launches == []          # Firefox store never touched
    assert len(patchright.launches) == 1
    assert result["imported"] == 2
    assert result["origins_applied"] == 1
    assert result["localstorage_items_applied"] == 1
    assert result["indexeddb_origins_applied"] == 1
    # session cookie made persistent for Chromium, inside applied state
    assert result["session_cookies_made_persistent"] == 1
    applied = {c["name"]: c for c in ctx.applied_state["cookies"]}
    assert applied["sess"]["expires"] > 0
    assert applied["sess"]["domain"] == ".example.com"  # domain-form
    assert ctx.applied_state["origins"][0]["indexedDB"][0]["name"] == \
        "app-db"
    assert ctx.visited == []                # no navigation needed


def test_import_camoufox_profile_uses_firefox_conversion(
        tmp_path, monkeypatch):
    ctx = LegacyContext()
    camoufox = FakeEngine("camoufox", ctx)
    _install_engines(monkeypatch, {"camoufox": camoufox})
    path = tmp_path / "cookies.json"
    path.write_text(json.dumps(STATE["cookies"]))
    persona = {"name": "cf", "engine": "camoufox", "proxy": None}
    result = ck.import_cookies("cf", str(path),
                               profile_manager=_pm(persona))
    assert result["imported"] == 2  # + C9 verified/dropped counts
    entries = {e["name"]: e for e in ctx.added}
    assert entries["sess"]["url"] == "https://example.com/"  # url-form
    # session cookie made persistent: Firefox drops it on close too
    assert entries["sess"]["expires"] > 0
    assert entries["perm"]["expires"] <= 1893456000


def test_chromium_add_conversion_domain_form_and_session_ttl():
    entries, made = ck._to_add_cookies(
        [dict(c) for c in STATE["cookies"]], "patchright")
    assert made == 1
    by_name = {e["name"]: e for e in entries}
    assert by_name["sess"]["domain"] == ".example.com"
    assert by_name["sess"]["expires"] > 0
    assert "url" not in by_name["perm"]


def test_missing_binary_error_names_the_engine(state_file, monkeypatch):
    patchright = FakeEngine("patchright", binary=False)
    _install_engines(monkeypatch, {"patchright": patchright})
    persona = {"name": "pr", "engine": "patchright", "proxy": None}
    result = ck.import_cookies("pr", state_file,
                               profile_manager=_pm(persona))
    assert "patchright browser binary not installed" in result["error"]
    assert patchright.launches == []


def test_export_playwright_carries_origins(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    ctx = FakeContext(current=json.loads(json.dumps(STATE)))
    patchright = FakeEngine("patchright", ctx)
    camoufox = FakeEngine("camoufox")
    _install_engines(monkeypatch,
                     {"patchright": patchright, "camoufox": camoufox})
    persona = {"name": "pr", "engine": "patchright", "proxy": None}
    path = ck.export_cookies("pr", fmt="playwright",
                             profile_manager=_pm(persona))
    assert camoufox.launches == []
    exported = json.loads(open(path).read())
    assert [c["name"] for c in exported["cookies"]] == ["sess", "perm"]
    assert exported["origins"][0]["localStorage"][0]["name"] == "ls_key"
    assert exported["origins"][0]["indexedDB"][0]["name"] == "app-db"


# ------------------------------------------------------------ #2 guard

def test_running_guard_refuses_409_without_launch(state_file, monkeypatch):
    patchright = FakeEngine("patchright")
    _install_engines(monkeypatch, {"patchright": patchright})
    persona = {"name": "pr", "engine": "patchright", "proxy": None}
    result = ck.import_cookies(
        "pr", state_file, profile_manager=_pm(persona),
        running_check=lambda name: "profile '%s' is running" % name)
    assert result["status"] == 409 and result["conflict"] is True
    assert "running" in result["error"]
    assert patchright.launches == []

    result = ck.export_cookies(
        "pr", profile_manager=_pm(persona),
        running_check=lambda name: True)
    assert result["status"] == 409


def test_registered_global_guard_applies(state_file, monkeypatch):
    patchright = FakeEngine("patchright")
    _install_engines(monkeypatch, {"patchright": patchright})
    ck.set_running_check(lambda name: "held")
    persona = {"name": "pr", "engine": "patchright", "proxy": None}
    result = ck.import_cookies("pr", state_file,
                               profile_manager=_pm(persona))
    assert result["status"] == 409
    assert patchright.launches == []


def test_make_running_check_covers_gui_drive_sync():
    running = {"a": {"status": "running"}, "b": {"status": "stopped"},
               "c": {"status": "starting"}}
    drive = SimpleNamespace(is_active=lambda name: name == "d")
    sync = SimpleNamespace(status=lambda: {"sessions": [
        {"master": "e", "followers": {"f": {}}}]})
    check = ck.make_running_check(gui_running=running,
                                  drive_registry=drive, sync_manager=sync)
    assert "running" in check("a")
    assert check("b") is None
    assert "starting" in check("c")
    assert "drive" in check("d")
    assert "sync" in check("e")
    assert "sync" in check("f")
    assert check("free") is None


# ------------------------------------------- #16 merge / clear / fallback

def test_import_merges_over_current_state(state_file, monkeypatch):
    current = {
        "cookies": [{"name": "keep", "value": "1", "domain": "other.com",
                     "path": "/", "expires": 1893456000, "httpOnly": False,
                     "secure": False, "sameSite": "Lax"}],
        "origins": [{"origin": "https://example.com",
                     "localStorage": [{"name": "old_key", "value": "o"},
                                      {"name": "ls_key", "value": "old"}]}],
    }
    ctx = FakeContext(current=current)
    _install_engines(monkeypatch,
                     {"patchright": FakeEngine("patchright", ctx)})
    persona = {"name": "pr", "engine": "patchright", "proxy": None}
    ck.import_cookies("pr", state_file, profile_manager=_pm(persona))
    names = {c["name"] for c in ctx.applied_state["cookies"]}
    assert names == {"keep", "sess", "perm"}   # set_storage_state union
    ls = {i["name"]: i["value"] for i in
          ctx.applied_state["origins"][0]["localStorage"]}
    assert ls == {"old_key": "o", "ls_key": "ls_val"}  # incoming wins


def test_import_clear_replaces_state(state_file, monkeypatch):
    current = {"cookies": [{"name": "keep", "value": "1",
                            "domain": "other.com", "path": "/",
                            "expires": 1893456000, "httpOnly": False,
                            "secure": False, "sameSite": "Lax"}],
               "origins": [{"origin": "https://other.com",
                            "localStorage": [{"name": "k", "value": "v"}]}]}
    ctx = FakeContext(current=current)
    _install_engines(monkeypatch,
                     {"patchright": FakeEngine("patchright", ctx)})
    persona = {"name": "pr", "engine": "patchright", "proxy": None}
    ck.import_cookies("pr", state_file, clear=True,
                      profile_manager=_pm(persona))
    assert {c["name"] for c in ctx.applied_state["cookies"]} == \
        {"sess", "perm"}
    assert [o["origin"] for o in ctx.applied_state["origins"]] == \
        ["https://example.com"]


def test_fallback_replay_when_no_set_storage_state(monkeypatch):
    ctx = LegacyContext()
    counts = ck.apply_storage_state(ctx, STATE["cookies"], STATE["origins"],
                                   engine_name="camoufox",
                                   allow_navigation=True)
    assert ctx.visited == ["https://example.com"]
    assert ctx.replayed == [{"name": "ls_key", "value": "ls_val"}]
    assert counts["origins_applied"] == 1
    assert counts["indexeddb_origins_applied"] == 0
    assert counts["origins_skipped"] == 1     # IndexedDB has no replay


def test_proxy_stripped_launch_never_navigates_origins(
        state_file, monkeypatch):
    ctx = LegacyContext()
    engine = FakeEngine(
        "camoufox", ctx,
        fail_first=Exception("geoip extra is not installed"))
    _install_engines(monkeypatch, {"camoufox": engine})
    persona = {"name": "cf", "engine": "camoufox",
               "proxy": {"type": "http", "host": "1.2.3.4", "port": 8080}}
    result = ck.import_cookies("cf", state_file,
                               profile_manager=_pm(persona))
    assert [bool(p.get("proxy")) for p in engine.launches] == [True, False]
    assert result["imported"] == 2
    assert ctx.visited == []                  # real IP never exposed
    assert result["origins_skipped"] == 2     # LS origin + IDB origin


# ------------------------------------------------------------- #7 package

def test_session_package_v2_indexeddb_round_trip():
    from src.migrate.session_package import (
        PACKAGE_VERSION, build_package, parse_package, serialize_package,
        validate_package)
    pkg = build_package(source="adspower-txt",
                        profile={"name": "t", "os": "windows"},
                        tabs=[],
                        storage_state={"cookies": STATE["cookies"],
                                       "origins": STATE["origins"]})
    assert pkg["version"] == PACKAGE_VERSION == 2
    back = parse_package(serialize_package(pkg))
    assert back == pkg
    assert back["storage_state"]["origins"][0]["indexedDB"][0]["name"] == \
        "app-db"
    # v1 packages still validate (version preserved)
    v1 = json.loads(serialize_package(pkg))
    v1["version"] = 1
    del v1["storage_state"]["origins"][0]["indexedDB"]
    assert validate_package(v1)["version"] == 1
    # malformed IndexedDB is rejected, not silently stripped
    bad = json.loads(serialize_package(pkg))
    bad["storage_state"]["origins"][0]["indexedDB"] = [{"version": 1}]
    with pytest.raises(ValueError):
        validate_package(bad)
    bad["version"] = 99
    with pytest.raises(ValueError):
        validate_package(bad)


def test_session_import_apply_counts_indexeddb():
    from src.migrate.session_import import _apply_storage_state
    ctx = FakeContext()
    counts = _apply_storage_state(
        ctx, {"cookies": STATE["cookies"], "origins": STATE["origins"]},
        engine_name="patchright")
    assert counts["cookies_applied"] == 2
    assert counts["session_cookies_made_persistent"] == 1
    assert counts["indexeddb_databases_applied"] == 1
    assert ctx.applied_state["origins"][0]["indexedDB"]


def test_extract_merge_origins_keeps_idb_harvest_wins_ls():
    from src.migrate.session_extract import _merge_origins
    merged = _merge_origins(
        [{"origin": "https://x.com",
          "localStorage": [{"name": "a", "value": "cdp"}],
          "indexedDB": [{"name": "db", "version": 1, "stores": []}]}],
        [{"origin": "https://x.com",
          "localStorage": [{"name": "a", "value": "live"}]}])
    assert merged[0]["localStorage"] == [{"name": "a", "value": "live"}]
    assert merged[0]["indexedDB"][0]["name"] == "db"


def test_firefox_profile_origins_enumeration(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    base = tmp_path / "profiles" / "cf" / "storage" / "default"
    for name in ("https+++example.com", "http+++127.0.0.1+8080",
                 "https+++sub.example.com^userContextId=1",
                 "moz-extension+++abc123"):
        (base / name).mkdir(parents=True)
    assert ck._firefox_profile_origins("cf") == [
        "http://127.0.0.1:8080", "https://example.com",
        "https://sub.example.com"]
    assert ck._firefox_profile_origins("missing") == []


def test_export_camoufox_materialises_origins(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    base = tmp_path / "profiles" / "cf" / "storage" / "default"
    (base / "https+++example.com").mkdir(parents=True)

    class FirefoxLikeContext(FakeContext):
        # Firefox driver: origins only after the origin is visited.
        def storage_state(self, indexed_db=None):
            origins = STATE["origins"] if self.visited else []
            return {"cookies": STATE["cookies"], "origins": origins}

    ctx = FirefoxLikeContext()
    _install_engines(monkeypatch, {"camoufox": FakeEngine("camoufox", ctx)})
    persona = {"name": "cf", "engine": "camoufox", "proxy": None}
    path = ck.export_cookies("cf", fmt="playwright",
                             profile_manager=_pm(persona))
    assert ctx.visited == ["https://example.com/"]
    exported = json.loads(open(path).read())
    assert exported["origins"][0]["localStorage"][0]["name"] == "ls_key"
