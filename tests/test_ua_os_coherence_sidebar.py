#!/usr/bin/env python3
"""UA/OS/engine coherence + sidebar inventory regressions (Dec 13 2026).

Husnain's create form showed OS=windows with a Linux Firefox UA:
the form defaulted to the Linux pill, auto-filled a Linux UA, and
switching the OS pill never regenerated it; the backend then
persisted the mismatched override verbatim. Also pinned: sidebar
items/grouping with no stray pop markers.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401

import pytest

STATIC = os.path.join(os.path.dirname(__file__), "..",
                      "src", "gui", "static")

LINUX_FF = ("Mozilla/5.0 (X11; Linux x86_64; rv:150.0) "
            "Gecko/20100101 Firefox/150.0")
WIN_CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
              "AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/153.0.0.0 Safari/537.36")
WIN_FF_CUSTOM = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) "
                 "Gecko/20100101 Firefox/140.0")


@pytest.fixture()
def manager(tmp_path):
    from src.profiles.manager import ProfileManager
    return ProfileManager(db_path=str(tmp_path / "profiles.db"))


def test_create_mismatched_ua_regenerated(manager):
    p = manager.create("mismatch", os="windows", engine="camoufox",
                       user_agent=LINUX_FF)
    assert "Windows NT" in p["user_agent"]
    assert "Firefox/" in p["user_agent"]


def test_create_wrong_engine_family_regenerated(manager):
    p = manager.create("wrongfam", os="windows", engine="patchright",
                       user_agent=WIN_FF_CUSTOM)
    assert "Chrome/" in p["user_agent"]
    assert "Windows NT" in p["user_agent"]


def test_create_coherent_custom_ua_untouched(manager):
    p = manager.create("custom", os="windows", engine="camoufox",
                       user_agent=WIN_FF_CUSTOM)
    assert p["user_agent"] == WIN_FF_CUSTOM


@pytest.mark.parametrize("os_name,token", [
    ("windows", "Windows NT"), ("macos", "Macintosh"),
    ("linux", "Linux")])
@pytest.mark.parametrize("engine,family", [
    ("camoufox", "Firefox/"), ("patchright", "Chrome/")])
def test_create_defaults_coherent(manager, os_name, token, engine, family):
    p = manager.create("d-%s-%s" % (os_name, engine), os=os_name,
                       engine=engine)
    assert token in p["user_agent"]
    assert family in p["user_agent"]


def test_update_os_change_regenerates_ua(manager):
    manager.create("upd", os="linux", engine="camoufox",
                   user_agent=LINUX_FF)
    p = manager.update("upd", os="windows")
    assert "Windows NT" in p["user_agent"]


def test_random_ua_endpoint_coherent():
    from src.fingerprints.generator import (chrome_user_agent,
                                            firefox_user_agent)
    for os_name, token in [("windows", "Windows NT"),
                           ("macos", "Macintosh"), ("linux", "Linux")]:
        assert token in firefox_user_agent(os_name)
        assert "Firefox/" in firefox_user_agent(os_name)
        assert token in chrome_user_agent(os_name)
        assert "Chrome/" in chrome_user_agent(os_name)


def test_create_form_defaults_windows_and_regens():
    html = open(os.path.join(STATIC, "index.html")).read()
    js = open(os.path.join(STATIC, "app.js")).read()
    assert 'class="ps-pill active" data-val="windows"' in html
    assert 'class="ps-pill active" data-val="linux"' not in html
    assert '_defPill("np-os", "windows")' in js
    assert 'pillVal("np-os") || "linux"' not in js
    # Pill switch regenerates an auto UA; typing makes it user-owned.
    assert "__npUaAuto" in js
    assert "regenEditUaIfMismatched" in js


def test_sidebar_inventory_no_pop_markers():
    html = open(os.path.join(STATIC, "index.html")).read()
    assert "ps-nav-pop" not in html
    assert "&#8599;" not in html
    for nav_id in ("nav-profiles", "nav-trash", "nav-analytics",
                   "nav-proxies", "nav-sync", "nav-rpa", "nav-warmup",
                   "nav-activity", "nav-users", "nav-scraper",
                   "nav-bulk", "nav-import", "nav-proxy-tools",
                   "nav-backups", "nav-api", "nav-prefs"):
        assert 'id="%s"' % nav_id in html, nav_id
    for group in ("Automation", "Team", "Tools", "Tags"):
        assert group in html


def test_webgl_pair_coerced_on_create(manager):
    # Husnain's exact case: Intel Chrome-form vendor + NVIDIA
    # renderer on a Camoufox profile.
    p = manager.create(
        "webgl", os="windows", engine="camoufox",
        webgl_vendor="Google Inc. (Intel)",
        webgl_renderer="NVIDIA GeForce GTX 1650/PCIe/SSE2")
    assert "Intel" not in p["webgl_vendor"]
    assert "NVIDIA" in p["webgl_renderer"]


def test_generated_persona_passes_launch_gate(manager):
    from src.fingerprints.validator import gate_verdict
    for engine in ("camoufox", "patchright"):
        p = manager.create("gate-" + engine, os="windows",
                           engine=engine,
                           user_agent=("Mozilla/5.0 (X11; Linux x86_64; "
                                       "rv:129.0) Gecko/20100101 "
                                       "Firefox/129.0"),
                           webgl_vendor="Google Inc. (Intel)")
        v = gate_verdict(p)
        assert v["allowed"], v["hard_failures"]


def test_adspower_ua_version_warns_not_blocks():
    from src.fingerprints.validator import gate_verdict
    persona = {
        "name": "gta6 germany", "engine": "patchright",
        "os": "windows", "user_agent": WIN_CHROME.replace(
            "Chrome/153", "Chrome/131"),
        "platform": "Win32", "timezone": "Europe/Berlin",
        "locale": "de-DE", "device_memory": 16,
        "screen": {"width": 1920, "height": 1080},
        "viewport": {"width": 1920, "height": 1000},
    }
    v = gate_verdict(persona)
    assert v["allowed"], v["hard_failures"]
    assert any(w["check"] == "ua_matches_installed_chromium"
               for w in v["warnings"])


def test_gate_block_message_names_fix():
    from src.fingerprints.validator import (LaunchGateError,
                                            enforce_launch_gate)
    persona = {
        "name": "broken", "engine": "camoufox", "os": "windows",
        "user_agent": LINUX_FF, "platform": "Win32",
        "timezone": "Europe/Berlin", "locale": "de-DE",
        "screen": {"width": 1920, "height": 1080},
        "viewport": {"width": 1920, "height": 1000},
    }
    with pytest.raises(LaunchGateError) as exc:
        enforce_launch_gate(persona)
    assert "ua_os_token" in str(exc.value)
    assert "fix:" in str(exc.value)
