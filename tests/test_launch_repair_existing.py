#!/usr/bin/env python3
"""Launch-time repair of existing contradictory personas (Dec 14 2026).

Husnain updated to Build 11ad283 and his EXISTING profiles
('test  germany' Camoufox, 'QA Chromium Local 1213' Patchright)
both hard-blocked at launch: ``ua_os_token: UA missing OS token
'Windows NT' for os='windows'``. The b195db9 coercion ran on
create/update only, so personas carrying the old Linux UA our own
create form generated stayed unlaunchable without a manual Edit.
Launch must repair + persist instead of blocking.
"""

import json
import os
import sqlite3
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401

import pytest

LINUX_FF_129 = ("Mozilla/5.0 (X11; Linux x86_64; rv:129.0) "
                "Gecko/20100101 Firefox/129.0")
LINUX_CHROME_FULL = ("Mozilla/5.0 (X11; Linux x86_64) "
                     "AppleWebKit/537.36 (KHTML, like Gecko) "
                     "Chrome/132.0.93.85 Safari/537.36")
WIN_FF_CUSTOM = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) "
                 "Gecko/20100101 Firefox/140.0")


@pytest.fixture()
def manager():
    # Default store (conftest points ANTIDETECT_HOME at a tmp dir) so
    # repair_and_persist's own ProfileManager() sees the same DB.
    from src.profiles.manager import ProfileManager
    return ProfileManager()


def _corrupt_stored(manager, name, **fields):
    """Write fields straight into fingerprint_json, bypassing the
    create/update coercion — exactly how a pre-b195db9 persona
    sits in the store today."""
    with manager._connect() as conn:
        row = conn.execute(
            "SELECT fingerprint_json FROM profiles WHERE name = ?",
            (name,)).fetchone()
        blob = json.loads(row["fingerprint_json"])
        blob.update(fields)
        conn.execute(
            "UPDATE profiles SET fingerprint_json = ? WHERE name = ?",
            (json.dumps(blob), name))
        conn.commit()


def test_camoufox_linux_ua_repaired_persisted_gate_passes(manager):
    from src.fingerprints.validator import (
        LaunchGateError, enforce_launch_gate, gate_verdict)
    from src.profiles.manager import repair_and_persist

    manager.create("test  germany", os="windows", engine="camoufox")
    _corrupt_stored(
        manager, "test  germany",
        user_agent=LINUX_FF_129, platform="Linux x86_64",
        webgl_vendor="Google Inc. (Intel)",
        webgl_renderer="NVIDIA GeForce GTX 1650/PCIe/SSE2")
    persona = manager.get("test  germany")

    # The block Husnain hit, reproduced.
    with pytest.raises(LaunchGateError):
        enforce_launch_gate(persona)

    changed = repair_and_persist(persona, engine="camoufox")
    assert "Windows NT" in persona["user_agent"]
    assert "Firefox/" in persona["user_agent"]
    assert persona["platform"] == "Win32"
    assert "Intel" not in persona["webgl_vendor"] or \
        "Intel" in persona["webgl_renderer"]
    assert not persona["webgl_vendor"].startswith("Google Inc. (")
    assert set(changed) == {"user_agent", "platform",
                            "webgl_vendor", "webgl_renderer"}

    # Launch proceeds; no hard failures remain.
    verdict = enforce_launch_gate(persona)
    assert verdict["allowed"] and not verdict["hard_failures"]

    # Persisted: stored persona repaired, second launch clean.
    stored = manager.get("test  germany")
    assert stored["user_agent"] == persona["user_agent"]
    assert stored["platform"] == "Win32"
    assert repair_and_persist(stored, engine="camoufox") == {}
    assert gate_verdict(stored)["allowed"]


def test_patchright_linux_chrome_repaired_persisted(manager):
    from src.fingerprints.validator import (
        LaunchGateError, enforce_launch_gate)
    from src.profiles.manager import repair_and_persist

    manager.create("QA Chromium Local 1213", os="windows",
                   engine="patchright")
    _corrupt_stored(
        manager, "QA Chromium Local 1213",
        user_agent=LINUX_CHROME_FULL,
        webgl_vendor="Google Inc. (Intel)",
        webgl_renderer=("ANGLE (AMD, AMD Radeon RX 6600 "
                        "(0x000073FF) Direct3D11 vs_5_0 ps_5_0, D3D11)"))
    persona = manager.get("QA Chromium Local 1213")
    with pytest.raises(LaunchGateError):
        enforce_launch_gate(persona)

    changed = repair_and_persist(persona, engine="patchright")
    assert "Windows NT" in persona["user_agent"]
    assert "Chrome/" in persona["user_agent"]
    # Reduced UA form, not the full-build leak.
    assert ".0.0.0 " in persona["user_agent"] or \
        persona["user_agent"].split("Chrome/")[1].startswith(
            persona["user_agent"].split("Chrome/")[1].split(".")[0]
            + ".0.0.0")
    assert "AMD" in persona["webgl_vendor"]
    assert "AMD" in persona["webgl_renderer"]
    assert "user_agent" in changed

    verdict = enforce_launch_gate(persona)
    assert verdict["allowed"] and not verdict["hard_failures"]
    stored = manager.get("QA Chromium Local 1213")
    assert stored["user_agent"] == persona["user_agent"]
    assert repair_and_persist(stored, engine="patchright") == {}


def test_coherent_custom_ua_untouched(manager):
    from src.profiles.manager import repair_and_persist

    manager.create("custom", os="windows", engine="camoufox",
                   user_agent=WIN_FF_CUSTOM)
    persona = manager.get("custom")
    assert persona["user_agent"] == WIN_FF_CUSTOM
    assert repair_and_persist(persona, engine="camoufox") == {}
    assert manager.get("custom")["user_agent"] == WIN_FF_CUSTOM


def test_unrepairable_contradiction_still_blocks(manager):
    """Timezone/locale region needs user intent — gate stays hard."""
    from src.fingerprints.validator import (
        LaunchGateError, enforce_launch_gate)
    from src.profiles.manager import repair_and_persist

    manager.create("tzclash", os="windows", engine="camoufox")
    _corrupt_stored(manager, "tzclash", user_agent=LINUX_FF_129,
                    timezone="Europe/Berlin", locale="en-US",
                    timezone_mode="custom", language_mode="custom")
    persona = manager.get("tzclash")
    repair_and_persist(persona, engine="camoufox")
    assert "Windows NT" in persona["user_agent"]  # UA repaired
    with pytest.raises(LaunchGateError) as excinfo:
        enforce_launch_gate(persona)
    checks = {f["check"] for f in excinfo.value.verdict["hard_failures"]}
    assert "ua_os_token" not in checks
    assert checks  # something genuinely unrepairable still blocks


def test_repair_persona_coherence_pure():
    from src.profiles.manager import repair_persona_coherence

    persona = {"name": "adhoc", "os": "windows", "engine": "camoufox",
               "user_agent": LINUX_FF_129, "platform": "Linux x86_64",
               "webgl_vendor": "Google Inc. (Intel)",
               "webgl_renderer": "NVIDIA GeForce GTX 1650/PCIe/SSE2"}
    changed = repair_persona_coherence(persona)
    assert "Windows NT" in persona["user_agent"]
    assert changed["platform"] == "Win32"
    assert repair_persona_coherence(persona) == {}
    # Invalid OS is not guessed at.
    bad = {"name": "bad", "os": "plan9", "user_agent": LINUX_FF_129}
    assert repair_persona_coherence(bad) == {}
