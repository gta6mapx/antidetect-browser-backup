#!/usr/bin/env python3
"""Master-scan lane9/10 fixes: pc delivery surface + diagnostics.

Covers what the audit found untested or dishonest:
- pc/check_deps.py (lane9 F7): every requirements pin vs installed.
- setup_browser executable verification (lane9 F11).
- pc/fix_search.py patching + type honesty (lane9 F12).
- .bat guards that cannot execute on Linux, pinned statically:
  setup running-dashboard/browser refusal + Python 3.12-3.14 +
  winget ==0 checks (F1/F2/F3), dual GeoIP check (F4), update
  interrupted-conversion/already-latest/origin (F5/F8/F10),
  path-scoped Chromium guard (F6), rollback SHA validation (F8).
- requirements lock shape (F9): fully pinned, typing_extensions
  direct, agent mcp pinned to the same version.
- Previously untested diagnostics parsers + ActivityLog +
  agent/openapi.json drift guard (lane10 F6).
"""
import importlib.util
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401  (first import: vendored path setup)

ROOT = os.path.join(os.path.dirname(__file__), "..")


def _load(rel, name):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


# ---------------------------------------------------------------------------
# pc/check_deps.py
# ---------------------------------------------------------------------------

def test_check_deps_parse_pins_ignores_hashes_and_comments():
    mod = _load("pc/check_deps.py", "check_deps")
    pins = mod.parse_pins(
        "# comment\n"
        "fastapi==0.142.2 \\\n"
        "    --hash=sha256:abc123\n"
        "PyYAML==6.0.3\n")
    assert pins == {"fastapi": ("fastapi", "0.142.2"),
                    "pyyaml": ("PyYAML", "6.0.3")}


def test_check_deps_rejects_unpinned_line():
    mod = _load("pc/check_deps.py", "check_deps")
    try:
        mod.parse_pins("openpyxl>=3.1,<4\n")
    except ValueError:
        pass
    else:
        raise AssertionError("unpinned line must not parse as OK")


def test_check_deps_mismatch_missing_and_match():
    mod = _load("pc/check_deps.py", "check_deps")
    pins = {"a": ("a", "1.0"), "b": ("b", "2.0"), "c": ("c", "3.0")}
    installed = {"a": "1.0", "b": "1.9"}  # c missing entirely
    bad = mod.find_mismatches(pins, version_of=installed.get)
    assert bad == [("b", "2.0", "1.9"), ("c", "3.0", None)]


def test_check_deps_main_exit_codes(tmp_path):
    mod = _load("pc/check_deps.py", "check_deps")
    req = tmp_path / "requirements.txt"
    req.write_text("pytest==%s\n" % __import__("pytest").__version__)
    assert mod.main([str(req)]) == 0
    req.write_text("pytest==0.0.0-nonexistent\n")
    assert mod.main([str(req)]) == 1
    assert mod.main([str(tmp_path / "nope.txt")]) == 2


# ---------------------------------------------------------------------------
# setup_browser verification + fix_search
# ---------------------------------------------------------------------------

def test_setup_browser_verify_executable(tmp_path):
    mod = _load("setup_browser.py", "setup_browser")
    exe = tmp_path / "camoufox"
    exe.write_text("#!/bin/sh\n")
    ok = mod._verify_executable(lambda download_if_missing: tmp_path,
                                lambda path: str(exe))
    assert ok is not None and "not executable" in ok
    exe.chmod(0o755)
    assert mod._verify_executable(lambda download_if_missing: tmp_path,
                                  lambda path: str(exe)) is None
    missing = mod._verify_executable(
        lambda download_if_missing: tmp_path,
        lambda path: str(tmp_path / "gone"))
    assert missing is not None and "missing" in missing

    def boom(download_if_missing):
        raise RuntimeError("no install")
    assert "could not be resolved" in mod._verify_executable(
        boom, lambda path: str(exe))


def test_fix_search_patches_and_rejects_bad_types(tmp_path):
    mod = _load("pc/fix_search.py", "fix_search")
    path = tmp_path / "policies.json"
    path.write_text(json.dumps({"policies": {"SearchEngines": {
        "Remove": ["Google", "Bing"], "PreventInstalls": True}}}))
    mod.patch_policies(str(path))
    data = json.loads(path.read_text())
    search = data["policies"]["SearchEngines"]
    assert search["Remove"] == ["Bing"]
    assert search["PreventInstalls"] is False
    assert [e["Name"] for e in search["Add"]] == ["Google"]
    assert os.path.exists(str(path) + ".backup")

    path.write_text(json.dumps({"policies": ["not", "a", "dict"]}))
    try:
        mod.patch_policies(str(path))
    except ValueError:
        pass
    else:
        raise AssertionError("bad policies type must raise, not no-op")


# ---------------------------------------------------------------------------
# .bat static guards (cannot execute on this Linux VM)
# ---------------------------------------------------------------------------

def test_setup_bat_refuses_while_running_and_accepts_py312_314():
    bat = _read("pc/setup.bat")
    # Guards come before any .venv deletion / pip install (F1).
    assert bat.index("SETUP REFUSED") < bat.index("rmdir")
    assert bat.index("SETUP REFUSED") < bat.index("pip install -r requirements.txt")
    assert "camoufox.exe" in bat and "ms-playwright" in bat
    # Python range, not hard 3.12 (F2); existing in-range venv kept.
    assert "(3,12) <= sys.version_info[:2] <= (3,14)" in bat
    assert "py -3.12" not in bat
    # winget negative-HRESULT honesty (F3).
    assert "if not errorlevel 1 goto PY_INSTALLED" not in bat
    assert "exit /b 2" in bat
    # Both GeoIP downloads checked separately (F4).
    geo = bat[bat.index("download_geolite2"):]
    assert geo.index("set FAIL=1") < geo.index("download_mmdb")


def test_update_bat_conversion_already_latest_and_origin():
    bat = _read("pc/update.bat")
    assert "ms-playwright" in bat  # Chromium guard (F6)
    assert "exit /b 2" in bat  # git-installed rerun is not success (F3)
    pull = bat[bat.index(":DO_PULL"):]
    # Origin verified on the pull path too (F10).
    assert pull.index("get-url origin") < pull.index("git fetch")
    # git status failure aborts instead of reading as clean (F10).
    assert "git status --porcelain >nul" in pull
    # Interrupted conversion (no HEAD) re-enters conversion (F5).
    assert "goto CONVERT_FETCH_OK" in pull
    # Already-latest does not overwrite the rollback point (F8):
    # the ALREADY_LATEST branch is taken before prev-sha is written.
    assert pull.index("ALREADY_LATEST=1") < pull.index("> .prev-sha.txt")
    assert "(3,12) <= sys.version_info[:2] <= (3,14)" in bat


def test_rollback_bat_validates_sha_and_chrome_guard():
    bat = _read("pc/rollback.bat")
    assert "ms-playwright" in bat
    assert "cat-file -e" in bat
    assert "BAD_SHA" in bat
    # Validation happens before the destructive reset.
    assert bat.index("BAD_SHA") < bat.index("git reset --hard")
    # No-op rollback is named, not printed as COMPLETE.
    assert "Kuch change NAHI hua" in bat
    assert "version change nahi hua" not in bat


def test_run_bat_uses_check_deps_probe():
    bat = _read("pc/run.bat")
    assert bat.count("check_deps.py") >= 2  # probe + heal re-check
    assert "import psutil, cryptography" not in bat  # old 9-module probe
    assert "(3,12) <= sys.version_info[:2] <= (3,14)" in bat


def test_all_bats_crlf_and_ascii():
    for name in os.listdir(os.path.join(ROOT, "pc")):
        if not name.endswith(".bat"):
            continue
        data = open(os.path.join(ROOT, "pc", name), "rb").read()
        assert data.count(b"\n") == data.count(b"\r\n"), name
        data.decode("ascii")  # raises on non-ascii


# ---------------------------------------------------------------------------
# requirements lock (lane9 F9)
# ---------------------------------------------------------------------------

def test_requirements_fully_pinned():
    lines = [ln.strip() for ln in _read("requirements.txt").splitlines()]
    reqs = [ln for ln in lines
            if ln and not ln.startswith("#") and not ln.startswith("--")]
    assert len(reqs) >= 60  # direct + transitive lock
    for ln in reqs:
        assert "==" in ln, ln
    names = {ln.split("==")[0].strip().lower().replace("_", "-")
             for ln in reqs}
    assert "typing-extensions" in names  # vendored camoufox imports it
    assert "openpyxl" in names
    assert "python-ghost-cursor" not in names
    assert "bezier" not in names
    # Hashes are the one deferred piece (egress down at lock time);
    # the header must say so rather than imply a hashed lockfile.
    assert "Hashes are still absent" in _read("requirements.txt")
    # requirements.in lists the direct deps incl. typing_extensions.
    assert "typing_extensions" in _read("requirements.in")


def test_agent_requirements_mcp_pinned_same_as_main():
    main = [ln for ln in _read("requirements.txt").splitlines()
            if ln.startswith("mcp==")]
    agent = _read("agent/requirements-agent.txt")
    assert main and main[0].split("\\")[0].strip() in agent


# ---------------------------------------------------------------------------
# Diagnostics parsers / ActivityLog / openapi drift (lane10 F6)
# ---------------------------------------------------------------------------

def test_parse_creepjs_results():
    from src.fingerprint.creepjs_check import parse_creepjs_results
    clean = parse_creepjs_results(
        {"liesData": {}, "liesComputed": True, "totalLies": 0})
    assert clean["passed"] is True and clean["score"] == 0
    dirty = parse_creepjs_results({
        "liesData": {"navigator": ["platform lie", "x" * 500],
                     "screen": "one"},
        "liesComputed": True, "totalLies": 3})
    assert dirty["passed"] is False and dirty["score"] == 3
    assert len(dirty["lies"]) == 3
    assert dirty["lies"][1].endswith("…")
    not_computed = parse_creepjs_results({"totalLies": 0})
    assert not_computed["passed"] is False
    assert not_computed["score"] is None


def test_parse_solvetls_response():
    from src.fingerprint.tls_check import parse_solvetls_response
    out = parse_solvetls_response({
        "tls": {"ja3_hash": "abc", "ja4": "t13d",
                "version": {"name": "TLS 1.3"},
                "cipher_suites": [{"name": "TLS_AES"}, {"hex": "0x1302"}],
                "extensions": [1, 2, 3]},
        "http2": {"akamai_fingerprint": "1:65536",
                  "akamai_fingerprint_hash": "def"},
        "http_version": "h2", "ip": "203.0.113.1"})
    assert out["ja3_hash"] == "abc"
    assert out["cipher_suites"] == ["TLS_AES", "0x1302"]
    assert out["extension_count"] == 3
    empty = parse_solvetls_response({})
    assert empty["ja3_hash"] is None and empty["cipher_suites"] == []


def test_activity_log_roundtrip(tmp_path):
    from src.team.activity import ActivityLog
    log = ActivityLog(db_path=str(tmp_path / "activity.db"))
    log.record("alice", "launch", target="p1")
    log.record("bob", "stop", target="p2", detail="done")
    rows = log.list()
    assert len(rows) == 2
    assert [r["username"] for r in log.list(username="alice")] == ["alice"]
    log.clear()
    assert log.list() == []


def test_agent_openapi_paths_match_live_app(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)
    spec = srv.create_app().openapi()
    live = {(p, m) for p, ops in spec["paths"].items() for m in ops
             if p.startswith("/api/v1/profiles")
             or p.startswith("/api/v1/proxies")
             or p.startswith("/api/v1/migrate/adspower")}
    saved = json.loads(_read("agent/openapi.json"))
    on_disk = {(p, m) for p, ops in saved["paths"].items() for m in ops}
    assert live == on_disk, (
        "agent/openapi.json drifted; regenerate with "
        "agent/make_openapi.py: live-only=%s disk-only=%s"
        % (sorted(live - on_disk), sorted(on_disk - live)))
