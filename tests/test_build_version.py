#!/usr/bin/env python3
"""Phase 5: update/restart foolproofing (audit §C item 14, roadmap 3).

The recurring failure: update.bat "succeeds", but the OLD dashboard
process stays bound to port 8765 serving OLD code; the new instance
dies on the occupied port and the user concludes "fix nahi howa".

Covered here:
- ``src.build_info.resolve_build_commit`` returns the git short SHA
  in a repo checkout and ``"unknown"`` outside one / when git fails —
  it must never raise (the dashboard must start even without git).
- ``GET /api/me`` (the endpoint the dashboard already fetches at boot)
  carries the ``build`` field the sidebar footer renders.
- index.html no longer hardcodes ``v0.1.0`` as the footer version and
  app.js wires the footer element to the ``/api/me`` build field.
- pc/run.bat refuses to start a second dashboard when port 8765 is
  already listening; pc/update.bat warns loudly in the same case.
  (Static assertions only — .bat cannot execute on this Linux VM.)
- Both .bat files keep CRLF line endings (a LF-only .bat can break
  label/goto handling on Windows).

Runnable with pytest: ``.venv/bin/python -m pytest tests/test_build_version.py``
"""

import os
import re
import subprocess
import sys
import types

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import pytest

import src.build_info as build_info

ROOT = os.path.join(os.path.dirname(__file__), "..")
_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")


def _read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def _read_bytes(rel):
    with open(os.path.join(ROOT, rel), "rb") as fh:
        return fh.read()


# ---------------------------------------------------------------------------
# resolve_build_commit
# ---------------------------------------------------------------------------

def test_resolve_returns_git_short_sha_in_repo():
    sha = build_info.resolve_build_commit()
    expected = subprocess.run(
        ["git", "rev-parse", "--short", "HEAD"], cwd=ROOT,
        capture_output=True, text=True, timeout=5).stdout.strip()
    # Phase 5 / E16: a dirty tree is labelled, never a bare SHA.
    assert sha in (expected, expected + "+dirty")
    assert _SHA_RE.match(sha.replace("+dirty", ""))


def test_resolve_unknown_outside_a_repo(tmp_path):
    # E16: a ZIP install (no .git) is labelled as such, not "unknown".
    assert build_info.resolve_build_commit(root=str(tmp_path)) == \
        "zip (no git)"


def test_resolve_unknown_when_git_missing(monkeypatch):
    def _boom(*a, **k):
        raise FileNotFoundError("git")
    fake = types.SimpleNamespace(run=_boom)
    monkeypatch.setattr(build_info, "subprocess", fake)
    assert build_info.resolve_build_commit() == "unknown"


def test_resolve_unknown_on_git_failure(monkeypatch):
    fake = types.SimpleNamespace(run=lambda *a, **k: types.SimpleNamespace(
        returncode=128, stdout="", stderr="fatal: not a git repository"))
    monkeypatch.setattr(build_info, "subprocess", fake)
    assert build_info.resolve_build_commit() == "unknown"


def test_resolve_unknown_on_garbage_output(monkeypatch):
    fake = types.SimpleNamespace(run=lambda *a, **k: types.SimpleNamespace(
        returncode=0, stdout="not-a-sha\n", stderr=""))
    monkeypatch.setattr(build_info, "subprocess", fake)
    assert build_info.resolve_build_commit() == "unknown"


# ---------------------------------------------------------------------------
# /api/me carries the build the footer consumes
# ---------------------------------------------------------------------------

@pytest.fixture()
def gui(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)  # rebind module-level managers to the temp home
    app = srv.create_app()
    routes = {}
    for r in app.routes:
        path = getattr(r, "path", "")
        for m in (getattr(r, "methods", set()) or set()):
            routes[(path, m)] = r.endpoint
    return srv, routes


def test_me_endpoint_carries_build(gui):
    _srv, routes = gui
    me = routes[("/api/me", "GET")]
    request = types.SimpleNamespace(state=types.SimpleNamespace(
        user={"username": "someone", "role": "admin"}))
    payload = me(request)
    assert payload["build"] == build_info.get_build_commit()
    assert _SHA_RE.match(payload["build"].replace("+dirty", ""))


# ---------------------------------------------------------------------------
# Footer wiring (static, in the style of test_edit_proxy_fill.py)
# ---------------------------------------------------------------------------

def test_footer_no_longer_hardcodes_version():
    html = _read("src/gui/static/index.html")
    assert "v0.1.0" not in html
    assert html.count('id="build-ver"') == 1


def test_app_js_wires_footer_to_me_build():
    js = _read("src/gui/static/app.js")
    assert 'getElementById("build-ver")' in js
    assert "me.build" in js


# ---------------------------------------------------------------------------
# .bat guards (static — cannot execute on this VM)
# ---------------------------------------------------------------------------

def test_run_bat_checks_port_before_starting():
    bat = _read("pc/run.bat")
    # Exact port match (trailing space) + LISTENING only: 18765 /
    # 87650 or a TIME_WAIT socket must not read as "dashboard up".
    assert 'findstr /C:":8765 "' in bat
    assert 'findstr /C:"LISTENING"' in bat
    assert "PORT_BUSY" in bat
    # The check must come before the server start line.
    assert bat.index("PORT_BUSY") < bat.index("python -m src.gui.server")
    # And it prints the build being started.
    assert "git rev-parse --short HEAD" in bat
    assert "Build:" in bat


def test_update_bat_warns_when_dashboard_running():
    bat = _read("pc/update.bat")
    assert 'findstr /C:":8765 "' in bat
    assert 'findstr /C:"LISTENING"' in bat
    # E16: update REFUSES under a live dashboard (was warn+proceed).
    assert "UPDATE REFUSED" in bat
    assert bat.index("UPDATE REFUSED") < bat.index("git reset --hard")
    # prev-sha is written only after a successful fetch, and the
    # success banner only after pip + HEAD verification.
    assert bat.index("git fetch") < bat.index("> .prev-sha.txt")
    assert bat.index("pip install") < bat.index("UPDATE COMPLETE!")


@pytest.mark.parametrize("rel", ["pc/run.bat", "pc/update.bat"])
def test_bat_files_are_crlf(rel):
    data = _read_bytes(rel)
    assert data.count(b"\n") == data.count(b"\r\n"), \
        "%s has LF-only line endings" % rel
    assert not data.startswith(b"\xef\xbb\xbf"), "%s gained a BOM" % rel
