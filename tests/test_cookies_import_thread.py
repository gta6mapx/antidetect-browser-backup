#!/usr/bin/env python3
"""Regression test: POST /api/cookies/import must not run the
browser-launching ``import_cookies`` on the asyncio event-loop thread.

The endpoint is ``async def``; ``import_cookies`` launches a browser
through the Playwright Sync API, which raises "It looks like you are
using Playwright Sync API inside the asyncio loop" when called from a
thread with a running loop (seen live on the user's PC, Dec 8 2026:
"Import failed: launch failed: ... Sync API inside the asyncio loop").
The endpoint now offloads the call to a worker thread.

The fake below reproduces the Playwright guard faithfully: it fails
exactly when a loop is running in the calling thread.

Runnable with pytest: ``.venv/bin/python -m pytest tests/test_cookies_import_thread.py``
"""

import asyncio
import io
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import pytest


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


def test_cookies_import_runs_off_event_loop(gui, monkeypatch):
    srv, routes = gui
    endpoint = routes[("/api/cookies/import", "POST")]

    def fake_import_cookies(profile, path, clear=False):
        # Mirror the Playwright Sync API guard: a running loop in the
        # calling thread is exactly what makes the real launch fail.
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return {"imported": 7}
        return {"error": "launch failed: Sync API inside the asyncio loop"}

    import src.cookies.manager as mgr
    monkeypatch.setattr(mgr, "import_cookies", fake_import_cookies)

    from starlette.datastructures import UploadFile
    upload = UploadFile(filename="cookies.json",
                        file=io.BytesIO(b"[]"))
    result = asyncio.run(endpoint(file=upload, profile="p1", clear=False))
    assert result == {"imported": 7}
