"""Dec 21 real-dashboard bugs: trash, cookie export, health timeout."""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import src._vendor  # noqa: F401
import pytest

ROOT = os.path.join(os.path.dirname(__file__), "..")


@pytest.fixture()
def gui(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)
    from src.api import v1 as _v1
    _v1._stores.clear()
    import src.api as _api
    _api._bearer_store = None
    app = srv.create_app()
    srv._user_store.create_user("adm", "adm-pw1234", role="admin")
    from fastapi.testclient import TestClient
    tc = TestClient(app, raise_server_exceptions=False)
    assert tc.post("/api/login", json={
        "username": "adm", "password": "adm-pw1234"}).status_code == 200
    return srv, tc


def test_delete_moves_to_trash_and_restores(gui):
    _srv, adm = gui
    assert adm.post("/api/profiles",
                    json={"name": "trash-me"}).status_code == 201
    assert adm.delete("/api/profiles/trash-me").status_code == 200
    trash = adm.get("/api/trash").json()["trash"]
    assert [p["name"] for p in trash] == ["trash-me"]
    assert adm.post("/api/trash/trash-me/restore").status_code == 200
    assert adm.get("/api/profiles/trash-me").status_code == 200
    assert adm.get("/api/trash").json()["trash"] == []


def test_bulk_delete_moves_to_trash(gui):
    _srv, adm = gui
    assert adm.post("/api/profiles",
                    json={"name": "bulk-trash"}).status_code == 201
    r = adm.post("/api/profiles/bulk-delete",
                 json={"names": ["bulk-trash"]})
    assert r.status_code == 200 and r.json()["ok"] == 1
    assert [p["name"] for p in
            adm.get("/api/trash").json()["trash"]] == ["bulk-trash"]


def _app_js():
    with open(os.path.join(ROOT, "src/gui/static/app.js"),
              encoding="utf-8") as fh:
        return fh.read()


def test_health_request_timeout_covers_backend_budget():
    # Backend: network 25s + detection 20s + wire 12s + grace.
    js = _app_js()
    m = re.search(r"health:\s*\(name\)\s*=>\s*req\([^;]+?timeout:\s*(\d+)",
                  js, re.S)
    assert m, "health request has no explicit timeout (20s default)"
    assert int(m.group(1)) >= 75000


def test_cookie_export_timeout_and_result_shown():
    js = _app_js()
    m = re.search(r"cookiesExport:[^;]+?timeout:\s*(\d+)", js, re.S)
    assert m, "cookie export has no explicit timeout (20s default)"
    assert int(m.group(1)) >= 120000
    # Result box must surface count + 0-cookie warning, not just path.
    handler = js[js.index('btn-ck-export'):]
    handler = handler[:handler.index('btn-ck-import')]
    assert "cookie_count" in handler
    assert "warning" in handler
