"""Coordinator integration glue tests (improvement plan merge)."""
import os

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.gui.server import create_app
    with TestClient(create_app()) as c:
        yield c



def test_txt_session_route_registered(client):
    routes = {r.path for r in client.app.routes}
    assert "/api/migrate/adspower/txt-session" in routes


def test_regenerate_flat_fields(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    from src.fingerprints.pinned import regenerate_fingerprint_fields
    persona = {"name": "p1", "os": "windows", "engine": "patchright",
               "proxy": {"host": "h", "port": 1},
               "timezone": "Europe/Berlin", "locale": "de-DE"}
    fields = regenerate_fingerprint_fields(persona)
    assert "fingerprint" not in fields
    assert fields["touch_points"] == 0
    assert fields["timezone"] == "Europe/Berlin"
    assert fields["locale"] == "de-DE"
    assert fields["user_agent"]


def test_allowlist_includes_humanize_flags():
    from src.gui.server import _allowlist_persona
    out = _allowlist_persona({"name": "x", "humanize": True,
                              "validator_override": False,
                              "secret_new_field": "nope"})
    assert out["humanize"] is True
    assert out["validator_override"] is False
    assert "secret_new_field" not in out
