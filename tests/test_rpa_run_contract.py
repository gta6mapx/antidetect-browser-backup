#!/usr/bin/env python3
"""Contract test for POST /api/rpa/run's payload shape.

Phase-4a dashboard fix: the RPA modal's Gen-1 Run form posted
``{recipe_id, profile}`` (via a two-argument ``api.rpaRun``), which the
server's ``RpaRunBody`` rejects — every form submission failed. The form
now posts the Phase 7 object shape. These tests pin that contract at the
endpoint level: the old shape must fail validation, the correct shape
must validate (and then reach the domain layer, surfacing as a 404 for
an unknown recipe — never a validation error), and the optional fields
must default the way the form relies on (data_path=None, headless=True).

The endpoint function is driven directly against a temp home, following
tests/test_profiles_tag_filter.py's harness pattern. No job is ever
started: the unknown-recipe path raises before ``RPAManager.run``.

Runnable with pytest: ``.venv/bin/python -m pytest tests/test_rpa_run_contract.py``
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import pytest
from fastapi import HTTPException
from pydantic import ValidationError


@pytest.fixture()
def rpa_run_ep(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))
    import importlib
    import src.paths as paths
    importlib.reload(paths)
    import src.gui.server as srv
    importlib.reload(srv)  # rebind module-level managers to the temp home
    app = srv.create_app()
    fn = None
    for r in app.routes:
        if getattr(r, "path", "") == "/api/rpa/run" and "POST" in (
                getattr(r, "methods", set()) or set()):
            fn = r.endpoint
            break
    assert fn is not None
    return fn


def _body_cls(fn):
    return fn.__annotations__["body"]


def test_gen1_shape_is_rejected(rpa_run_ep):
    """The old {recipe_id, profile} payload must not validate."""
    Body = _body_cls(rpa_run_ep)
    with pytest.raises(ValidationError):
        Body(recipe_id="some-recipe", profile="some-profile")


def test_correct_shape_reaches_domain_layer(rpa_run_ep):
    """The Phase 7 shape validates; an unknown recipe is a 404, not a 422."""
    Body = _body_cls(rpa_run_ep)
    body = Body(recipe_id="no-such-recipe", profile_name="no-such-profile",
                data_path=None, headless=False)
    with pytest.raises(HTTPException) as exc:
        rpa_run_ep(body)
    assert exc.value.status_code == 404


def test_optional_fields_default_like_the_form_expects(rpa_run_ep):
    """data_path defaults to None and headless to True (server default)."""
    Body = _body_cls(rpa_run_ep)
    body = Body(recipe_id="x", profile_name="y")
    assert body.data_path is None
    assert body.headless is True
