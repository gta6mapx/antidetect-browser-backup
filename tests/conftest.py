"""Suite-wide hermeticity guard.

Before this file, hermeticity was per-test opt-in: a test that
reloaded the GUI server without setting ANTIDETECT_HOME rebound the
module-level managers to the operator's REAL data home (and one test
created/deleted a profile in the live DB). Two layers now:

1. At conftest import (before any test module imports src), point
   ANTIDETECT_HOME at a throwaway temp dir unless the caller set it
   explicitly — so module-level managers never bind to the real home.
2. An autouse fixture gives every test its own ANTIDETECT_HOME under
   tmp_path. Tests with their own home fixture/monkeypatch override
   it (their setenv runs after this fixture).
"""

import os
import tempfile

if not os.environ.get("ANTIDETECT_HOME"):
    os.environ["ANTIDETECT_HOME"] = tempfile.mkdtemp(
        prefix="antidetect-test-home-")

import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _isolated_antidetect_home(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path / "antidetect-home"))
    yield
