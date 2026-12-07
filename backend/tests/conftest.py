"""Shared test setup.

The original tests/test_api.py configures its own environment at import time and
shares ONE database between its tests. Nothing here changes that.

The `api` fixture below is opt-in (only the characterization tests ask for it).
It points the storage layer at a brand-new database file for the duration of one
test, then puts the previous database back, so no test can leak data into another.
"""
import os
import tempfile
from types import SimpleNamespace

import pytest

# Importing the app must never create a database file inside the repository.
# (test_api.py overrides these two values with its own, exactly as before.)
os.environ.setdefault("CB_DB", os.path.join(tempfile.mkdtemp(), "cloudbridge-tests.db"))
os.environ.setdefault("CB_API_KEY", "test-key")


@pytest.fixture
def api(tmp_path):
    """A TestClient wired to a fresh, isolated database, plus valid auth headers."""
    from fastapi.testclient import TestClient

    from app import db as store
    from app import main

    previous_path = store.DB_PATH
    store.reset(str(tmp_path / "characterization.db"))
    try:
        yield SimpleNamespace(
            client=TestClient(main.app),
            headers={"X-API-Key": main.API_KEY},  # read at runtime, never hard-coded
            store=store,
            main=main,
        )
    finally:
        if store._c is not None:  # close this test's connection (private attr: test-only use)
            store._c.close()
        store.reset(previous_path)
