"""Test bootstrap.

The environment is set before `app` is imported, because the engine is built at import time.
"""

import os
import pathlib
import tempfile

import pytest

_TMP = pathlib.Path(tempfile.mkdtemp(prefix="store-tests-"))
os.environ["DATABASE_URL"] = f"sqlite:///{_TMP / 'test.db'}"
os.environ["ADMIN_TOKEN"] = "test-admin-token"
os.environ["SEED_DEMO"] = "0"
os.environ["PAYMENT_MAX_CENTS"] = "500000"

from fastapi.testclient import TestClient  # noqa: E402

from app.db import Base, engine  # noqa: E402
from app.main import app  # noqa: E402

ADMIN_HEADERS = {"X-Admin-Token": "test-admin-token"}


@pytest.fixture(autouse=True)
def clean_db():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def product(client):
    response = client.post(
        "/admin/products",
        json={"sku": "TEA-01", "name": "Black tea, 100g", "price_cents": 250, "stock": 10},
        headers=ADMIN_HEADERS,
    )
    assert response.status_code == 201, response.text
    return response.json()
