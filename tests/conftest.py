import os

import httpx
import pytest

BASE = os.environ.get("SOC_API_URL", "http://localhost:4000")
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "admin@example.com")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")


def pytest_collection_modifyitems(config, items):
    try:
        httpx.get(f"{BASE}/health", timeout=2)
    except httpx.HTTPError:
        skip = pytest.mark.skip(reason=f"e2e tests need a running API at {BASE} (see tests/README.md)")
        for item in items:
            if "e2e" in item.nodeid:
                item.add_marker(skip)


@pytest.fixture(scope="session")
def api():
    with httpx.Client(base_url=f"{BASE}/api/v1", timeout=30) as client:
        yield client


@pytest.fixture(scope="session")
def admin(api):
    r = api.post("/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD})
    assert r.status_code == 200, r.text
    return r.json()


@pytest.fixture(scope="session")
def auth(admin):
    return {"authorization": f"Bearer {admin['accessToken']}"}
