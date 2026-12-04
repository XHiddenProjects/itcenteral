import os
import sys
import tempfile
from pathlib import Path

_tmp = tempfile.mkdtemp(prefix="itcenteral-test-")
os.environ["ITCENTERAL_DATA"] = _tmp
os.environ["ITCENTERAL_SETUP_TOKEN"] = "test-setup-token"
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


@pytest.fixture(scope="session")
def client():
    from app.main import app
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="session")
def admin(client):
    r = client.post("/api/setup", json={"token": "test-setup-token", "username": "admin", "password": "correct horse battery"})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


def make_user(client, admin, name, role):
    r = client.post("/api/users", headers=admin, json={"username": name, "password": "another long password", "role": role})
    assert r.status_code == 200, r.text
    lr = client.post("/api/auth/login", json={"username": name, "password": "another long password"})
    assert "token" in lr.json(), lr.text
    t = lr.json()["token"]
    return {"Authorization": "Bearer " + t}


@pytest.fixture(scope="session")
def viewer(client, admin):
    return make_user(client, admin, "vera", "viewer")


@pytest.fixture(scope="session")
def tech(client, admin):
    return make_user(client, admin, "tom", "technician")
