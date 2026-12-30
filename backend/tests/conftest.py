import json
import os
import shutil
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="sg-test-"))
os.environ.update(
    SUPPLYGUARD_DATABASE_URL=os.environ.get(
        "SUPPLYGUARD_TEST_DATABASE_URL", "postgresql+psycopg://supplyguard@localhost:5432/supplyguard_test"
    ),
    SUPPLYGUARD_JWT_SECRET="test-only-secret-0123456789-0123456789",
    SUPPLYGUARD_WORKSPACE_ROOT=str(_TMP / "workspace"),
    SUPPLYGUARD_RUN_WORKER="false",
    SUPPLYGUARD_OFFLINE_SCANNERS="true",
    SUPPLYGUARD_COSIGN_PASSWORD="test-password",
    SUPPLYGUARD_COSIGN_KEY=str(_TMP / "cosign.key"),
)

import pytest  # noqa: E402
from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app import security  # noqa: E402
from app.db import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import User  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"
BACKEND = Path(__file__).resolve().parents[1]
SAMPLES = BACKEND.parent / "samples"
PASSWORD = "correct-horse-battery"


def fixture(name: str):
    return json.loads((FIXTURES / name).read_text())


def needs(*tools):
    """Integration tests are skipped, visibly, when a real binary is missing."""
    directory = os.environ.get("SUPPLYGUARD_TOOLS_DIR")
    missing = [t for t in tools if not shutil.which(t, path=directory)]
    return pytest.mark.skipif(bool(missing), reason=f"NOT RUN: {', '.join(missing)} not installed")


@pytest.fixture(scope="session", autouse=True)
def schema():
    with engine.begin() as connection:
        connection.execute(text("drop schema public cascade; create schema public"))
    config = Config(str(BACKEND / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND / "migrations"))
    command.upgrade(config, "head")
    yield
    shutil.rmtree(_TMP, ignore_errors=True)


@pytest.fixture(autouse=True)
def clean(schema):
    yield
    tables = ", ".join(t.name for t in Base.metadata.sorted_tables)
    with engine.begin() as connection:
        connection.execute(text(f"truncate {tables} restart identity cascade"))
    shutil.rmtree(_TMP / "workspace", ignore_errors=True)


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def db():
    with SessionLocal() as session:
        yield session


@pytest.fixture
def headers(db, client):
    """Authorization headers for one user per role, plus a second developer."""
    hashed = security.hash_password(PASSWORD)
    users = {
        "admin": "admin",
        "security": "security",
        "developer": "developer",
        "viewer": "viewer",
        "other": "developer",
    }
    db.add_all(User(username=name, role=role, password_hash=hashed) for name, role in users.items())
    db.commit()
    result = {}
    for name in users:
        response = client.post("/api/auth/login", json={"username": name, "password": PASSWORD})
        result[name] = {"Authorization": f"Bearer {response.json()['data']['token']}"}
    return result


@pytest.fixture
def project(client, headers):
    response = client.post(
        "/api/projects",
        headers=headers["security"],
        json={
            "key": "demo",
            "name": "Demo",
            "repository_url": "https://github.com/example/demo",
            "owner": "developer",
            "technologies": ["python"],
        },
    )
    assert response.status_code == 201, response.text
    return response.json()["data"]


@pytest.fixture
def workspace(project):
    return _TMP / "workspace" / project["key"]
