"""Shared fixtures. Each test gets a fresh cookie jar, clean rate-limit state, and a temp database."""
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


@pytest.fixture(scope="session", autouse=True)
def _configure_env(tmp_path_factory):
    certs = ROOT / "certs"
    os.environ.update({
        "DATABASE_PATH": str(tmp_path_factory.mktemp("db") / "test.db"),
        "JWT_PRIVATE_KEY_PATH": str(certs / "jwt_private.pem"),
        "JWT_PUBLIC_KEY_PATH": str(certs / "jwt_public.pem"),
        "TOTP_KEY_PATH": str(certs / "totp_enc.key"),
    })
    yield


@pytest.fixture(autouse=True)
def _isolate_rate_limits():
    from app.core.rate_limit import limiter
    limiter.reset_all()
    yield


@pytest.fixture
def client():
    from fastapi.testclient import TestClient
    from app.main import app

    # HTTPS base URL so Secure cookies are sent back, matching real TLS deployment.
    with TestClient(app, base_url="https://testserver") as c:
        yield c
