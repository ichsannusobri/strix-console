from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings, set_settings
from app.db import init_db, reset_engine
from app.deps import reset_runtime_singletons, set_secret_manager
from app.main import create_app
from app.security.crypto import SecretManager


@pytest.fixture()
def test_env(tmp_path: Path) -> Iterator[Settings]:
    reset_engine()
    reset_runtime_singletons()
    fixtures_src = Path(__file__).resolve().parents[1] / "fixtures" / "strix_runs"
    settings = Settings(
        host="127.0.0.1",
        port=8443,
        runner="mock",
        debug=False,
        data_dir=tmp_path / "data",
        runs_dir=tmp_path / "data" / "strix_runs",
        scope_file=tmp_path / "data" / "scope" / "active.json",
        proxy_log_dir=tmp_path / "data" / "logs",
        certs_dir=tmp_path / "data" / "certs",
        fixtures_dir=fixtures_src,
        cookie_secure=False,
    )
    set_settings(settings)
    set_secret_manager(SecretManager(fallback_dir=settings.data_dir, use_keyring=False))
    init_db()
    yield settings
    reset_engine()
    reset_runtime_singletons()


@pytest.fixture()
def client(test_env: Settings) -> Iterator[TestClient]:
    app = create_app()
    with TestClient(app, base_url="http://127.0.0.1") as c:
        yield c
