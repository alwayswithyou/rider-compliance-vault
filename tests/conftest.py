"""Shared fixtures: isolated SQLite DB, temp KMS key ring, test JWTs."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.auth import encode_jwt
from app.config import settings
from app.db import Base, get_db


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "database_url", f"sqlite:///{((tmp_path / 'test.db')).as_posix()}")
    monkeypatch.setattr(settings, "kms_key_file", (tmp_path / "keys.json").as_posix())
    monkeypatch.setattr(settings, "jwt_secret", "test-secret")
    monkeypatch.setattr(settings, "vault_addr", "")
    monkeypatch.setattr(settings, "anomaly_view_threshold", 20)
    engine = create_engine(settings.database_url, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()
    yield session, tmp_path
    session.close()


@pytest.fixture
def client(env):
    from app.main import app

    db, _ = env
    app.dependency_overrides[get_db] = lambda: db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def make_token(role: str = "admin", sub: str = "tester", city=None, station_id=None) -> str:
    return encode_jwt({"sub": sub, "role": role, "city": city, "station_id": station_id},
                      secret="test-secret")


def auth(role: str = "admin", sub: str = "tester", city=None, station_id=None) -> dict:
    return {"Authorization": f"Bearer {make_token(role, sub, city, station_id)}"}
