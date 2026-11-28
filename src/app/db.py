"""Database plumbing.

Tests point ``settings.database_url`` at a temporary SQLite file; the Compose
stack points it at PostgreSQL 16. The same ORM models work for both.
"""
from __future__ import annotations

from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

from .config import settings

Base = declarative_base()
_engines: dict[str, object] = {}


def get_engine(url: str | None = None):
    url = url or settings.database_url
    if url not in _engines:
        kwargs = {"connect_args": {"check_same_thread": False}} if url.startswith("sqlite") else {}
        _engines[url] = create_engine(url, future=True, **kwargs)
    return _engines[url]


def SessionFactory(url: str | None = None):
    return sessionmaker(bind=get_engine(url), autoflush=False, expire_on_commit=False, future=True)


def get_db():
    session = SessionFactory()()
    try:
        yield session
    finally:
        session.close()


def init_db(url: str | None = None) -> None:
    Base.metadata.create_all(get_engine(url))
