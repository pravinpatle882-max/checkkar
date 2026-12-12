"""Shared test database factory supporting both local SQLite and CI PostgreSQL."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Tuple

from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker

from app.database import Base, build_engine


def create_test_engine_and_session(tmp_path: Path, sqlite_name: str = "test.db") -> Tuple[Engine, sessionmaker, bool]:
    """Return `(engine, SessionLocal, is_postgres)`; cleans PostgreSQL rows while preserving Alembic schema."""
    env_db_url = (os.getenv("DATABASE_URL") or "").strip()
    if env_db_url.startswith(("postgresql://", "postgres://")):
        eng = build_engine(env_db_url)
        # Keep the schema built by `alembic upgrade head`; clear rows cleanly in child-to-parent order
        with eng.begin() as conn:
            for table in reversed(Base.metadata.sorted_tables):
                conn.execute(table.delete())
        session_cls = sessionmaker(autocommit=False, autoflush=False, bind=eng, future=True)
        return eng, session_cls, True

    db_file = tmp_path / sqlite_name
    eng = build_engine(f"sqlite:///{db_file.as_posix()}")
    Base.metadata.create_all(bind=eng)
    session_cls = sessionmaker(autocommit=False, autoflush=False, bind=eng, future=True)
    return eng, session_cls, False
