"""SQLite database engine, session management, and lightweight column migration."""

from typing import Generator

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings

settings = get_settings()

connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine = create_engine(settings.database_url, connect_args=connect_args, future=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)


class Base(DeclarativeBase):
    """Base declarative class for SQLAlchemy ORM models."""


def get_db() -> Generator[Session, None, None]:
    """Yield a database session per request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _ensure_stage2_columns() -> None:
    """Safely add Stage 2 linking/severity columns to existing Stage 1 SQLite tables."""
    migrations = {
        "users": [
            ("email_verified", "BOOLEAN NOT NULL DEFAULT 0"),
            ("failed_login_attempts", "INTEGER NOT NULL DEFAULT 0"),
            ("locked_until", "DATETIME"),
        ],
        "url_scan_logs": [
            ("owner_user_id", "INTEGER"),
            ("user_id", "VARCHAR(128)"),
            ("source_ip", "VARCHAR(64)"),
            ("severity", "VARCHAR(16) NOT NULL DEFAULT 'low'"),
        ],
        "login_analysis_logs": [
            ("owner_user_id", "INTEGER"),
            ("user_id", "VARCHAR(128)"),
            ("source_ip", "VARCHAR(64)"),
            ("severity", "VARCHAR(16) NOT NULL DEFAULT 'low'"),
        ],
        "network_analysis_logs": [
            ("owner_user_id", "INTEGER"),
            ("user_id", "VARCHAR(128)"),
            ("source_ip", "VARCHAR(64)"),
            ("risk_score", "FLOAT NOT NULL DEFAULT 0.0"),
            ("severity", "VARCHAR(16) NOT NULL DEFAULT 'low'"),
            ("flagged_source_ips_json", "TEXT NOT NULL DEFAULT '[]'"),
        ],
        "correlated_incidents": [
            ("owner_user_id", "INTEGER"),
        ],
        "incident_reports": [
            ("owner_user_id", "INTEGER"),
        ],
        "scan_feedback": [
            ("owner_user_id", "INTEGER"),
            ("reviewed", "BOOLEAN NOT NULL DEFAULT 0"),
            ("reviewed_by", "VARCHAR(64)"),
            ("reviewed_at", "DATETIME"),
        ],
    }

    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())
    with engine.begin() as conn:
        for table_name, columns in migrations.items():
            if table_name not in existing_tables:
                continue
            existing_cols = {col["name"] for col in inspector.get_columns(table_name)}
            for col_name, col_def in columns:
                if col_name not in existing_cols:
                    conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_def}"))


def init_db() -> None:
    """Create database tables and apply Stage 2 additive columns if needed."""
    from app import models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    _ensure_stage2_columns()
