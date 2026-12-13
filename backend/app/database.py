"""PostgreSQL & SQLite compatible database engine, session management, and Alembic migration runner."""

from __future__ import annotations

from typing import Generator, Optional
from urllib.parse import urlparse

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import ArgumentError
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import BACKEND_DIR, Settings, get_settings
from app.logging_config import get_logger

logger = get_logger("database")


def build_engine(database_url: str) -> Engine:
    """Create a SQLAlchemy Engine tuned for SQLite (dev) or external SSL PostgreSQL (Neon/Supabase)."""
    normalized = (database_url or "").strip().replace("\r", "").replace("\n", "")
    if normalized.startswith("DATABASE_URL="):
        normalized = normalized[len("DATABASE_URL=") :].strip()
    if normalized.lower().startswith("psql "):
        normalized = normalized[5:].strip()
    normalized = normalized.strip("'\" ")
    if not normalized:
        raise ValueError("DATABASE_URL is empty. Configure a valid PostgreSQL or SQLite URI.")
    if normalized.startswith("postgres://"):
        normalized = "postgresql://" + normalized[len("postgres://") :]
    if normalized.startswith("postgresql://"):
        normalized = "postgresql+psycopg://" + normalized[len("postgresql://") :]

    try:
        make_url(normalized)
    except ArgumentError as exc:
        prefix = normalized.split("://", 1)[0][:24] if "://" in normalized else normalized[:16]
        raise ValueError(
            f"Invalid DATABASE_URL format (len={len(normalized)}, prefix='{prefix}', has_space={' ' in normalized}). "
            "Value must be a plain URI like postgresql://user:pass@host/db?sslmode=require"
        ) from exc

    if normalized.lower().startswith("sqlite"):
        return create_engine(
            normalized,
            connect_args={"check_same_thread": False},
            future=True,
        )

    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower()
    query_lower = (parsed.query or "").lower()
    pg_connect_args = {}
    if "sslmode=" not in query_lower and host not in ("", "localhost", "127.0.0.1", "postgres", "db"):
        pg_connect_args["sslmode"] = "require"

    return create_engine(
        normalized,
        connect_args=pg_connect_args,
        pool_pre_ping=True,
        pool_size=3,
        max_overflow=5,
        future=True,
    )


settings = get_settings()
engine = build_engine(settings.effective_database_url)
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


def check_database_health(target_engine: Optional[Engine] = None) -> bool:
    """Verify database connectivity using a lightweight SELECT 1 query."""
    eng = target_engine or engine
    try:
        with eng.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception as exc:
        logger.error("Database connectivity check failed: %s", exc)
        return False


def _ensure_stage2_columns(target_engine: Optional[Engine] = None) -> None:
    """Safely add additive columns on existing tables using dialect-portable DDL (SQLite & PostgreSQL)."""
    eng = target_engine or engine
    is_pg = eng.dialect.name == "postgresql"
    bool_false = "BOOLEAN NOT NULL DEFAULT FALSE" if is_pg else "BOOLEAN NOT NULL DEFAULT 0"
    dt_type = "TIMESTAMP WITH TIME ZONE" if is_pg else "DATETIME"
    float_zero = "DOUBLE PRECISION NOT NULL DEFAULT 0.0" if is_pg else "FLOAT NOT NULL DEFAULT 0.0"

    migrations = {
        "users": [
            ("email_verified", bool_false),
            ("failed_login_attempts", "INTEGER NOT NULL DEFAULT 0"),
            ("locked_until", dt_type),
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
            ("risk_score", float_zero),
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
            ("reviewed", bool_false),
            ("reviewed_by", "VARCHAR(64)"),
            ("reviewed_at", dt_type),
        ],
    }

    inspector = inspect(eng)
    existing_tables = set(inspector.get_table_names())
    with eng.begin() as conn:
        for table_name, columns in migrations.items():
            if table_name not in existing_tables:
                continue
            existing_cols = {col["name"] for col in inspector.get_columns(table_name)}
            for col_name, col_def in columns:
                if col_name not in existing_cols:
                    conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_def}"))


def run_alembic_migrations(database_url: Optional[str] = None, target_engine: Optional[Engine] = None) -> None:
    """Run pending Alembic migrations (`alembic upgrade head`) safely on SQLite or PostgreSQL."""
    from alembic import command
    from alembic.config import Config

    alembic_ini = BACKEND_DIR / "alembic.ini"
    cfg = Config(str(alembic_ini))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))

    url = (database_url or settings.effective_database_url).strip()
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://") :]
    cfg.attributes["database_url"] = url
    cfg.set_main_option("sqlalchemy.url", url.replace("%", "%%"))

    eng = target_engine or (engine if url == settings.effective_database_url else build_engine(url))
    inspector = inspect(eng)
    existing_tables = set(inspector.get_table_names())
    if "users" in existing_tables and "alembic_version" not in existing_tables:
        _ensure_stage2_columns(eng)
        command.stamp(cfg, "head")

    command.upgrade(cfg, "head")
    if eng is not engine and target_engine is None:
        eng.dispose()


def init_db(settings_override: Optional[Settings] = None) -> None:
    """Initialize schema: run Alembic migrations in production, create_all + column sync in development."""
    from app import models  # noqa: F401

    cfg = settings_override or get_settings()
    if cfg.is_production:
        run_alembic_migrations(cfg.effective_database_url)
        logger.info("Alembic migrations verified at head for production database.")
        return

    Base.metadata.create_all(bind=engine)
    _ensure_stage2_columns(engine)
