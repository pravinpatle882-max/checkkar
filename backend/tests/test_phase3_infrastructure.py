"""Phase 3 production infrastructure tests: Alembic, production guards, Redis/proxy rate limit, model registry, approval mode, observability."""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text
from starlette.requests import Request

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import Settings, get_settings
from app.database import Base, build_engine, get_db, run_alembic_migrations
from app.logging_config import SanitizingLogFilter, configure_logging, init_sentry
from app.main import app, create_app
from app.models import User
from app.rate_limit import build_limiter, get_client_ip, limiter
from app.services.auth_service import CSRF_COOKIE_NAME, hash_password
from app.services.email_service import SMTPEmailProvider, clear_dev_outbox, get_email_provider
from app.services.model_loader import ModelRegistry
from tests.db_helper import create_test_engine_and_session


def _valid_prod_kwargs() -> dict:
    return {
        "environment": "production",
        "jwt_secret_key": "ProdJwtSecretKey!2026_AtLeast32CharsLong",
        "csrf_secret_key": "ProdCsrfSecretKey!2026_AtLeast32CharsLong",
        "database_url": "postgresql://cybershield:strongpass@db.internal:5432/cybershield",
        "allowed_origins": "https://cybershield.vercel.app",
        "email_backend": "smtp",
        "smtp_host": "smtp.sendgrid.net",
        "smtp_user": "apikey",
        "smtp_password": "SG.prod-smtp-password-placeholder",
        "smtp_from": "alerts@cybershield.example.com",
    }


def test_alembic_initial_migration_creates_all_tables_and_normalizes_postgres_url(tmp_path, monkeypatch):
    db_file = tmp_path / "alembic_test.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    # Even when DATABASE_URL is set in the environment, an explicit target URL must be migrated cleanly
    monkeypatch.setenv("DATABASE_URL", "postgresql://unused:unused@127.0.0.1:5432/unused")
    run_alembic_migrations(db_url)
    monkeypatch.undo()

    eng = create_engine(db_url, connect_args={"check_same_thread": False})
    try:
        tables = set(inspect(eng).get_table_names())
        expected = {
            "alembic_version",
            "users",
            "refresh_tokens",
            "auth_tokens",
            "url_scan_logs",
            "login_analysis_logs",
            "network_analysis_logs",
            "correlated_incidents",
            "incident_reports",
            "domain_intel_cache",
            "scan_feedback",
        }
        assert expected.issubset(tables)
        with eng.connect() as conn:
            ver = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
        assert ver == "0001_initial_schema"
    finally:
        eng.dispose()

    s = Settings(database_url="postgres://user:pass@pg-host:5432/cybershield")
    assert s.effective_database_url == "postgresql://user:pass@pg-host:5432/cybershield"
    assert s.is_sqlite is False

    env_db = (os.getenv("DATABASE_URL") or "").strip()
    if env_db.startswith(("postgresql://", "postgres://")):
        pg_eng = build_engine(env_db)
        try:
            pg_tables = set(inspect(pg_eng).get_table_names())
            assert {"alembic_version", "users", "url_scan_logs", "scan_feedback"}.issubset(pg_tables)
            with pg_eng.connect() as conn:
                pg_ver = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
            assert pg_ver == "0001_initial_schema"
        finally:
            pg_eng.dispose()


def test_production_guards_fail_loudly_on_missing_or_default_config():
    cases = [
        {"jwt_secret_key": ""},
        {"jwt_secret_key": "replace-with-a-strong-random-jwt-secret-key"},
        {"csrf_secret_key": ""},
        {"csrf_secret_key": "replace-with-a-strong-random-csrf-secret-key"},
        {"database_url": "sqlite:///./cybershield.db"},
        {"allowed_origins": "http://localhost:5173,http://127.0.0.1:5173"},
        {"email_backend": "console", "smtp_host": "", "smtp_user": "", "smtp_password": ""},
        {"smtp_host": ""},
        {"smtp_from": "noreply@cybershield.local"},
    ]
    for override in cases:
        kwargs = _valid_prod_kwargs()
        kwargs.update(override)
        with pytest.raises(RuntimeError, match="Production startup aborted"):
            create_app(Settings(**kwargs))

    # Valid production config with /docs, /redoc, /openapi.json, /api/demo/* disabled
    with patch("app.main.init_db"):
        prod_app = create_app(Settings(**_valid_prod_kwargs()))
        with TestClient(prod_app, base_url="https://testserver") as client:
            for disabled in ("/docs", "/redoc", "/openapi.json"):
                assert client.get(disabled).status_code == 404
            assert client.post("/api/demo/seed").status_code == 404
            assert client.delete("/api/demo/reset").status_code == 404


def test_trusted_proxy_ip_extraction_and_redis_rate_limiter_config():
    def _req(peer_host: str, xff: str | None = None) -> Request:
        headers = [(b"x-forwarded-for", xff.encode("latin-1"))] if xff else []
        scope = {
            "type": "http",
            "method": "GET",
            "path": "/api/url/scan",
            "headers": headers,
            "client": (peer_host, 12345),
        }
        return Request(scope)

    untrusted_cfg = Settings(trusted_proxy_ips="10.0.0.0/8")
    # Untrusted peer cannot spoof X-Forwarded-For
    assert get_client_ip(_req("203.0.113.5", "198.51.100.77"), untrusted_cfg) == "203.0.113.5"

    # Trusted proxy CIDR picks right-most untrusted client IP cleanly
    trusted_cfg = Settings(trusted_proxy_ips="10.0.0.0/8,172.16.0.0/12")
    assert get_client_ip(_req("10.1.2.3", "198.51.100.42, 172.18.0.5"), trusted_cfg) == "198.51.100.42"

    redis_lim = build_limiter(Settings(redis_url="redis://redis:6379/0"))
    mem_lim = build_limiter(Settings(redis_url=""))
    assert "redis://redis:6379/0" in str(redis_lim._storage_uri)
    assert mem_lim._storage_uri is None or str(mem_lim._storage_uri).startswith("memory")


def test_versioned_model_registry_health_and_scan_outputs(tmp_path):
    bad_reg = ModelRegistry()
    bad_reg.load_all(Settings(model_version_phishing="99.9.9"))
    assert bad_reg.status_map()["phishing_url"] is False
    assert "phishing_url" in bad_reg.load_errors

    engine, TestingSession, _ = create_test_engine_and_session(tmp_path, "phase3_models.db")

    def override_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    limiter.reset()
    try:
        with TestClient(app, base_url="https://testserver") as client:
            health = client.get("/health")
            assert health.status_code == 200
            h = health.json()
            assert h["database_connected"] is True
            assert h["model_versions"] == {"phishing_url": "2.1.0", "suspicious_login": "1.0.0", "network_log": "1.0.0"}
            assert "secret" not in str(h).lower() and "password" not in str(h).lower()

            reg = client.post(
                "/api/auth/register",
                json={"username": "reg_ver_user", "email": "reg_ver@example.com", "password": "Str0ng!VerPass2026"},
            )
            assert reg.status_code == 201
            csrf = {"X-CSRF-Token": client.cookies.get(CSRF_COOKIE_NAME, "")}

            url_r = client.post("/api/url/scan", headers=csrf, json={"url": "https://docs.python.org/3/"})
            assert url_r.status_code == 200
            assert url_r.json()["model_version"] == "2.1.0"

            log_r = client.post(
                "/api/login/analyze",
                headers=csrf,
                json={
                    "hour_of_day": 14,
                    "failed_attempts_10m": 0,
                    "new_device": False,
                    "new_country": False,
                    "distance_from_usual_km": 2.0,
                    "login_frequency": 2.0,
                },
            )
            assert log_r.status_code == 200
            assert log_r.json()["model_version"] == "1.0.0"

            net_r = client.post(
                "/api/network/analyze",
                headers=csrf,
                files={
                    "file": (
                        "sample.csv",
                        b"timestamp,src_ip,dst_ip,dst_port,protocol,bytes,duration,flags\n2026-12-12T10:00:00Z,10.0.0.5,10.0.0.10,443,TCP,1200,0.2,ACK\n",
                        "text/csv",
                    )
                },
            )
            assert net_r.status_code == 200
            assert net_r.json()["model_version"] == "1.0.0"
    finally:
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()


def test_smtp_error_and_admin_approval_mode_invite_only_beta(tmp_path, monkeypatch):
    # Clear error when EMAIL_BACKEND=smtp is configured without SMTP settings
    monkeypatch.setenv("EMAIL_BACKEND", "smtp")
    monkeypatch.setenv("SMTP_HOST", "")
    get_settings.cache_clear()
    try:
        with pytest.raises(RuntimeError, match="SMTP_HOST"):
            get_email_provider()
        with pytest.raises(RuntimeError, match="SMTP_HOST"):
            SMTPEmailProvider().send("u@example.com", "Test", "Body")
    finally:
        monkeypatch.delenv("EMAIL_BACKEND", raising=False)
        monkeypatch.delenv("SMTP_HOST", raising=False)
        get_settings.cache_clear()

    # Invite-only beta workflow: ADMIN_APPROVAL_MODE=on creates inactive user until admin approves
    engine, TestingSession, _ = create_test_engine_and_session(tmp_path, "phase3_beta.db")

    with TestingSession() as db:
        db.add(
            User(
                username="beta_admin",
                email="beta_admin@example.com",
                hashed_password=hash_password("Adm1nBetaStr0ng!2026"),
                role="admin",
                is_active=True,
                email_verified=True,
            )
        )
        db.commit()

    def override_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    limiter.reset()
    clear_dev_outbox()
    monkeypatch.setenv("ADMIN_APPROVAL_MODE", "on")
    get_settings.cache_clear()

    try:
        with TestClient(app, base_url="https://testserver") as beta_user_client, TestClient(
            app, base_url="https://testserver"
        ) as admin_client:
            reg = beta_user_client.post(
                "/api/auth/register",
                json={
                    "username": "invitee_one",
                    "email": "invitee_one@example.com",
                    "password": "Inv1teeStr0ngPass!2026",
                },
            )
            assert reg.status_code == 201
            reg_data = reg.json()
            assert reg_data["user"]["is_active"] is False
            pending_id = reg_data["user"]["id"]

            # Login blocked until admin approves
            assert (
                beta_user_client.post(
                    "/api/auth/login",
                    json={"username_or_email": "invitee_one", "password": "Inv1teeStr0ngPass!2026"},
                ).status_code
                == 403
            )

            # Admin signs in, lists pending accounts, and approves invitee_one
            assert (
                admin_client.post(
                    "/api/auth/login",
                    json={"username_or_email": "beta_admin", "password": "Adm1nBetaStr0ng!2026"},
                ).status_code
                == 200
            )
            admin_csrf = {"X-CSRF-Token": admin_client.cookies.get(CSRF_COOKIE_NAME, "")}
            pending = admin_client.get("/api/admin/users/pending")
            assert pending.status_code == 200
            assert any(u["username"] == "invitee_one" for u in pending.json())

            approved = admin_client.patch(f"/api/admin/users/{pending_id}/approve", headers=admin_csrf)
            assert approved.status_code == 200
            assert approved.json()["user"]["is_active"] is True
            assert approved.json()["user"]["email_verified"] is True

            # Non-admin user cannot call admin user approval endpoints
            assert (
                beta_user_client.post(
                    "/api/auth/login",
                    json={"username_or_email": "invitee_one", "password": "Inv1teeStr0ngPass!2026"},
                ).status_code
                == 200
            )
            assert beta_user_client.get("/api/admin/users/pending").status_code == 403
    finally:
        monkeypatch.delenv("ADMIN_APPROVAL_MODE", raising=False)
        get_settings.cache_clear()
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()


def test_observability_stdout_logging_and_optional_sentry():
    configure_logging()
    root = logging.getLogger("cybershield")
    assert any(
        isinstance(h, logging.StreamHandler) and any(isinstance(f, SanitizingLogFilter) for f in h.filters)
        for h in root.handlers
    )
    assert init_sentry("") is False
    with patch("sentry_sdk.init") as mock_init:
        assert init_sentry("https://example@o1.ingest.sentry.io/1", environment="production") is True
        mock_init.assert_called_once()
        kwargs = mock_init.call_args.kwargs
        assert kwargs["send_default_pii"] is False
        assert kwargs["environment"] == "production"
