"""CheckKar public-beta tests: account/data deletion, 90-day retention cleanup, admin bootstrap & approval, branding."""

from __future__ import annotations

import sys
from datetime import timedelta
from pathlib import Path

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import Settings, get_settings
from app.main import app
from app.models import (
    CorrelatedIncident,
    IncidentReport,
    LoginAnalysisLog,
    NetworkAnalysisLog,
    RefreshToken,
    ScanFeedback,
    UrlScanLog,
    User,
    utc_now,
)
from app.rate_limit import limiter
from app.services.auth_service import CSRF_COOKIE_NAME, bootstrap_initial_admin, hash_password
from app.services.report_service import build_report_pdf
from app.services.retention_service import purge_old_scan_history
from tests.db_helper import create_test_engine_and_session
from app.database import get_db


def test_delete_account_and_all_owned_data(tmp_path):
    engine, TestingSession, _ = create_test_engine_and_session(tmp_path, "checkkar_delete.db")

    def override_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    limiter.reset()
    try:
        with TestClient(app, base_url="https://testserver") as client_a, TestClient(
            app, base_url="https://testserver"
        ) as client_b:
            ra = client_a.post(
                "/api/auth/register",
                json={"username": "del_user_a", "email": "dela@example.com", "password": "Str0ng!DeletePassA"},
            )
            rb = client_b.post(
                "/api/auth/register",
                json={"username": "keep_user_b", "email": "keepb@example.com", "password": "Str0ng!KeepPassB"},
            )
            assert ra.status_code == 201 and rb.status_code == 201
            uid_a = ra.json()["user"]["id"]
            uid_b = rb.json()["user"]["id"]

            csrf_a = {"X-CSRF-Token": client_a.cookies.get(CSRF_COOKIE_NAME, "")}
            csrf_b = {"X-CSRF-Token": client_b.cookies.get(CSRF_COOKIE_NAME, "")}

            # User A creates URL scan, feedback, login log, network log, incident, report
            u_a = client_a.post("/api/url/scan", headers=csrf_a, json={"url": "https://example.org/a", "user_id": "ua", "source_ip": "10.1.1.1"})
            assert u_a.status_code == 200
            fb_a = client_a.post("/api/feedback", headers=csrf_a, json={"scan_id": u_a.json()["id"], "user_says": "safe"})
            assert fb_a.status_code == 201
            l_a = client_a.post(
                "/api/login/analyze",
                headers=csrf_a,
                json={"hour_of_day": 3, "failed_attempts_10m": 7, "new_device": True, "new_country": True, "distance_from_usual_km": 4000, "login_frequency": 12, "user_id": "ua", "source_ip": "10.1.1.1"},
            )
            assert l_a.status_code == 200
            n_a = client_a.post(
                "/api/network/analyze",
                headers=csrf_a,
                files={"file": ("a.csv", b"timestamp,src_ip,dst_ip,dst_port,protocol,bytes,duration,flags\n2026-12-12T10:00:00Z,10.1.1.1,10.0.0.2,22,TCP,500,0.1,SYN\n", "text/csv")},
            )
            assert n_a.status_code == 200
            corr_a = client_a.post("/api/incidents/correlate", headers=csrf_a)
            assert corr_a.status_code == 200
            inc_a_id = client_a.get("/api/incidents").json()[0]["id"]
            rep_a = client_a.post("/api/reports/generate", headers=csrf_a, json={"incident_id": inc_a_id})
            assert rep_a.status_code == 201
            rep_a_id = rep_a.json()["id"]

            # Verify CheckKar PDF header branding before deletion
            pdf_res = client_a.get(f"/api/reports/{rep_a_id}/pdf")
            assert pdf_res.status_code == 200
            assert f"checkkar_report_{rep_a_id}.pdf" in pdf_res.headers.get("content-disposition", "")

            # User B creates one scan so we confirm User B data survives intact
            assert client_b.post("/api/url/scan", headers=csrf_b, json={"url": "https://example.org/b"}).status_code == 200

            # CSRF protection also enforced on DELETE /api/auth/me
            assert client_a.delete("/api/auth/me").status_code == 403

            # Delete User A and all data
            del_res = client_a.delete("/api/auth/me", headers=csrf_a)
            assert del_res.status_code == 200
            body = del_res.json()
            assert body["status"] == "deleted"
            assert body["user_id"] == uid_a
            assert body["deleted"]["url_scans"] == 1
            assert body["deleted"]["login_analyses"] == 1
            assert body["deleted"]["network_analyses"] == 1
            assert body["deleted"]["incidents"] >= 1
            assert body["deleted"]["reports"] == 1
            assert body["deleted"]["feedback"] == 1

            # Session is invalidated immediately
            assert client_a.get("/api/auth/me").status_code == 401

        with TestingSession() as db:
            assert db.query(User).filter(User.id == uid_a).first() is None
            assert db.query(UrlScanLog).filter(UrlScanLog.owner_user_id == uid_a).count() == 0
            assert db.query(LoginAnalysisLog).filter(LoginAnalysisLog.owner_user_id == uid_a).count() == 0
            assert db.query(NetworkAnalysisLog).filter(NetworkAnalysisLog.owner_user_id == uid_a).count() == 0
            assert db.query(CorrelatedIncident).filter(CorrelatedIncident.owner_user_id == uid_a).count() == 0
            assert db.query(IncidentReport).filter(IncidentReport.owner_user_id == uid_a).count() == 0
            assert db.query(ScanFeedback).filter(ScanFeedback.owner_user_id == uid_a).count() == 0
            assert db.query(RefreshToken).filter(RefreshToken.user_id == uid_a).count() == 0
            # User B untouched
            assert db.query(User).filter(User.id == uid_b).first() is not None
            assert db.query(UrlScanLog).filter(UrlScanLog.owner_user_id == uid_b).count() == 1
    finally:
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()


def test_90_day_retention_cleanup_function_and_admin_endpoint(tmp_path):
    engine, TestingSession, _ = create_test_engine_and_session(tmp_path, "checkkar_retention.db")

    def override_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    limiter.reset()
    try:
        old_ts = utc_now() - timedelta(days=95)
        recent_ts = utc_now() - timedelta(days=5)

        with TestingSession() as db:
            admin = User(
                username="ret_admin",
                email="ret_admin@example.com",
                hashed_password=hash_password("Adm1nRetent!on2026"),
                role="admin",
                is_active=True,
                email_verified=True,
            )
            analyst = User(
                username="ret_user",
                email="ret_user@example.com",
                hashed_password=hash_password("UserRetent!on2026"),
                role="analyst",
                is_active=True,
                email_verified=True,
            )
            db.add_all([admin, analyst])
            db.commit()
            db.refresh(analyst)

            old_scan = UrlScanLog(
                owner_user_id=analyst.id,
                url="https://old-phish.example/login",
                label="phishing",
                risk_percentage=90.0,
                severity="critical",
                top_contributions_json="[]",
                created_at=old_ts,
            )
            fresh_scan = UrlScanLog(
                owner_user_id=analyst.id,
                url="https://recent-safe.example/",
                label="legitimate",
                risk_percentage=5.0,
                severity="low",
                top_contributions_json="[]",
                created_at=recent_ts,
            )
            old_login = LoginAnalysisLog(
                owner_user_id=analyst.id,
                hour_of_day=2,
                failed_attempts_10m=6,
                new_device=True,
                new_country=True,
                distance_from_usual_km=5000.0,
                login_frequency=10.0,
                risk_score=80.0,
                anomaly_flag=True,
                severity="high",
                reasons_json="[]",
                created_at=old_ts,
            )
            old_net = NetworkAnalysisLog(
                owner_user_id=analyst.id,
                filename="old.csv",
                total_rows=10,
                malicious_rows=2,
                risk_score=70.0,
                severity="high",
                summary_json="{}",
                created_at=old_ts,
            )
            db.add_all([old_scan, fresh_scan, old_login, old_net])
            db.commit()
            db.refresh(old_scan)
            db.add(
                ScanFeedback(
                    owner_user_id=analyst.id,
                    scan_id=old_scan.id,
                    user_says="phishing",
                    reviewed=False,
                    created_at=old_ts,
                )
            )
            db.commit()

        with TestClient(app, base_url="https://testserver") as admin_client, TestClient(
            app, base_url="https://testserver"
        ) as user_client:
            assert (
                user_client.post(
                    "/api/auth/login",
                    json={"username_or_email": "ret_user", "password": "UserRetent!on2026"},
                ).status_code
                == 200
            )
            u_csrf = {"X-CSRF-Token": user_client.cookies.get(CSRF_COOKIE_NAME, "")}
            assert user_client.post("/api/admin/users/cleanup-retention", headers=u_csrf).status_code == 403

            assert (
                admin_client.post(
                    "/api/auth/login",
                    json={"username_or_email": "ret_admin", "password": "Adm1nRetent!on2026"},
                ).status_code
                == 200
            )
            a_csrf = {"X-CSRF-Token": admin_client.cookies.get(CSRF_COOKIE_NAME, "")}
            res = admin_client.post("/api/admin/users/cleanup-retention", headers=a_csrf)
            assert res.status_code == 200
            data = res.json()
            assert data["retention_days"] == 90
            assert data["deleted"]["url_scans"] == 1
            assert data["deleted"]["login_analyses"] == 1
            assert data["deleted"]["network_analyses"] == 1
            assert data["deleted"]["feedback"] == 1

        with TestingSession() as db:
            remaining = db.query(UrlScanLog).all()
            assert len(remaining) == 1
            assert remaining[0].url == "https://recent-safe.example/"
            # Direct helper idempotency check
            res2 = purge_old_scan_history(db, retention_days=90)
            assert res2["deleted"]["url_scans"] == 0
    finally:
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()


def test_admin_bootstrap_runs_once_then_ignored(tmp_path):
    engine, TestingSession, _ = create_test_engine_and_session(tmp_path, "checkkar_bootstrap.db")
    try:
        cfg = Settings(
            admin_bootstrap_email="founder@checkkar.in",
            admin_bootstrap_password="F0underStrongAdminPass!2026",
        )
        with TestingSession() as db:
            assert bootstrap_initial_admin(cfg, db_session=db) is True
            admin = db.query(User).filter(User.email == "founder@checkkar.in").first()
            assert admin is not None
            assert admin.role == "admin"
            assert admin.is_active is True
            assert admin.email_verified is True

            # Subsequent startup with different bootstrap env MUST be ignored because an admin already exists
            cfg2 = Settings(
                admin_bootstrap_email="second@checkkar.in",
                admin_bootstrap_password="Sec0ndStrongAdminPass!2026",
            )
            assert bootstrap_initial_admin(cfg2, db_session=db) is False
            assert db.query(User).filter(User.email == "second@checkkar.in").first() is None
    finally:
        engine.dispose()


def test_neon_psql_snippet_database_url_normalization():
    from app.database import build_engine
    import pytest

    cfg2 = Settings(database_url="psql 'postgres://user:pass@ep-cool-123.us-east-2.aws.neon.tech/neondb?sslmode=require'\n")
    assert cfg2.effective_database_url == "postgresql://user:pass@ep-cool-123.us-east-2.aws.neon.tech/neondb?sslmode=require"
    eng = build_engine("DATABASE_URL=\"postgresql://user:pass@ep-cool-123.us-east-2.aws.neon.tech/neondb?sslmode=require&channel_binding=require\"")
    assert eng.dialect.driver == "psycopg"
    eng.dispose()
    with pytest.raises(ValueError, match="Invalid DATABASE_URL format"):
        build_engine("not-a-valid-db-url")
