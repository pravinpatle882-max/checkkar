"""Phase 1b unit & integration tests: typosquatting guards, 2s parallel budget, feed safety, and reviewed feedback."""

from __future__ import annotations

import sqlite3
import sys
import time
from pathlib import Path
from unittest.mock import patch

import joblib
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import get_settings
from app.database import Base, get_db
from app.main import app
from app.models import User
from app.rate_limit import limiter
from app.services.auth_service import CSRF_COOKIE_NAME, hash_password
from app.services.model_loader import resolve_model_path
from app.services.threat_intel import ThreatIntelStore
from app.services.url_service import predict_url_with_bundle
from ml import retrain
from ml.feature_extractors import (
    extract_url_features_with_context,
    find_nearest_curated_brand,
    load_trusted_domains,
)

MODEL_PATH = resolve_model_path("phishing_url")


@pytest.fixture(scope="module")
def phishing_bundle():
    return joblib.load(MODEL_PATH)


def test_curated_brands_exclude_non_brand_entries():
    load_trusted_domains.cache_clear()
    find_nearest_curated_brand.cache_clear()
    _, by_len = load_trusted_domains()
    all_curated_domains = {reg for items in by_len.values() for reg, _ in items}
    all_curated_slds = {sld for items in by_len.values() for _, sld in items}

    assert "cloud.microsoft" not in all_curated_domains
    assert "alexa.com" not in all_curated_domains
    assert all(len(sld) >= 5 for sld in all_curated_slds)

    # Confirm removed non-brands (cloud.microsoft, alexa.com) never appear as targets
    dist_cloud, target_cloud = find_nearest_curated_brand("clovd.com", is_ip=False)
    assert dist_cloud == 5 and target_cloud is None
    _, target_c1oud = find_nearest_curated_brand("c1oud.com", is_ip=False)
    assert target_c1oud != "cloud.microsoft"
    dist_alexa, target_alexa = find_nearest_curated_brand("a1exa.com", is_ip=False)
    assert target_alexa != "alexa.com" and dist_alexa == 5

    # Labels < 5 chars must not trigger typosquatting
    dist_short, target_short = find_nearest_curated_brand("aple.com", is_ip=False)
    assert dist_short == 5 and target_short is None


@pytest.mark.parametrize(
    "url",
    [
        "https://paypal-case-resolution-88412.xyz/signin/verify.php",
        "https://apple-icloud-storage-payment-failed.work/billing/verify",
        "https://apple.com@icloud-unlock-session-882.top/auth",
    ],
)
def test_three_previous_spurious_lookalike_cases_never_claim_resembles(phishing_bundle, url):
    pred = predict_url_with_bundle(url, phishing_bundle, allow_external=False, allow_local_feed=False)
    resembles_signals = [s for s in pred["rule_signals"] if "resembles" in s.lower()]
    assert resembles_signals == [], f"Unexpected resembles signal on {url}: {resembles_signals}"
    assert pred["verdict"] == "Phishing"


@pytest.mark.parametrize(
    "url,expected_brand",
    [
        ("https://paypa1.com/signin/verify", "paypal.com"),
        ("https://g00gle.com/accounts/login", "google.com"),
        ("https://micros0ft.com/auth/oauth2", "microsoft.com"),
        ("https://amaz0n.com/ap/signin", "amazon.com"),
        ("https://app1e.com/icloud/unlock", "apple.com"),
        ("https://faceb00k.com/login/review", "facebook.com"),
        ("https://instagrarn.com/accounts/appeal", "instagram.com"),
        ("https://netf1ix.com/billing/update", "netflix.com"),
        ("https://wellsfarg0.com/auth/verify", "wellsfargo.com"),
        ("https://dropb0x.com/s/invoice/login", "dropbox.com"),
    ],
)
def test_ten_correct_typosquats_match_exact_brand(phishing_bundle, url, expected_brand):
    _, ctx = extract_url_features_with_context(url)
    assert ctx["nearest_top_domain"] == expected_brand
    pred = predict_url_with_bundle(url, phishing_bundle, allow_external=False, allow_local_feed=False)
    expected_msg = f"Domain closely resembles {expected_brand} (edit distance 1)"
    assert expected_msg in pred["rule_signals"], f"Got signals: {pred['rule_signals']}"
    assert pred["verdict"] == "Phishing"


def test_local_feed_never_blocks_shared_hosting_root_domains(tmp_path):
    feed = tmp_path / "feed.txt"
    feed.write_text(
        "\n".join(
            [
                "https://sites.google.com/view/evil-phishing-form",
                "https://evil-dedicated-phish-991.xyz/login.php",
            ]
        ),
        encoding="utf-8",
    )
    store = ThreatIntelStore()
    count = store.load_local_feed(feed)
    assert count == 2

    # Exact match on shared hosting hits, but different path on shared host does NOT block google.com
    hit1, _, _ = store.check_local_feed("https://sites.google.com/view/evil-phishing-form", "google.com")
    hit2, _, _ = store.check_local_feed("https://sites.google.com/view/university-syllabus", "google.com")
    assert hit1 is True
    assert hit2 is False

    # Dedicated phishing domain matches both exact and different path
    hit3, _, _ = store.check_local_feed("https://evil-dedicated-phish-991.xyz/other", "evil-dedicated-phish-991.xyz")
    assert hit3 is True


def test_parallel_external_lookups_respect_2s_budget(monkeypatch, phishing_bundle):
    monkeypatch.setenv("EXTERNAL_LOOKUPS", "on")
    get_settings.cache_clear()

    def slow_rdap(reg_domain, timeout_seconds=None):
        time.sleep(3.5)
        return 120, None, True

    def slow_crt(reg_domain, timeout_seconds=None):
        time.sleep(3.5)
        return 90, True

    with (
        patch("app.services.url_service.fetch_rdap_http", side_effect=slow_rdap),
        patch("app.services.url_service.fetch_crt_http", side_effect=slow_crt),
    ):
        t0 = time.perf_counter()
        pred = predict_url_with_bundle(
            "https://example-unknown-budget-test-9912.org/login",
            phishing_bundle,
            db=None,
            allow_external=True,
            allow_local_feed=False,
        )
        elapsed = time.perf_counter() - t0

    assert elapsed < 2.4, f"Parallel 2s budget exceeded: {elapsed:.2f}s"
    assert "RDAP" not in pred["data_sources"]
    assert "crt.sh" not in pred["data_sources"]

    monkeypatch.setenv("EXTERNAL_LOOKUPS", "off")
    get_settings.cache_clear()


def test_external_lookups_off_skips_network_fast(monkeypatch, phishing_bundle):
    monkeypatch.setenv("EXTERNAL_LOOKUPS", "off")
    get_settings.cache_clear()

    with patch("app.services.url_service.fetch_rdap_http", side_effect=AssertionError("Should not call RDAP")):
        t0 = time.perf_counter()
        pred = predict_url_with_bundle(
            "https://example-fast-offline-9912.org/home",
            phishing_bundle,
            db=None,
            allow_external=True,
            allow_local_feed=False,
        )
        elapsed = time.perf_counter() - t0

    assert elapsed < 0.5
    assert pred["domain_age_days"] is None
    assert "RDAP" not in pred["data_sources"]


def test_feedback_requires_admin_review_before_retrain(tmp_path, monkeypatch):
    db_file = tmp_path / "test_feedback.db"
    engine = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)
    Base.metadata.create_all(bind=engine)

    def override_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    limiter.reset()
    try:
        with TestingSession() as db:
            db.add(
                User(
                    username="sec_admin",
                    email="admin@example.com",
                    hashed_password=hash_password("AdminStr0ngPass!2026"),
                    role="admin",
                    email_verified=True,
                )
            )
            db.commit()

        with TestClient(app, base_url="https://testserver") as analyst_client, TestClient(
            app, base_url="https://testserver"
        ) as admin_client:
            reg = analyst_client.post(
                "/api/auth/register",
                json={"username": "analyst_u", "email": "analyst_u@example.com", "password": "UserStr0ngPass!2026"},
            )
            assert reg.status_code == 201
            analyst_headers = {"X-CSRF-Token": analyst_client.cookies.get(CSRF_COOKIE_NAME, "")}

            admin_login = admin_client.post(
                "/api/auth/login",
                json={"username_or_email": "sec_admin", "password": "AdminStr0ngPass!2026"},
            )
            assert admin_login.status_code == 200
            admin_headers = {"X-CSRF-Token": admin_client.cookies.get(CSRF_COOKIE_NAME, "")}

            scan_resp = analyst_client.post(
                "/api/url/scan",
                headers=analyst_headers,
                json={"url": "https://example-feedback-test.org/login"},
            )
            assert scan_resp.status_code == 200
            scan_id = scan_resp.json()["id"]

            fb_resp = analyst_client.post(
                "/api/feedback",
                headers=analyst_headers,
                json={"scan_id": scan_id, "user_says": "safe", "comment": "False positive"},
            )
            assert fb_resp.status_code == 201
            fb_id = fb_resp.json()["id"]
            assert fb_resp.json()["reviewed"] is False

            # Analyst must NOT be able to list or approve admin feedback
            assert analyst_client.get("/api/admin/feedback").status_code == 403
            assert (
                analyst_client.patch(
                    f"/api/admin/feedback/{fb_id}/review",
                    headers=analyst_headers,
                    json={"reviewed": True},
                ).status_code
                == 403
            )

            # Unreviewed feedback MUST NOT enter retrain.py training data
            monkeypatch.setattr(retrain, "DB_PATH", db_file)
            assert retrain._load_feedback_rows() == []

            # Admin lists and approves feedback
            list_resp = admin_client.get("/api/admin/feedback?reviewed=false")
            assert list_resp.status_code == 200
            assert len(list_resp.json()) == 1
            assert list_resp.json()[0]["id"] == fb_id

            rev_resp = admin_client.patch(
                f"/api/admin/feedback/{fb_id}/review",
                headers=admin_headers,
                json={"reviewed": True},
            )
            assert rev_resp.status_code == 200
            assert rev_resp.json()["reviewed"] is True
            assert rev_resp.json()["reviewed_by"] == "sec_admin"

            # Now reviewed feedback IS returned by retrain._load_feedback_rows()
            reviewed_rows = retrain._load_feedback_rows()
            assert reviewed_rows == [("https://example-feedback-test.org/login", "legitimate")]
    finally:
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()
