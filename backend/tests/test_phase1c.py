"""Phase 1c unit & integration tests: free-platform subdomains, verdict_display, live domain age, and health feed status."""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import patch

import joblib
import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import get_settings
from app.main import app
from app.services.model_loader import resolve_model_path
from app.services.threat_intel import ThreatIntelStore
from app.services.url_service import apply_hybrid_url_rules, predict_url_with_bundle
from ml.feature_extractors import extract_url_features_with_context

MODEL_PATH = resolve_model_path("phishing_url")


@pytest.fixture(scope="module")
def phishing_bundle():
    return joblib.load(MODEL_PATH)


@pytest.mark.parametrize(
    "url,expected_owner",
    [
        ("https://printer-care.pages.dev/help/article/advertising-disclosure", "printer-care.pages.dev"),
        ("https://ew-uniswap.vercel.app/swap", "ew-uniswap.vercel.app"),
        ("https://mercado-ofertas.github.io/mercado-livre/", "mercado-ofertas.github.io"),
        ("https://bank-ofkhartom.github.io/i6ibok/", "bank-ofkhartom.github.io"),
        ("https://asdfga.eu.cc/", "asdfga.eu.cc"),
    ],
)
def test_free_platform_subdomains_never_inherit_trusted_reduction(phishing_bundle, url, expected_owner):
    features, context = extract_url_features_with_context(url)
    assert context["registered_domain"] == expected_owner
    assert context["is_free_platform"] is True
    assert features["is_trusted_domain"] == 0.0

    pred = predict_url_with_bundle(url, phishing_bundle, allow_external=False, allow_local_feed=False)
    assert "Hosted on a free subdomain platform (content cannot be judged from the URL)" in pred["rule_signals"]
    assert not any("trusted domain" in sig.lower() for sig in pred["rule_signals"])
    assert pred["verdict"] != "Safe"
    assert pred["verdict_display"] != "Safe"


def test_free_platform_brand_or_keyword_increases_score_more(phishing_bundle):
    plain_pred = predict_url_with_bundle(
        "https://alice-notes.pages.dev/about",
        phishing_bundle,
        allow_external=False,
        allow_local_feed=False,
    )
    brand_kw_pred = predict_url_with_bundle(
        "https://paypal-alerts.pages.dev/login/verify",
        phishing_bundle,
        allow_external=False,
        allow_local_feed=False,
    )
    assert brand_kw_pred["risk_percentage"] > plain_pred["risk_percentage"]


def test_verdict_display_never_shows_safe_for_unverified_domains(phishing_bundle):
    # Trusted Tranco domain shows "Safe"
    trusted_pred = predict_url_with_bundle(
        "https://github.com/login",
        phishing_bundle,
        allow_external=False,
        allow_local_feed=False,
    )
    assert trusted_pred["verdict"] == "Safe"
    assert trusted_pred["verdict_display"] == "Safe"

    # Untrusted domain scoring < 30% keeps verdict="Safe" in JSON,
    # while verdict_display honestly reports "No threat detected (unverified)".
    features, context = extract_url_features_with_context("https://small-local-shop-test.example/")
    assert features["is_trusted_domain"] == 0.0
    fake_bundle = {
        "model": phishing_bundle["model"],
        "explainer_model": phishing_bundle["explainer_model"],
        "feature_names": phishing_bundle["feature_names"],
    }

    class _LowProbModel:
        def predict_proba(self, X):
            return [[0.95, 0.05]]

    fake_bundle["model"] = _LowProbModel()
    unverified_pred = predict_url_with_bundle(
        "https://small-local-shop-test.example/",
        fake_bundle,
        allow_external=False,
        allow_local_feed=False,
    )
    assert unverified_pred["verdict"] == "Safe"
    assert unverified_pred["verdict_display"] == "No threat detected (unverified)"


def test_live_rdap_domain_age_signals_affect_final_score(monkeypatch, phishing_bundle):
    monkeypatch.setenv("EXTERNAL_LOOKUPS", "on")
    get_settings.cache_clear()

    url = "https://brand-new-unknown-domain-99182.com/portal"
    with (
        patch("app.services.url_service.fetch_rdap_http", return_value=(12, None, True)),
        patch("app.services.url_service.fetch_crt_http", return_value=(None, False)),
    ):
        young_pred = predict_url_with_bundle(url, phishing_bundle, db=None, allow_external=True, allow_local_feed=False)

    assert young_pred["domain_age_days"] == 12
    assert "Domain registered less than 30 days ago (12d)" in young_pred["rule_signals"]
    assert "RDAP" in young_pred["data_sources"]

    # Compare mild (<180d) boost vs offline baseline
    features, context = extract_url_features_with_context(url)
    base_risk, _ = apply_hybrid_url_rules(18.0, features, context, domain_age_days=None)
    mild_risk, mild_sigs = apply_hybrid_url_rules(18.0, features, context, domain_age_days=90)
    strong_risk, strong_sigs = apply_hybrid_url_rules(18.0, features, context, domain_age_days=12)
    assert mild_risk > base_risk
    assert strong_risk > mild_risk
    assert any("less than 180 days" in s for s in mild_sigs)
    assert any("less than 30 days" in s for s in strong_sigs)

    monkeypatch.setenv("EXTERNAL_LOOKUPS", "off")
    get_settings.cache_clear()


def test_health_reports_empty_threat_feed_status(tmp_path):
    empty_feed = tmp_path / "empty_feed.txt"
    empty_feed.write_text("# empty placeholder\n", encoding="utf-8")
    store = ThreatIntelStore()
    store.load_local_feed(empty_feed)
    assert store.feed_available is False

    with TestClient(app) as client:
        resp = client.get("/health")
        assert resp.status_code == 200
        body = resp.json()
        assert "threat_feed_loaded" in body
        assert "threat_feed_count" in body
        assert body["threat_feed_loaded"] is False
        assert body["threat_feed_count"] == 0


MISSED_15_URLS = [
    "https://metamask-backups.hbizz.com/auth/verify.php",
    "https://att-bellsouth-verifier-sign-in-eb91ed.webflow.io/",
    "https://loud-breakfast-633565.framer.app/",
    "https://intellectual-expectations-212329.framer.app/",
    "https://ep-mkfci13gzfi7an-eucagjfqhzftgdds.z01.azurefd.net/",
    "https://ta3717.craftum.io/",
    "https://xaman-wallt-extension.square.site/",
    "https://serv1ci0sc0mpras.wasmer.app/",
    "https://vb7808.craftum.io/",
    "https://att-103161-109671.square.site/",
    "https://site-iz63hknxa.godaddysites.com/",
    "https://marketing-104815.weeblysite.com/",
    "https://davivienda-credito.wasmer.app/",
    "https://site-isakejlow.godaddysites.com/",
    "https://svpr0tecciones2026.wasmer.app/",
]


@pytest.mark.parametrize("url", MISSED_15_URLS)
def test_previous_15_missed_urls_never_show_safe(phishing_bundle, url):
    features, context = extract_url_features_with_context(url)
    pred = predict_url_with_bundle(url, phishing_bundle, allow_external=False, allow_local_feed=False)
    assert pred["verdict_display"] != "Safe", f"{url} still claimed Safe!"
    assert not any("trusted domain" in s.lower() for s in pred["rule_signals"])
    if context["is_free_platform"]:
        assert features["is_trusted_domain"] == 0.0
        assert "Hosted on a free subdomain platform (content cannot be judged from the URL)" in pred["rule_signals"]
        assert pred["verdict"] in ("Suspicious", "Phishing")


def test_tranco_only_tenant_subdomain_high_ml_never_gets_trusted_reduction(phishing_bundle):
    # Suppose an uncatalogued Tranco domain (say wordpress.org / cloudflare.com) has a tenant-style subdomain
    # and ML score >= 85%: it must cap at 69%, show Suspicious, and never show verdict_display "Safe".
    fake_bundle = {
        "model": phishing_bundle["model"],
        "explainer_model": phishing_bundle["explainer_model"],
        "feature_names": phishing_bundle["feature_names"],
    }

    class _HighProbModel:
        def predict_proba(self, X):
            return [[0.08, 0.92]]

    fake_bundle["model"] = _HighProbModel()
    url = "https://tenant-demo-9918.cloudflare.com/verify/login"
    features, context = extract_url_features_with_context(url)
    assert context["trust_tier"] == "tranco"
    assert context["has_tenant_subdomain"] is True
    assert features["is_trusted_domain"] == 1.0

    pred = predict_url_with_bundle(url, fake_bundle, allow_external=False, allow_local_feed=False)
    assert pred["risk_percentage"] == 69.0
    assert pred["verdict"] == "Suspicious"
    assert pred["verdict_display"] == "Suspicious"
    assert "Hosted on a shared platform; ML score is high" in pred["rule_signals"]

    # Institutional TLDs (.edu/.ac.in) and handwritten allowlist must STILL receive trusted reduction
    inst_pred = predict_url_with_bundle(
        "https://dept-portal-991.berkeley.edu/login",
        fake_bundle,
        allow_external=False,
        allow_local_feed=False,
    )
    assert inst_pred["verdict"] == "Safe"
    assert inst_pred["verdict_display"] == "Safe"
    assert inst_pred["risk_percentage"] <= 15.0
