"""Static Phishing URL detection with hybrid ML, bounded parallel external intel, and local explainability."""

from __future__ import annotations

import concurrent.futures
import json
import logging
import re
from datetime import datetime
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import SessionLocal
from app.logging_config import get_logger
from app.models import UrlScanLog, utc_now
from app.schemas import FeatureContribution, UrlScanResponse
from app.services.cert_transparency import fetch_crt_http, get_cached_crt, save_crt_cache
from app.services.domain_age import fetch_rdap_http, get_cached_rdap, save_rdap_cache
from app.services.model_loader import registry
from app.services.threat_intel import check_google_safe_browsing, check_threat_intelligence
from ml.feature_extractors import (
    PROTECTED_BRANDS,
    SUSPICIOUS_KEYWORDS,
    URL_FEATURE_LABELS,
    URL_FEATURE_NAMES,
    _is_ip_hostname,
    extract_url_features_with_context,
)

logger = get_logger("url")

# Shared daemon thread pool so request paths NEVER block past the 2-second overall budget.
_EXTERNAL_POOL = concurrent.futures.ThreadPoolExecutor(
    max_workers=32,
    thread_name_prefix="intel-lookup",
)


def risk_to_severity(score: float, is_threat: bool = True) -> str:
    """Map a 0-100 risk score to a normalized severity tier."""
    if not is_threat and score < 35.0:
        return "low"
    if score >= 80.0:
        return "critical"
    if score >= 55.0:
        return "high"
    if score >= 30.0:
        return "medium"
    return "low"


def risk_to_verdict(score: float) -> str:
    """Map 0-100 risk score to 3-tier verdict: Safe (<30%), Suspicious (30-70%), Phishing (>70%)."""
    if score < 30.0:
        return "Safe"
    if score <= 70.0:
        return "Suspicious"
    return "Phishing"


def _domain_has_brand_or_keyword(hostname: str) -> bool:
    """Check whether domain contains a protected brand or phishing keyword."""
    host = hostname.lower()
    if any(kw in host for kw in SUSPICIOUS_KEYWORDS):
        return True
    for brand in PROTECTED_BRANDS:
        if len(brand) <= 4:
            if re.search(rf"(?<![a-z0-9]){re.escape(brand)}(?![a-z0-9])", host):
                return True
        elif brand in host:
            return True
    return False


def apply_hybrid_url_rules(
    ml_probability_pct: float,
    features: Dict[str, float],
    context: Dict[str, object],
    threat_intel_hits: Optional[Dict[str, object]] = None,
    domain_age_days: Optional[int] = None,
    earliest_cert_days: Optional[int] = None,
) -> Tuple[float, List[str]]:
    """Adjust raw ML probability using domain, hyphen, Threat Intel, RDAP age, and corroboration rules."""
    risk = float(ml_probability_pct)
    signals: List[str] = []

    hostname = str(context.get("hostname") or "")
    reg_domain = str(context.get("registered_domain") or "")
    reg_sld = str(context.get("registered_sld") or "")
    nearest_top = context.get("nearest_top_domain")
    matched_brand = context.get("matched_brand")
    trust_source = context.get("trust_source")

    # Typosquatting requires registered-domain label length >= 5 and edit distance <= 1 (after leet normalization)
    is_typosquat = (
        features["min_edit_distance_top_domain"] == 1.0
        and features["is_trusted_domain"] == 0.0
        and nearest_top is not None
        and len(reg_sld) >= 5
    )
    has_brand_abuse = features["brand_in_subdomain_or_path"] == 1.0
    has_ip = features["has_ip_address"] == 1.0
    has_at = features["has_at_symbol"] == 1.0
    is_punycode = features["is_punycode"] == 1.0
    is_shortener = features["is_url_shortener"] == 1.0
    is_multi_hyphen = (
        reg_domain.count("-") >= 3
        and features["is_trusted_domain"] == 0.0
        and _domain_has_brand_or_keyword(hostname)
    )
    is_lookalike = is_typosquat or has_brand_abuse or has_ip or has_at or is_punycode

    is_free_platform = bool(context.get("is_free_platform"))
    platform_has_brand_or_kw = bool(context.get("platform_has_brand_or_keyword"))
    trust_tier = str(context.get("trust_tier") or "none")
    has_tenant_subdomain = bool(context.get("has_tenant_subdomain"))

    # Tranco-only domains with tenant-style subdomains & ML >= 85% must NOT get trusted reduction
    is_tranco_tenant_override = (
        features["is_trusted_domain"] == 1.0
        and trust_tier == "tranco"
        and has_tenant_subdomain
        and ml_probability_pct >= 85.0
        and not is_shortener
    )
    allow_trusted_reduction = (
        features["is_trusted_domain"] == 1.0
        and not is_lookalike
        and not is_shortener
        and not is_free_platform
        and not is_tranco_tenant_override
    )

    # (a) Strong reduction ONLY for verified Tranco top-100k / allowlist / .gov.in / .ac.in / .edu domains
    if allow_trusted_reduction:
        risk = min(15.0, risk * 0.25)
        signals.append(str(trust_source or f"Trusted domain: {reg_domain}"))

    if is_tranco_tenant_override:
        risk = 69.0
        signals.append("Hosted on a shared platform; ML score is high")

    # (b) Strong increases for typosquatting, brand abuse, evasion, free platforms, and multi-hyphenated domains
    corroborating_rule_fired = False
    hard_deception_rule_fired = False

    if is_free_platform:
        signals.append("Hosted on a free subdomain platform (content cannot be judged from the URL)")
        if platform_has_brand_or_kw or is_typosquat or has_brand_abuse or has_at or is_punycode:
            risk = max(risk + 30.0, 56.0)
            corroborating_rule_fired = True
        elif ml_probability_pct >= 85.0:
            risk = max(risk, 69.0)

    if is_typosquat:
        risk = max(risk + 44.0, 78.0)
        signals.append(f"Domain closely resembles {nearest_top} (edit distance 1)")
        corroborating_rule_fired = True
        hard_deception_rule_fired = True

    if has_brand_abuse:
        risk = max(risk + 40.0, 76.0)
        signals.append(f"Brand keyword '{matched_brand}' in subdomain/path of unrelated domain")
        corroborating_rule_fired = True
        hard_deception_rule_fired = True

    if has_ip:
        risk = max(risk + 35.0, 75.0)
        signals.append("Uses raw IP address instead of domain name")
        corroborating_rule_fired = True
        hard_deception_rule_fired = True

    if has_at:
        risk = max(risk + 35.0, 74.0)
        signals.append("Contains '@' userinfo obfuscation symbol")
        corroborating_rule_fired = True
        hard_deception_rule_fired = True

    if is_punycode:
        risk = max(risk + 32.0, 72.0)
        signals.append("Punycode (xn--) internationalized domain detected")
        corroborating_rule_fired = True
        hard_deception_rule_fired = True

    if is_shortener:
        if features["path_length"] > 8 or features["digit_count"] >= 3 or features["suspicious_keyword_count"] >= 1:
            risk = max(risk + 32.0, 62.0)
            signals.append("URL shortener masking destination path")
        else:
            risk = max(risk + 18.0, 48.0)
            signals.append("Known URL shortener")
        corroborating_rule_fired = True

    if is_multi_hyphen:
        risk = max(risk + 25.0, 74.0)
        signals.append("Multi-hyphenated domain (3+ hyphens) with brand/phishing keyword")
        corroborating_rule_fired = True

    if (
        features["tld_risk"] >= 1.0
        and features["suspicious_keyword_count"] >= 1.0
        and features["is_trusted_domain"] == 0.0
    ):
        risk = max(risk + 18.0, 71.0)
        signals.append("High-risk TLD combined with phishing keywords")
        corroborating_rule_fired = True

    # (c) Domain Age (RDAP) & Certificate Transparency signals
    if domain_age_days is not None and features["is_trusted_domain"] == 0.0:
        if domain_age_days < 30:
            risk = max(risk + 35.0, 76.0)
            signals.append(f"Domain registered less than 30 days ago ({domain_age_days}d)")
            corroborating_rule_fired = True
        elif domain_age_days < 180:
            risk = min(100.0, risk + 15.0)
            signals.append(f"Domain registered less than 180 days ago ({domain_age_days}d)")
            corroborating_rule_fired = True

    if earliest_cert_days is not None and earliest_cert_days < 30 and features["is_trusted_domain"] == 0.0:
        if domain_age_days is None or domain_age_days >= 30:
            risk = min(100.0, risk + 12.0)
            signals.append(f"TLS certificate first issued less than 30 days ago ({earliest_cert_days}d)")
            corroborating_rule_fired = True

    # (d) Corroboration Rule: ML-only or weak-signal hits on unknown/shared-platform domains cap at 69% (Suspicious),
    #     while hard deception rules (typosquat, brand abuse, raw IP, '@', punycode) remain Phishing.
    if (
        risk > 70.0
        and not hard_deception_rule_fired
        and (not corroborating_rule_fired or ml_probability_pct < 50.0)
        and (features["is_trusted_domain"] == 0.0 or is_tranco_tenant_override)
    ):
        risk = 69.0
        if not corroborating_rule_fired and not is_tranco_tenant_override:
            signals.append("Unknown domain, ML-only assessment")

    # (e) Threat Intelligence feed overrides (local OpenPhish/PhishTank feed / Google Safe Browsing)
    if threat_intel_hits and threat_intel_hits.get("is_listed"):
        risk = max(risk, 96.0)
        for sig in threat_intel_hits.get("signals", []):
            if sig not in signals:
                signals.append(sig)

    final_risk = round(float(np.clip(risk, 0.0, 100.0)), 2)
    if not signals:
        signals.append("Pure ML lexical assessment (no rule overrides)")
    return final_risk, signals


def _compute_rf_contributions(clf, feature_row: np.ndarray, feature_names: List[str]) -> Dict[str, float]:
    """Compute exact local per-feature contributions using Saabas tree-path decomposition."""
    contributions = np.zeros(len(feature_names), dtype=float)
    n_trees = len(clf.estimators_)

    for estimator in clf.estimators_:
        tree = estimator.tree_
        node_indicator = estimator.decision_path(feature_row)
        node_indices = node_indicator.indices[node_indicator.indptr[0] : node_indicator.indptr[1]]

        values = tree.value[:, 0, :]
        totals = values.sum(axis=1)
        class1_probs = np.divide(
            values[:, 1],
            totals,
            out=np.zeros_like(totals, dtype=float),
            where=totals > 0,
        )

        for pos in range(len(node_indices) - 1):
            parent_node = node_indices[pos]
            child_node = node_indices[pos + 1]
            feat_idx = tree.feature[parent_node]
            if feat_idx >= 0:
                contributions[feat_idx] += class1_probs[child_node] - class1_probs[parent_node]

    contributions /= max(1, n_trees)
    return {name: float(contributions[idx]) for idx, name in enumerate(feature_names)}


def _persist_late_cache(kind: str, reg_domain: str, fut: concurrent.futures.Future) -> None:
    """Background callback to cache slow RDAP / crt.sh responses once they finish."""
    if fut.cancelled():
        return
    try:
        result = fut.result()
    except Exception:
        return

    db = SessionLocal()
    try:
        if kind == "rdap":
            age_days, reg_dt, succeeded = result
            if succeeded:
                save_rdap_cache(reg_domain, age_days, reg_dt, db)
        elif kind == "crt":
            earliest_days, succeeded = result
            if succeeded:
                save_crt_cache(reg_domain, earliest_days, db)
    except Exception as exc:
        logger.debug("Async %s cache persist skipped for %s: %s", kind, reg_domain, exc)
    finally:
        db.close()


def _run_parallel_external_lookups(
    reg_domain: str,
    db: Optional[Session],
    skip_rdap: bool = False,
) -> Tuple[Optional[int], Optional[int], bool, Optional[str], List[str]]:
    """Run uncached RDAP, crt.sh, and Safe Browsing in parallel with a 2-second overall budget."""
    settings = get_settings()
    if not reg_domain or _is_ip_hostname(reg_domain) or "." not in reg_domain:
        return None, None, False, None, []

    data_sources: List[str] = []
    domain_age_days: Optional[int] = None
    earliest_cert_days: Optional[int] = None
    gsb_hit = False
    gsb_signal: Optional[str] = None

    rdap_hit, cached_age = (False, None) if skip_rdap else get_cached_rdap(reg_domain, db)
    if rdap_hit:
        domain_age_days = cached_age
        data_sources.append("RDAP")

    if not settings.enable_crt_sh:
        crt_hit, cached_cert = True, None
    else:
        crt_hit, cached_cert = get_cached_crt(reg_domain, db)
        if crt_hit:
            earliest_cert_days = cached_cert
            data_sources.append("crt.sh")

    budget = min(2.0, float(settings.external_lookup_timeout_seconds or 2.0))
    futures: Dict[concurrent.futures.Future, str] = {}

    if not skip_rdap and not rdap_hit:
        futures[_EXTERNAL_POOL.submit(fetch_rdap_http, reg_domain, budget)] = "rdap"
    if settings.enable_crt_sh and not crt_hit:
        futures[_EXTERNAL_POOL.submit(fetch_crt_http, reg_domain, budget)] = "crt"
    if (settings.google_safe_browsing_api_key or "").strip():
        futures[_EXTERNAL_POOL.submit(check_google_safe_browsing, reg_domain, budget)] = "gsb"

    if not futures:
        return domain_age_days, earliest_cert_days, gsb_hit, gsb_signal, data_sources

    done, not_done = concurrent.futures.wait(futures.keys(), timeout=budget)

    for fut in done:
        kind = futures[fut]
        try:
            res = fut.result()
        except Exception:
            continue

        if kind == "rdap":
            age_days, reg_dt, succeeded = res
            if succeeded:
                domain_age_days = age_days
                data_sources.append("RDAP")
                save_rdap_cache(reg_domain, age_days, reg_dt, db)
        elif kind == "crt":
            cert_days, succeeded = res
            if succeeded:
                earliest_cert_days = cert_days
                data_sources.append("crt.sh")
                save_crt_cache(reg_domain, cert_days, db)
        elif kind == "gsb":
            hit, sig, ran = res
            if ran:
                data_sources.append("Safe Browsing")
                if hit and sig:
                    gsb_hit = True
                    gsb_signal = sig

    # Any lookup still running after the 2s budget is skipped for this response;
    # RDAP/crt.sh persist asynchronously to DomainIntelCache when they complete.
    for fut in not_done:
        kind = futures[fut]
        if kind in ("rdap", "crt"):
            fut.add_done_callback(lambda f, k=kind, d=reg_domain: _persist_late_cache(k, d, f))

    return domain_age_days, earliest_cert_days, gsb_hit, gsb_signal, data_sources


def predict_url_with_bundle(
    url: str,
    bundle: dict,
    db: Optional[Session] = None,
    allow_external: bool = False,
    allow_local_feed: bool = True,
) -> dict:
    """Static prediction + local feed + optional bounded-parallel external intel + Saabas contributions."""
    clf = bundle["model"]
    explainer_rf = bundle.get("explainer_model", clf)
    feature_names: List[str] = bundle.get("feature_names", URL_FEATURE_NAMES)

    features, context = extract_url_features_with_context(url)
    X_df = pd.DataFrame([[features[name] for name in feature_names]], columns=feature_names)

    probs = clf.predict_proba(X_df)[0]
    ml_probability = round(float(probs[1]) * 100.0, 2)

    reg_domain = str(context.get("registered_domain") or "")
    data_sources: List[str] = ["ML", "rules"]

    # Local phishing feed only (fast in-memory check); Safe Browsing runs in parallel below if enabled
    intel_res = check_threat_intelligence(
        url,
        reg_domain,
        allow_external=False,
        allow_local_feed=allow_local_feed,
    )
    for ds in intel_res.get("data_sources", []):
        if ds not in data_sources:
            data_sources.append(ds)

    domain_age_days: Optional[int] = None
    earliest_cert_days: Optional[int] = None
    settings = get_settings()
    if allow_external and settings.external_lookups_enabled:
        (
            domain_age_days,
            earliest_cert_days,
            gsb_hit,
            gsb_sig,
            ext_sources,
        ) = _run_parallel_external_lookups(
            reg_domain,
            db,
            skip_rdap=bool(context.get("is_free_platform")),
        )
        for ds in ext_sources:
            if ds not in data_sources:
                data_sources.append(ds)
        if gsb_hit and gsb_sig:
            intel_res["is_listed"] = True
            intel_res["signals"].append(gsb_sig)

    risk_percentage, rule_signals = apply_hybrid_url_rules(
        ml_probability,
        features,
        context,
        threat_intel_hits=intel_res,
        domain_age_days=domain_age_days,
        earliest_cert_days=earliest_cert_days,
    )
    label = "phishing" if risk_percentage >= 50.0 else "legitimate"
    verdict = risk_to_verdict(risk_percentage)
    is_tranco_tenant_override = (
        features["is_trusted_domain"] == 1.0
        and context.get("trust_tier") == "tranco"
        and bool(context.get("has_tenant_subdomain"))
        and ml_probability >= 85.0
        and features["is_url_shortener"] == 0.0
    )
    if verdict == "Safe":
        verdict_display = (
            "Safe"
            if (features["is_trusted_domain"] == 1.0 and not is_tranco_tenant_override)
            else "No threat detected (unverified)"
        )
    else:
        verdict_display = verdict
    confidence = round(max(risk_percentage, 100.0 - risk_percentage), 2)
    severity = risk_to_severity(risk_percentage, is_threat=(label == "phishing"))

    raw_contribs = _compute_rf_contributions(explainer_rf, X_df.to_numpy(dtype=float), feature_names)
    sorted_contribs = sorted(raw_contribs.items(), key=lambda kv: abs(kv[1]), reverse=True)[:5]

    top_5 = [
        FeatureContribution(
            feature=feat,
            label=URL_FEATURE_LABELS.get(feat, feat),
            value=round(float(features[feat]), 4),
            contribution=round(float(val) * 100.0, 2),
            impact="increases_risk" if val >= 0 else "decreases_risk",
        )
        for feat, val in sorted_contribs
    ]

    return {
        "url": url,
        "label": label,
        "verdict": verdict,
        "verdict_display": verdict_display,
        "risk_percentage": risk_percentage,
        "ml_probability": ml_probability,
        "rule_signals": rule_signals,
        "data_sources": data_sources,
        "domain_age_days": domain_age_days,
        "confidence": confidence,
        "severity": severity,
        "top_5_contributions": top_5,
        "extracted_features": features,
    }


def scan_url(
    url: str,
    db: Session,
    user_id: Optional[str] = None,
    source_ip: Optional[str] = None,
    created_at: Optional[datetime] = None,
    allow_external: bool = True,
    owner_user_id: Optional[int] = None,
) -> UrlScanResponse:
    """Analyze a URL string statically without visiting it (external intel respects EXTERNAL_LOOKUPS & 2s budget)."""
    if registry.phishing_bundle is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Phishing URL model is not loaded. Run training scripts first.",
        )

    res = predict_url_with_bundle(url, registry.phishing_bundle, db=db, allow_external=allow_external)

    log_entry = UrlScanLog(
        owner_user_id=owner_user_id,
        url=url,
        label=res["label"],
        risk_percentage=res["risk_percentage"],
        severity=res["severity"],
        user_id=user_id,
        source_ip=source_ip,
        top_contributions_json=json.dumps([c.model_dump() for c in res["top_5_contributions"]]),
        created_at=created_at or utc_now(),
    )
    db.add(log_entry)
    db.commit()
    db.refresh(log_entry)
    logger.info("URL scanned (owner=%s, domain=%s, verdict=%s)", owner_user_id, url, res["verdict"])

    return UrlScanResponse(
        id=log_entry.id,
        url=url,
        label=res["label"],
        verdict=res["verdict"],
        verdict_display=res["verdict_display"],
        risk_percentage=res["risk_percentage"],
        ml_probability=res["ml_probability"],
        rule_signals=res["rule_signals"],
        data_sources=res["data_sources"],
        domain_age_days=res["domain_age_days"],
        confidence=res["confidence"],
        severity=res["severity"],
        user_id=user_id,
        source_ip=source_ip,
        top_5_contributions=res["top_5_contributions"],
        extracted_features=res["extracted_features"],
        model_version=registry.get_version("phishing_url"),
    )
