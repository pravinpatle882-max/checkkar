"""Suspicious Login Detection combining Isolation Forest and transparent security rules."""

from __future__ import annotations

import json
from datetime import datetime
from typing import List, Optional, Tuple

import numpy as np
from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.models import LoginAnalysisLog, utc_now
from app.schemas import LoginAnalyzeRequest, LoginAnalyzeResponse
from app.services.model_loader import registry
from ml.feature_extractors import extract_login_feature_vector


def _evaluate_rules(req: LoginAnalyzeRequest) -> Tuple[float, List[str]]:
    """Compute deterministic rule risk points and human-readable explanations."""
    score = 0.0
    reasons: List[str] = []

    if req.failed_attempts_10m >= 5:
        score += 38.0
        reasons.append(f"High failed login burst: {req.failed_attempts_10m} failed attempts in 10 minutes.")
    elif req.failed_attempts_10m >= 3:
        score += 20.0
        reasons.append(f"Elevated failed attempts: {req.failed_attempts_10m} failed attempts in 10 minutes.")

    if req.new_device and req.new_country:
        score += 28.0
        reasons.append("Simultaneous new device and new country detected.")
    elif req.new_device:
        score += 10.0
        reasons.append("Login attempted from an unrecognized device.")
    elif req.new_country:
        score += 15.0
        reasons.append("Login originated from an unusual country.")

    if req.distance_from_usual_km >= 3000:
        score += 32.0
        reasons.append(f"Impossible/extreme travel distance ({req.distance_from_usual_km:.1f} km from usual location).")
    elif req.distance_from_usual_km >= 500:
        score += 15.0
        reasons.append(f"Significant geolocation shift ({req.distance_from_usual_km:.1f} km from usual location).")

    if 0 <= req.hour_of_day <= 5:
        score += 12.0
        reasons.append(f"Off-hours login activity at {req.hour_of_day:02d}:00.")

    if req.login_frequency >= 12:
        score += 15.0
        reasons.append(f"Abnormally high 24h login frequency ({req.login_frequency:.1f} logins).")

    return min(100.0, score), reasons


def analyze_login(
    req: LoginAnalyzeRequest,
    db: Session,
    created_at: Optional[datetime] = None,
    owner_user_id: Optional[int] = None,
) -> LoginAnalyzeResponse:
    """Score a login event with Isolation Forest + rule engine and persist the result."""
    if registry.login_bundle is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Suspicious login model is not loaded. Run training scripts first.",
        )

    bundle = registry.login_bundle
    iforest = bundle["model"]
    scaler = bundle["scaler"]
    low_bound = float(bundle.get("score_low_bound", -0.25))
    high_bound = float(bundle.get("score_high_bound", 0.18))

    X = extract_login_feature_vector(req.model_dump())
    X_scaled = scaler.transform(X)

    decision_score = float(iforest.decision_function(X_scaled)[0])
    iforest_pred = int(iforest.predict(X_scaled)[0])

    span = max(high_bound - low_bound, 1e-5)
    ml_norm = (high_bound - decision_score) / span
    ml_anomaly_score = round(float(np.clip(ml_norm * 100.0, 0.0, 100.0)), 2)

    rule_score, reasons = _evaluate_rules(req)

    combined = 0.55 * ml_anomaly_score + 0.45 * rule_score
    if iforest_pred == -1 and combined < 52.0:
        combined = max(combined, 54.0)
    risk_score = round(float(np.clip(combined, 0.0, 100.0)), 2)

    if iforest_pred == -1:
        reasons.insert(0, f"Isolation Forest flagged behavioral anomaly (ML score {ml_anomaly_score:.1f}/100).")

    anomaly_flag = bool(risk_score >= 50.0 or (iforest_pred == -1 and rule_score >= 15.0))
    if not reasons:
        reasons.append("Login attributes align with normal baseline behavior.")

    if risk_score >= 80.0:
        severity = "critical"
    elif risk_score >= 55.0:
        severity = "high"
    elif risk_score >= 30.0:
        severity = "medium"
    else:
        severity = "low"

    log_entry = LoginAnalysisLog(
        owner_user_id=owner_user_id,
        hour_of_day=req.hour_of_day,
        failed_attempts_10m=req.failed_attempts_10m,
        new_device=req.new_device,
        new_country=req.new_country,
        distance_from_usual_km=req.distance_from_usual_km,
        login_frequency=req.login_frequency,
        risk_score=risk_score,
        anomaly_flag=anomaly_flag,
        severity=severity,
        user_id=req.user_id,
        source_ip=req.source_ip,
        reasons_json=json.dumps(reasons),
        created_at=created_at or utc_now(),
    )
    db.add(log_entry)
    db.commit()
    db.refresh(log_entry)

    return LoginAnalyzeResponse(
        id=log_entry.id,
        risk_score=risk_score,
        anomaly_flag=anomaly_flag,
        severity=severity,
        ml_anomaly_score=ml_anomaly_score,
        rule_score=round(rule_score, 2),
        user_id=req.user_id,
        source_ip=req.source_ip,
        reasons=reasons,
        model_version=registry.get_version("suspicious_login"),
    )
