"""History pagination, SOC dashboard aggregation, and recent alerts service."""

from __future__ import annotations

import json
import math
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.models import CorrelatedIncident, LoginAnalysisLog, NetworkAnalysisLog, UrlScanLog
from app.schemas import DashboardSummaryResponse, PaginatedResponse


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def get_url_history(db: Session, page: int, page_size: int, owner_user_id: int) -> PaginatedResponse:
    base_q = db.query(UrlScanLog).filter(UrlScanLog.owner_user_id == owner_user_id)
    total = base_q.count()
    rows = (
        base_q
        .order_by(UrlScanLog.created_at.desc(), UrlScanLog.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    items = [
        {
            "id": r.id,
            "url": r.url,
            "label": r.label,
            "risk_percentage": r.risk_percentage,
            "severity": r.severity,
            "user_id": r.user_id,
            "source_ip": r.source_ip,
            "top_5_contributions": json.loads(r.top_contributions_json),
            "created_at": _ensure_utc(r.created_at).isoformat(),
        }
        for r in rows
    ]
    return PaginatedResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=max(1, math.ceil(total / page_size)),
    )


def get_login_history(db: Session, page: int, page_size: int, owner_user_id: int) -> PaginatedResponse:
    base_q = db.query(LoginAnalysisLog).filter(LoginAnalysisLog.owner_user_id == owner_user_id)
    total = base_q.count()
    rows = (
        base_q
        .order_by(LoginAnalysisLog.created_at.desc(), LoginAnalysisLog.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    items = [
        {
            "id": r.id,
            "hour_of_day": r.hour_of_day,
            "failed_attempts_10m": r.failed_attempts_10m,
            "new_device": r.new_device,
            "new_country": r.new_country,
            "distance_from_usual_km": r.distance_from_usual_km,
            "login_frequency": r.login_frequency,
            "risk_score": r.risk_score,
            "anomaly_flag": r.anomaly_flag,
            "severity": r.severity,
            "user_id": r.user_id,
            "source_ip": r.source_ip,
            "reasons": json.loads(r.reasons_json),
            "created_at": _ensure_utc(r.created_at).isoformat(),
        }
        for r in rows
    ]
    return PaginatedResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=max(1, math.ceil(total / page_size)),
    )


def get_network_history(db: Session, page: int, page_size: int, owner_user_id: int) -> PaginatedResponse:
    base_q = db.query(NetworkAnalysisLog).filter(NetworkAnalysisLog.owner_user_id == owner_user_id)
    total = base_q.count()
    rows = (
        base_q
        .order_by(NetworkAnalysisLog.created_at.desc(), NetworkAnalysisLog.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    items = []
    for r in rows:
        summary = json.loads(r.summary_json)
        items.append(
            {
                "id": r.id,
                "filename": r.filename,
                "total_rows": r.total_rows,
                "malicious_rows": r.malicious_rows,
                "risk_score": r.risk_score,
                "severity": r.severity,
                "user_id": r.user_id,
                "source_ip": r.source_ip,
                "threat_breakdown": summary.get("threat_breakdown", {}),
                "flagged_source_ips": json.loads(r.flagged_source_ips_json or "[]"),
                "created_at": _ensure_utc(r.created_at).isoformat(),
            }
        )
    return PaginatedResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=max(1, math.ceil(total / page_size)),
    )


def get_dashboard_summary(db: Session, owner_user_id: int) -> DashboardSummaryResponse:
    """Compute aggregated metrics, 7-day trend, and 0-100 security health score for the authenticated user."""
    url_logs = db.query(UrlScanLog).filter(UrlScanLog.owner_user_id == owner_user_id).all()
    login_logs = db.query(LoginAnalysisLog).filter(LoginAnalysisLog.owner_user_id == owner_user_id).all()
    net_logs = db.query(NetworkAnalysisLog).filter(NetworkAnalysisLog.owner_user_id == owner_user_id).all()
    incidents = db.query(CorrelatedIncident).filter(CorrelatedIncident.owner_user_id == owner_user_id).all()

    total_scans = len(url_logs) + len(login_logs) + len(net_logs)
    severity_counts = Counter({"critical": 0, "high": 0, "medium": 0, "low": 0})
    threat_types = Counter(
        {
            "phishing_url": 0,
            "suspicious_login": 0,
            "port_scan": 0,
            "traffic_spike": 0,
            "repeated_attempts": 0,
            "unusual_port": 0,
        }
    )

    today = datetime.now(timezone.utc).date()
    days = [today - timedelta(days=offset) for offset in range(6, -1, -1)]
    trend_map: Dict[str, Dict[str, Any]] = {
        d.isoformat(): {
            "date": d.isoformat(),
            "total_scans": 0,
            "threats_detected": 0,
            "critical": 0,
            "high": 0,
        }
        for d in days
    }

    threats_detected = 0

    def _record_day(dt: datetime, is_threat: bool, sev: str) -> None:
        day_key = _ensure_utc(dt).date().isoformat()
        if day_key in trend_map:
            trend_map[day_key]["total_scans"] += 1
            if is_threat:
                trend_map[day_key]["threats_detected"] += 1
            if sev == "critical":
                trend_map[day_key]["critical"] += 1
            elif sev == "high":
                trend_map[day_key]["high"] += 1

    for u in url_logs:
        sev = (u.severity or "low").lower()
        severity_counts[sev] += 1
        is_threat = u.label == "phishing"
        if is_threat:
            threats_detected += 1
            threat_types["phishing_url"] += 1
        _record_day(u.created_at, is_threat, sev)

    for l in login_logs:
        sev = (l.severity or "low").lower()
        severity_counts[sev] += 1
        is_threat = bool(l.anomaly_flag)
        if is_threat:
            threats_detected += 1
            threat_types["suspicious_login"] += 1
        _record_day(l.created_at, is_threat, sev)

    for n in net_logs:
        sev = (n.severity or "low").lower()
        severity_counts[sev] += 1
        is_threat = n.malicious_rows > 0
        if is_threat:
            threats_detected += 1
        summary = json.loads(n.summary_json or "{}")
        for k, v in summary.get("threat_breakdown", {}).items():
            if k in threat_types:
                threat_types[k] += int(v)
        _record_day(n.created_at, is_threat, sev)

    # Security health score (0-100): penalize threat ratio, critical/high volume, and correlated incidents
    if total_scans == 0:
        health_score = 100.0
    else:
        threat_ratio = threats_detected / total_scans
        crit_incidents = sum(1 for inc in incidents if inc.severity.lower() == "critical")
        high_incidents = sum(1 for inc in incidents if inc.severity.lower() == "high")
        penalty = (
            threat_ratio * 35.0
            + min(25.0, severity_counts["critical"] * 4.5 + severity_counts["high"] * 2.0)
            + min(30.0, crit_incidents * 12.0 + high_incidents * 6.0)
        )
        health_score = round(max(0.0, min(100.0, 100.0 - penalty)), 1)

    return DashboardSummaryResponse(
        total_scans=total_scans,
        threats_detected=threats_detected,
        correlated_incidents=len(incidents),
        severity_counts=dict(severity_counts),
        threat_counts_by_type=dict(threat_types),
        trend_7_days=list(trend_map.values()),
        security_health_score=health_score,
    )


def get_recent_alerts(db: Session, owner_user_id: int, limit: int = 20) -> List[Dict[str, Any]]:
    """Return newest threat alerts across all layers plus correlated incidents for the authenticated user."""
    alerts: List[Dict[str, Any]] = []

    for u in (
        db.query(UrlScanLog)
        .filter(UrlScanLog.owner_user_id == owner_user_id, UrlScanLog.label == "phishing")
        .order_by(UrlScanLog.created_at.desc())
        .limit(limit)
        .all()
    ):
        alerts.append(
            {
                "event_type": "url",
                "event_id": u.id,
                "title": f"Phishing URL detected ({u.risk_percentage:.1f}%)",
                "detail": u.url,
                "risk_score": u.risk_percentage,
                "severity": u.severity,
                "user_id": u.user_id,
                "source_ip": u.source_ip,
                "created_at": _ensure_utc(u.created_at).isoformat(),
            }
        )

    for l in (
        db.query(LoginAnalysisLog)
        .filter(LoginAnalysisLog.owner_user_id == owner_user_id, LoginAnalysisLog.anomaly_flag.is_(True))
        .order_by(LoginAnalysisLog.created_at.desc())
        .limit(limit)
        .all()
    ):
        reasons = json.loads(l.reasons_json or "[]")
        alerts.append(
            {
                "event_type": "login",
                "event_id": l.id,
                "title": f"Suspicious login detected ({l.risk_score:.1f}/100)",
                "detail": reasons[0] if reasons else "Anomalous login activity.",
                "risk_score": l.risk_score,
                "severity": l.severity,
                "user_id": l.user_id,
                "source_ip": l.source_ip,
                "created_at": _ensure_utc(l.created_at).isoformat(),
            }
        )

    for n in (
        db.query(NetworkAnalysisLog)
        .filter(NetworkAnalysisLog.owner_user_id == owner_user_id, NetworkAnalysisLog.malicious_rows > 0)
        .order_by(NetworkAnalysisLog.created_at.desc())
        .limit(limit)
        .all()
    ):
        alerts.append(
            {
                "event_type": "network",
                "event_id": n.id,
                "title": f"Malicious network flows in {n.filename} ({n.malicious_rows}/{n.total_rows})",
                "detail": f"Max flow risk {n.risk_score:.1f}%",
                "risk_score": n.risk_score,
                "severity": n.severity,
                "user_id": n.user_id,
                "source_ip": n.source_ip,
                "created_at": _ensure_utc(n.created_at).isoformat(),
            }
        )

    for inc in (
        db.query(CorrelatedIncident)
        .filter(CorrelatedIncident.owner_user_id == owner_user_id)
        .order_by(CorrelatedIncident.window_end.desc())
        .limit(limit)
        .all()
    ):
        alerts.append(
            {
                "event_type": "incident",
                "event_id": inc.id,
                "title": f"Correlated {inc.severity} Incident (#{inc.id})",
                "detail": inc.summary,
                "risk_score": inc.combined_score,
                "severity": inc.severity.lower(),
                "user_id": inc.user_id,
                "source_ip": inc.source_ip,
                "created_at": _ensure_utc(inc.window_end).isoformat(),
            }
        )

    alerts.sort(key=lambda item: item["created_at"], reverse=True)
    return alerts[:limit]
