"""Multi-layer Threat Correlation Engine linking URL, Login, and Network events."""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import CorrelatedIncident, LoginAnalysisLog, NetworkAnalysisLog, UrlScanLog
from app.schemas import CorrelatedIncidentOut


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _score_to_incident_severity(score: float) -> str:
    if score >= 80.0:
        return "Critical"
    if score >= 60.0:
        return "High"
    if score >= 35.0:
        return "Medium"
    return "Low"


def _collect_events(db: Session, owner_user_id: int) -> List[Dict[str, Any]]:
    """Collect normalized events from all three detection tables scoped to owner_user_id."""
    events: List[Dict[str, Any]] = []

    for u in db.query(UrlScanLog).filter(UrlScanLog.owner_user_id == owner_user_id).all():
        ips = {u.source_ip} if u.source_ip else set()
        events.append(
            {
                "event_type": "url",
                "event_id": u.id,
                "timestamp": _ensure_utc(u.created_at),
                "user_id": u.user_id,
                "source_ips": ips,
                "risk_score": float(u.risk_percentage),
                "is_suspicious": u.label == "phishing" or u.risk_percentage >= 50.0,
                "severity": u.severity,
                "summary": f"URL scan ({u.label}, {u.risk_percentage:.1f}% risk): {u.url}",
                "details": {
                    "url": u.url,
                    "label": u.label,
                    "top_5_contributions": json.loads(u.top_contributions_json),
                },
            }
        )

    for l in db.query(LoginAnalysisLog).filter(LoginAnalysisLog.owner_user_id == owner_user_id).all():
        ips = {l.source_ip} if l.source_ip else set()
        reasons = json.loads(l.reasons_json or "[]")
        events.append(
            {
                "event_type": "login",
                "event_id": l.id,
                "timestamp": _ensure_utc(l.created_at),
                "user_id": l.user_id,
                "source_ips": ips,
                "risk_score": float(l.risk_score),
                "is_suspicious": bool(l.anomaly_flag) or l.risk_score >= 50.0,
                "severity": l.severity,
                "summary": f"Login check ({'anomalous' if l.anomaly_flag else 'normal'}, {l.risk_score:.1f}/100): {reasons[0] if reasons else ''}",
                "details": {
                    "hour_of_day": l.hour_of_day,
                    "failed_attempts_10m": l.failed_attempts_10m,
                    "new_device": l.new_device,
                    "new_country": l.new_country,
                    "distance_from_usual_km": l.distance_from_usual_km,
                    "reasons": reasons,
                },
            }
        )

    for n in db.query(NetworkAnalysisLog).filter(NetworkAnalysisLog.owner_user_id == owner_user_id).all():
        flagged_ips = json.loads(n.flagged_source_ips_json or "[]")
        ips: Set[str] = {item["src_ip"] for item in flagged_ips if item.get("src_ip")}
        if n.source_ip:
            ips.add(n.source_ip)
        summary_data = json.loads(n.summary_json or "{}")
        events.append(
            {
                "event_type": "network",
                "event_id": n.id,
                "timestamp": _ensure_utc(n.created_at),
                "user_id": n.user_id,
                "source_ips": ips,
                "risk_score": float(n.risk_score),
                "is_suspicious": n.malicious_rows > 0,
                "severity": n.severity,
                "summary": f"Network log '{n.filename}': {n.malicious_rows}/{n.total_rows} malicious flows ({n.risk_score:.1f}% risk)",
                "details": {
                    "filename": n.filename,
                    "total_rows": n.total_rows,
                    "malicious_rows": n.malicious_rows,
                    "threat_breakdown": summary_data.get("threat_breakdown", {}),
                    "flagged_source_ips": flagged_ips,
                },
            }
        )

    events.sort(key=lambda e: e["timestamp"])
    return events


def run_correlation(
    db: Session,
    owner_user_id: int,
    window_minutes: Optional[int] = None,
) -> List[CorrelatedIncidentOut]:
    """Correlate URL, Login, and Network events owned by `owner_user_id` within time window."""
    settings = get_settings()
    window_mins = window_minutes or settings.correlation_window_minutes
    window_delta = timedelta(minutes=window_mins)

    events = _collect_events(db, owner_user_id=owner_user_id)
    # Only events that have at least one linking field can be correlated
    linkable = [e for e in events if e["user_id"] or e["source_ips"]]

    n = len(linkable)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    # Connect events sharing user_id or any source_ip within the configured time window
    for i in range(n):
        for j in range(i + 1, n):
            if linkable[j]["timestamp"] - linkable[i]["timestamp"] > window_delta:
                break
            same_user = bool(linkable[i]["user_id"] and linkable[i]["user_id"] == linkable[j]["user_id"])
            shared_ip = bool(linkable[i]["source_ips"] & linkable[j]["source_ips"])
            if same_user or shared_ip:
                union(i, j)

    groups: Dict[int, List[Dict[str, Any]]] = defaultdict(list)
    for idx, ev in enumerate(linkable):
        groups[find(idx)].append(ev)

    synced_incidents: List[CorrelatedIncident] = []
    seen_keys: Set[str] = set()

    for comp in groups.values():
        comp.sort(key=lambda e: e["timestamp"])
        suspicious_events = [e for e in comp if e["is_suspicious"]]
        distinct_layers = {e["event_type"] for e in comp}

        # Require >= 2 events and at least 1 suspicious event (or multi-layer suspicious activity)
        if len(comp) < 2 or len(suspicious_events) == 0:
            continue

        # Also ignore clusters that span way beyond window via chaining unless events stay close;
        # split or clamp timeline naturally; our window_start..window_end records exact span.
        max_url = max((e["risk_score"] for e in comp if e["event_type"] == "url"), default=0.0)
        max_login = max((e["risk_score"] for e in comp if e["event_type"] == "login"), default=0.0)
        max_network = max((e["risk_score"] for e in comp if e["event_type"] == "network"), default=0.0)

        suspicious_sources = {e["event_type"] for e in suspicious_events}
        if len(suspicious_sources) >= 3:
            multi_source_bonus = settings.corr_bonus_three_sources
        elif len(suspicious_sources) == 2:
            multi_source_bonus = settings.corr_bonus_two_sources
        else:
            multi_source_bonus = 0.0

        weighted_sum = (
            settings.corr_weight_url * max_url
            + settings.corr_weight_login * max_login
            + settings.corr_weight_network * max_network
        )
        combined_score = round(min(100.0, weighted_sum + multi_source_bonus), 2)
        severity = _score_to_incident_severity(combined_score)

        user_ids = sorted({e["user_id"] for e in comp if e["user_id"]})
        all_ips = sorted({ip for e in comp for ip in e["source_ips"]})
        primary_user = user_ids[0] if user_ids else None
        primary_ip = all_ips[0] if all_ips else None

        window_start = comp[0]["timestamp"]
        window_end = comp[-1]["timestamp"]
        sig = "+".join(f"{e['event_type']}:{e['event_id']}" for e in comp)
        corr_key = f"u{owner_user_id}::{primary_user or primary_ip or 'cluster'}::{sig}"
        seen_keys.add(corr_key)

        involved_events = [
            {
                "event_type": e["event_type"],
                "event_id": e["event_id"],
                "risk_score": e["risk_score"],
                "severity": e["severity"],
                "is_suspicious": e["is_suspicious"],
                "user_id": e["user_id"],
                "source_ips": sorted(e["source_ips"]),
                "details": e["details"],
            }
            for e in comp
        ]

        timeline = [
            {
                "timestamp": e["timestamp"].isoformat(),
                "event_type": e["event_type"],
                "event_id": e["event_id"],
                "risk_score": e["risk_score"],
                "severity": e["severity"],
                "summary": e["summary"],
            }
            for e in comp
        ]

        score_breakdown = {
            "weights": {
                "url": settings.corr_weight_url,
                "login": settings.corr_weight_login,
                "network": settings.corr_weight_network,
            },
            "layer_max_scores": {
                "url": round(max_url, 2),
                "login": round(max_login, 2),
                "network": round(max_network, 2),
            },
            "weighted_base": round(weighted_sum, 2),
            "suspicious_sources_count": len(suspicious_sources),
            "suspicious_sources": sorted(suspicious_sources),
            "multi_source_bonus": multi_source_bonus,
            "combined_score": combined_score,
            "window_minutes": window_mins,
        }

        entity_desc = []
        if primary_user:
            entity_desc.append(f"user '{primary_user}'")
        if primary_ip:
            entity_desc.append(f"IP {primary_ip}")
        entity_text = " / ".join(entity_desc) if entity_desc else "shared entity"
        layers_text = ", ".join(sorted(suspicious_sources)).upper()
        duration_mins = max(1, int((window_end - window_start).total_seconds() // 60))
        summary = (
            f"{severity} multi-layer incident for {entity_text}: {len(comp)} correlated events "
            f"across {len(distinct_layers)} layer(s) ({layers_text} suspicious) within {duration_mins} min "
            f"(combined risk {combined_score:.1f}/100)."
        )

        existing = (
            db.query(CorrelatedIncident)
            .filter(
                CorrelatedIncident.correlation_key == corr_key,
                CorrelatedIncident.owner_user_id == owner_user_id,
            )
            .first()
        )
        if existing:
            existing.owner_user_id = owner_user_id
            existing.user_id = primary_user
            existing.source_ip = primary_ip
            existing.window_start = window_start
            existing.window_end = window_end
            existing.involved_events_json = json.dumps(involved_events)
            existing.timeline_json = json.dumps(timeline)
            existing.score_breakdown_json = json.dumps(score_breakdown)
            existing.combined_score = combined_score
            existing.severity = severity
            existing.summary = summary
            synced_incidents.append(existing)
        else:
            inc = CorrelatedIncident(
                owner_user_id=owner_user_id,
                correlation_key=corr_key,
                user_id=primary_user,
                source_ip=primary_ip,
                window_start=window_start,
                window_end=window_end,
                involved_events_json=json.dumps(involved_events),
                timeline_json=json.dumps(timeline),
                score_breakdown_json=json.dumps(score_breakdown),
                combined_score=combined_score,
                severity=severity,
                summary=summary,
            )
            db.add(inc)
            synced_incidents.append(inc)

    db.commit()
    for inc in synced_incidents:
        db.refresh(inc)

    return list_incidents(db, owner_user_id=owner_user_id)


def _incident_to_schema(inc: CorrelatedIncident) -> CorrelatedIncidentOut:
    return CorrelatedIncidentOut(
        id=inc.id,
        correlation_key=inc.correlation_key,
        user_id=inc.user_id,
        source_ip=inc.source_ip,
        window_start=_ensure_utc(inc.window_start),
        window_end=_ensure_utc(inc.window_end),
        involved_events=json.loads(inc.involved_events_json),
        timeline=json.loads(inc.timeline_json),
        score_breakdown=json.loads(inc.score_breakdown_json),
        combined_score=inc.combined_score,
        severity=inc.severity,  # type: ignore[arg-type]
        summary=inc.summary,
        created_at=_ensure_utc(inc.created_at),
    )


def list_incidents(db: Session, owner_user_id: int) -> List[CorrelatedIncidentOut]:
    rows = (
        db.query(CorrelatedIncident)
        .filter(CorrelatedIncident.owner_user_id == owner_user_id)
        .order_by(CorrelatedIncident.combined_score.desc(), CorrelatedIncident.window_end.desc())
        .all()
    )
    return [_incident_to_schema(r) for r in rows]


def get_incident_by_id(incident_id: int, db: Session, owner_user_id: int) -> CorrelatedIncidentOut:
    row = (
        db.query(CorrelatedIncident)
        .filter(
            CorrelatedIncident.id == incident_id,
            CorrelatedIncident.owner_user_id == owner_user_id,
        )
        .first()
    )
    if not row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Correlated incident #{incident_id} not found.",
        )
    return _incident_to_schema(row)
