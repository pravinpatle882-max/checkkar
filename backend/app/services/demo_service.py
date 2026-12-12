"""Demo telemetry seeder and reset utilities using real ML inference."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict

import pandas as pd
from sqlalchemy.orm import Session

from app.models import (
    CorrelatedIncident,
    IncidentReport,
    LoginAnalysisLog,
    NetworkAnalysisLog,
    ScanFeedback,
    UrlScanLog,
)
from app.schemas import LoginAnalyzeRequest
from app.services.correlation import run_correlation
from app.services.login_service import analyze_login
from app.services.network_service import analyze_network_dataframe
from app.services.url_service import scan_url


def seed_demo_data(db: Session, owner_user_id: int) -> Dict[str, Any]:
    """Populate 7 days of realistic telemetry plus a Critical 3-layer correlated attack chain for the user."""
    now = datetime.now(timezone.utc)

    # 1. Seed 7-day background URL scans (real RF inference)
    url_samples = [
        (6, "https://docs.python.org/3/library/urllib.parse.html", "alice.m", "192.168.1.10"),
        (6, "http://192.168.55.12/paypal/login/index.php?token=991823", "bob.k", "192.168.1.22"),
        (5, "https://github.com/fastapi/fastapi", "alice.m", "192.168.1.10"),
        (4, "https://www.amazon.com/orders/984123456/tracking?ref=email", "charlie.r", "192.168.1.15"),
        (4, "http://apple-verify@x9k2m8q.top/login/confirm", "charlie.r", "192.168.1.15"),
        (3, "https://stackoverflow.com/questions/72109432/fastapi-jwt", "dev.ops", "192.168.1.30"),
        (2, "http://micros0ft-update-auth.xyz/signin/case-84721", "eve.t", "203.0.113.55"),
        (1, "https://accounts.google.com/signin/v2/identifier", "alice.m", "192.168.1.10"),
        (1, "http://chase-secure-unlock.work/billing/verify.php?id=8819234", "frank.p", "198.51.100.19"),
        (0, "https://www.wikipedia.org/wiki/Intrusion_detection_system", "bob.k", "192.168.1.22"),
    ]
    for day_offset, url, uid, ip in url_samples:
        ts = now - timedelta(days=day_offset, hours=2)
        scan_url(url, db, user_id=uid, source_ip=ip, created_at=ts, allow_external=False, owner_user_id=owner_user_id)

    # 2. Seed 7-day background login events (real Isolation Forest + rules)
    login_samples = [
        (6, LoginAnalyzeRequest(hour_of_day=10, failed_attempts_10m=0, new_device=False, new_country=False, distance_from_usual_km=4.2, login_frequency=3.0, user_id="alice.m", source_ip="192.168.1.10")),
        (5, LoginAnalyzeRequest(hour_of_day=14, failed_attempts_10m=1, new_device=False, new_country=False, distance_from_usual_km=8.5, login_frequency=2.5, user_id="bob.k", source_ip="192.168.1.22")),
        (4, LoginAnalyzeRequest(hour_of_day=2, failed_attempts_10m=6, new_device=True, new_country=True, distance_from_usual_km=4800.0, login_frequency=14.0, user_id="charlie.r", source_ip="192.168.1.15")),
        (3, LoginAnalyzeRequest(hour_of_day=11, failed_attempts_10m=0, new_device=True, new_country=False, distance_from_usual_km=12.0, login_frequency=4.0, user_id="dev.ops", source_ip="192.168.1.30")),
        (2, LoginAnalyzeRequest(hour_of_day=4, failed_attempts_10m=8, new_device=True, new_country=False, distance_from_usual_km=950.0, login_frequency=18.0, user_id="eve.t", source_ip="203.0.113.55")),
        (1, LoginAnalyzeRequest(hour_of_day=16, failed_attempts_10m=0, new_device=False, new_country=False, distance_from_usual_km=2.0, login_frequency=3.0, user_id="alice.m", source_ip="192.168.1.10")),
    ]
    for day_offset, req in login_samples:
        ts = now - timedelta(days=day_offset, hours=1)
        analyze_login(req, db, created_at=ts, owner_user_id=owner_user_id)

    # 3. Seed background network captures over the week
    normal_net_df = pd.DataFrame(
        [
            (now.isoformat(), "192.168.1.10", "10.0.0.5", 443, "TCP", 4100, 0.35, "PSH-ACK"),
            (now.isoformat(), "192.168.1.22", "10.0.0.8", 80, "TCP", 1900, 0.21, "ACK"),
            (now.isoformat(), "192.168.1.30", "10.0.0.2", 53, "UDP", 210, 0.02, "ACK"),
        ],
        columns=["timestamp", "src_ip", "dst_ip", "dst_port", "protocol", "bytes", "duration", "flags"],
    )
    analyze_network_dataframe(normal_net_df, "baseline_capture_day5.csv", db, user_id="alice.m", source_ip="192.168.1.10", created_at=now - timedelta(days=5, hours=3), owner_user_id=owner_user_id)

    scan_net_df = pd.DataFrame(
        [
            (now.isoformat(), "203.0.113.55", "10.0.0.5", 22, "TCP", 64, 0.01, "SYN"),
            (now.isoformat(), "203.0.113.55", "10.0.0.5", 23, "TCP", 60, 0.01, "RST"),
            (now.isoformat(), "203.0.113.55", "10.0.0.5", 445, "TCP", 64, 0.01, "SYN"),
            (now.isoformat(), "203.0.113.55", "10.0.0.5", 3389, "TCP", 60, 0.01, "SYN"),
            (now.isoformat(), "203.0.113.55", "10.0.0.5", 4444, "TCP", 4200, 1.1, "PSH-ACK"),
        ],
        columns=["timestamp", "src_ip", "dst_ip", "dst_port", "protocol", "bytes", "duration", "flags"],
    )
    analyze_network_dataframe(scan_net_df, "perimeter_alert_day2.csv", db, user_id="eve.t", source_ip="203.0.113.55", created_at=now - timedelta(days=2, minutes=45), owner_user_id=owner_user_id)

    # 4. Pre-built CRITICAL 3-layer correlated attack chain for `demo.victim` / `185.220.101.45`
    demo_user = "demo.victim"
    demo_ip = "185.220.101.45"

    # T-18m: User receives & scans phishing URL
    scan_url(
        "http://paypal-verify-login.9x8k2m.xyz/account/confirm?id=998123",
        db,
        user_id=demo_user,
        source_ip=demo_ip,
        created_at=now - timedelta(minutes=18),
        allow_external=False,
        owner_user_id=owner_user_id,
    )

    # T-8m (10 mins later): Suspicious login from new country + new device + failed burst
    analyze_login(
        LoginAnalyzeRequest(
            hour_of_day=3,
            failed_attempts_10m=7,
            new_device=True,
            new_country=True,
            distance_from_usual_km=7400.0,
            login_frequency=16.0,
            user_id=demo_user,
            source_ip=demo_ip,
        ),
        db,
        created_at=now - timedelta(minutes=8),
        owner_user_id=owner_user_id,
    )

    # T-2m: Unusual outbound traffic + backdoor port 4444 from same IP
    critical_net_df = pd.DataFrame(
        [
            ((now - timedelta(minutes=3)).isoformat(), demo_ip, "10.0.0.5", 22, "TCP", 64, 0.02, "SYN"),
            ((now - timedelta(minutes=3)).isoformat(), demo_ip, "10.0.0.5", 445, "TCP", 64, 0.02, "SYN"),
            ((now - timedelta(minutes=2)).isoformat(), demo_ip, "10.0.0.5", 3389, "TCP", 64, 0.02, "RST"),
            ((now - timedelta(minutes=2)).isoformat(), demo_ip, "10.0.0.5", 4444, "TCP", 18500, 1.4, "PSH-ACK"),
            ((now - timedelta(minutes=2)).isoformat(), demo_ip, "198.51.100.88", 443, "TCP", 11800000, 1.3, "PSH-ACK"),
        ],
        columns=["timestamp", "src_ip", "dst_ip", "dst_port", "protocol", "bytes", "duration", "flags"],
    )
    analyze_network_dataframe(
        critical_net_df,
        "outbound_exfil_capture.csv",
        db,
        user_id=demo_user,
        source_ip=demo_ip,
        created_at=now - timedelta(minutes=2),
        owner_user_id=owner_user_id,
    )

    # Run correlation engine so incidents are persisted immediately
    incidents = run_correlation(db, owner_user_id=owner_user_id)
    critical_ids = [inc.id for inc in incidents if inc.severity == "Critical"]

    return {
        "status": "seeded",
        "url_scans_total": db.query(UrlScanLog).filter(UrlScanLog.owner_user_id == owner_user_id).count(),
        "login_analyses_total": db.query(LoginAnalysisLog).filter(LoginAnalysisLog.owner_user_id == owner_user_id).count(),
        "network_analyses_total": db.query(NetworkAnalysisLog).filter(NetworkAnalysisLog.owner_user_id == owner_user_id).count(),
        "correlated_incidents_total": len(incidents),
        "critical_incident_ids": critical_ids,
    }


def reset_demo_data(db: Session, owner_user_id: int) -> Dict[str, Any]:
    """Delete scan logs, correlated incidents, feedback, and reports belonging strictly to `owner_user_id`."""
    deleted_reports = db.query(IncidentReport).filter(IncidentReport.owner_user_id == owner_user_id).delete()
    deleted_incidents = db.query(CorrelatedIncident).filter(CorrelatedIncident.owner_user_id == owner_user_id).delete()
    db.query(ScanFeedback).filter(ScanFeedback.owner_user_id == owner_user_id).delete()
    deleted_urls = db.query(UrlScanLog).filter(UrlScanLog.owner_user_id == owner_user_id).delete()
    deleted_logins = db.query(LoginAnalysisLog).filter(LoginAnalysisLog.owner_user_id == owner_user_id).delete()
    deleted_network = db.query(NetworkAnalysisLog).filter(NetworkAnalysisLog.owner_user_id == owner_user_id).delete()
    db.commit()

    return {
        "status": "reset",
        "deleted": {
            "reports": deleted_reports,
            "incidents": deleted_incidents,
            "url_scans": deleted_urls,
            "login_analyses": deleted_logins,
            "network_analyses": deleted_network,
        },
    }
