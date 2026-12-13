"""90-day retention cleanup service for telemetry, incidents, reports, and expired tokens."""

from __future__ import annotations

from datetime import timedelta
from typing import Any, Dict

from sqlalchemy.orm import Session

from app.config import get_settings
from app.logging_config import get_logger
from app.models import (
    AuthToken,
    CorrelatedIncident,
    DomainIntelCache,
    IncidentReport,
    LoginAnalysisLog,
    NetworkAnalysisLog,
    RefreshToken,
    ScanFeedback,
    UrlScanLog,
    utc_now,
)

logger = get_logger("retention")


def purge_old_scan_history(db: Session, retention_days: int | None = None) -> Dict[str, Any]:
    """Delete scan history, incidents, reports, feedback, and expired tokens older than retention window."""
    days = retention_days if retention_days is not None else get_settings().retention_days
    cutoff = utc_now() - timedelta(days=days)

    # Delete child-to-parent so FK constraints succeed across both PostgreSQL and SQLite
    deleted_reports = db.query(IncidentReport).filter(IncidentReport.created_at < cutoff).delete(synchronize_session=False)
    deleted_incidents = (
        db.query(CorrelatedIncident).filter(CorrelatedIncident.created_at < cutoff).delete(synchronize_session=False)
    )
    deleted_feedback = db.query(ScanFeedback).filter(ScanFeedback.created_at < cutoff).delete(synchronize_session=False)
    deleted_urls = db.query(UrlScanLog).filter(UrlScanLog.created_at < cutoff).delete(synchronize_session=False)
    deleted_logins = (
        db.query(LoginAnalysisLog).filter(LoginAnalysisLog.created_at < cutoff).delete(synchronize_session=False)
    )
    deleted_network = (
        db.query(NetworkAnalysisLog).filter(NetworkAnalysisLog.created_at < cutoff).delete(synchronize_session=False)
    )
    deleted_refresh = (
        db.query(RefreshToken).filter(RefreshToken.expires_at < cutoff).delete(synchronize_session=False)
    )
    deleted_auth = db.query(AuthToken).filter(AuthToken.expires_at < cutoff).delete(synchronize_session=False)
    deleted_cache = (
        db.query(DomainIntelCache).filter(DomainIntelCache.checked_at < cutoff).delete(synchronize_session=False)
    )
    db.commit()

    summary = {
        "status": "cleaned",
        "retention_days": days,
        "cutoff": cutoff.isoformat(),
        "deleted": {
            "reports": int(deleted_reports or 0),
            "incidents": int(deleted_incidents or 0),
            "feedback": int(deleted_feedback or 0),
            "url_scans": int(deleted_urls or 0),
            "login_analyses": int(deleted_logins or 0),
            "network_analyses": int(deleted_network or 0),
            "refresh_tokens": int(deleted_refresh or 0),
            "auth_tokens": int(deleted_auth or 0),
            "domain_cache": int(deleted_cache or 0),
        },
    }
    logger.info("Retention cleanup completed (retention_days=%s, deleted=%s)", days, summary["deleted"])
    return summary
