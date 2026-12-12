"""SOC Dashboard summary and recent alerts endpoints scoped to the authenticated user."""

from typing import Any, Dict, List

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.schemas import DashboardSummaryResponse
from app.services.auth_service import get_current_user
from app.services.dashboard_service import get_dashboard_summary, get_recent_alerts

router = APIRouter(tags=["Dashboard & Alerts"])


@router.get("/api/dashboard/summary", response_model=DashboardSummaryResponse)
def dashboard_summary(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> DashboardSummaryResponse:
    """Return aggregated telemetry totals, severity breakdown, 7-day trend, and health score."""
    return get_dashboard_summary(db, owner_user_id=current_user.id)


@router.get("/api/alerts/recent")
def recent_alerts(
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, List[Dict[str, Any]]]:
    """Return the most recent threat alerts across URL, Login, Network, and Incidents."""
    return {"alerts": get_recent_alerts(db, owner_user_id=current_user.id, limit=limit)}
