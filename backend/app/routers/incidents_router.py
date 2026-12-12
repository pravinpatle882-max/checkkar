"""Correlated security incident endpoints scoped to the authenticated user."""

from typing import List

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.schemas import CorrelatedIncidentOut
from app.services.auth_service import get_current_user
from app.services.correlation import get_incident_by_id, list_incidents, run_correlation

router = APIRouter(prefix="/api/incidents", tags=["Correlated Incidents"])


@router.get("", response_model=List[CorrelatedIncidentOut])
def get_incidents(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[CorrelatedIncidentOut]:
    """List all correlated multi-layer incidents owned by the signed-in user."""
    return list_incidents(db, owner_user_id=current_user.id)


@router.post("/correlate", response_model=List[CorrelatedIncidentOut])
def correlate_incidents(
    window_minutes: int | None = Query(None, ge=1, le=1440),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[CorrelatedIncidentOut]:
    """Re-run multi-layer event correlation across the signed-in user's telemetry."""
    return run_correlation(db, owner_user_id=current_user.id, window_minutes=window_minutes)


@router.get("/{incident_id}", response_model=CorrelatedIncidentOut)
def get_incident(
    incident_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> CorrelatedIncidentOut:
    """Retrieve full timeline and score breakdown for a correlated incident owned by the user."""
    return get_incident_by_id(incident_id, db, owner_user_id=current_user.id)
