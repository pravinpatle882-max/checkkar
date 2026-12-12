"""Demo seed and reset endpoints for live presentations."""

from typing import Any, Dict

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.services.auth_service import get_current_user
from app.services.demo_service import reset_demo_data, seed_demo_data

router = APIRouter(prefix="/api/demo", tags=["Demo Data"])


@router.post("/seed")
def demo_seed(
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    """Seed 7 days of ML-evaluated events plus a Critical 3-layer correlated incident."""
    return seed_demo_data(db)


@router.delete("/reset")
def demo_reset(
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    """Clear all telemetry logs, correlated incidents, and generated reports."""
    return reset_demo_data(db)
