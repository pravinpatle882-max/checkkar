"""Demo seed and reset endpoints for development presentations (disabled in production)."""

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
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    """Seed 7 days of ML-evaluated events plus a Critical 3-layer attack chain for the current user."""
    return seed_demo_data(db, owner_user_id=current_user.id)


@router.delete("/reset")
def demo_reset(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    """Clear telemetry logs, correlated incidents, and reports owned by the current user."""
    return reset_demo_data(db, owner_user_id=current_user.id)
