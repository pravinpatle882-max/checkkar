"""AI explanation endpoint backed by Gemini API with template fallback."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.schemas import ExplainRequest, ExplainResponse
from app.services.auth_service import get_current_user
from app.services.explain import explain_event_or_incident

router = APIRouter(tags=["AI Explanation"])


@router.post("/api/explain", response_model=ExplainResponse)
async def explain_endpoint(
    payload: ExplainRequest,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> ExplainResponse:
    """Explain an ML-classified event or correlated incident using Gemini or template fallback."""
    return await explain_event_or_incident(payload, db)
