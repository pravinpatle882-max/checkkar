"""Suspicious login analysis endpoints."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.schemas import LoginAnalyzeRequest, LoginAnalyzeResponse
from app.services.auth_service import get_current_user
from app.services.login_service import analyze_login

router = APIRouter(prefix="/api/login", tags=["Suspicious Login Detection"])


@router.post("/analyze", response_model=LoginAnalyzeResponse)
def analyze_login_endpoint(
    payload: LoginAnalyzeRequest,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> LoginAnalyzeResponse:
    """Evaluate login context using Isolation Forest + security rules."""
    return analyze_login(payload, db)
