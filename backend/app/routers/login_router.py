"""Suspicious login analysis endpoints."""

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.rate_limit import limiter, user_rate_limit_key
from app.schemas import LoginAnalyzeRequest, LoginAnalyzeResponse
from app.services.auth_service import get_current_user
from app.services.login_service import analyze_login

router = APIRouter(prefix="/api/login", tags=["Suspicious Login Detection"])


@router.post("/analyze", response_model=LoginAnalyzeResponse)
@limiter.limit("30/minute", key_func=user_rate_limit_key)
def analyze_login_endpoint(
    request: Request,
    response: Response,
    payload: LoginAnalyzeRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> LoginAnalyzeResponse:
    """Evaluate login context using Isolation Forest + security rules."""
    return analyze_login(payload, db, owner_user_id=current_user.id)
