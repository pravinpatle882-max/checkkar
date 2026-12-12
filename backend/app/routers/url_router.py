"""Phishing URL scanning endpoints."""

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.rate_limit import limiter, user_rate_limit_key
from app.schemas import UrlScanRequest, UrlScanResponse
from app.services.auth_service import get_current_user
from app.services.url_service import scan_url

router = APIRouter(prefix="/api/url", tags=["Phishing URL Detection"])


@router.post("/scan", response_model=UrlScanResponse)
@limiter.limit("30/minute", key_func=user_rate_limit_key)
def scan_url_endpoint(
    request: Request,
    response: Response,
    payload: UrlScanRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> UrlScanResponse:
    """Statically analyze a URL string for phishing indicators without visiting it."""
    return scan_url(
        payload.url,
        db,
        user_id=payload.user_id,
        source_ip=payload.source_ip,
        owner_user_id=current_user.id,
    )
