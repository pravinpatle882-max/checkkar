"""Network log CSV analysis endpoints."""

from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, Response, UploadFile, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.rate_limit import limiter, user_rate_limit_key
from app.schemas import NetworkAnalyzeResponse, _validate_optional_ip, _validate_optional_user_id
from app.services.auth_service import get_current_user
from app.services.network_service import analyze_network_csv

router = APIRouter(prefix="/api/network", tags=["Network Log Analysis"])


@router.post("/analyze", response_model=NetworkAnalyzeResponse)
@limiter.limit("30/minute", key_func=user_rate_limit_key)
async def analyze_network_endpoint(
    request: Request,
    response: Response,
    file: UploadFile = File(..., description="Network log CSV (timestamp, src_ip, dst_ip, dst_port, protocol, bytes, duration, flags)"),
    user_id: Optional[str] = Form(None, description="Optional user identifier for correlation."),
    source_ip: Optional[str] = Form(None, description="Optional source IP for correlation."),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> NetworkAnalyzeResponse:
    """Analyze an uploaded network log CSV for port scans, spikes, repeated attempts, and unusual ports."""
    try:
        clean_user_id = _validate_optional_user_id(user_id)
        clean_source_ip = _validate_optional_ip(source_ip)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    return await analyze_network_csv(
        file,
        db,
        user_id=clean_user_id,
        source_ip=clean_source_ip,
        owner_user_id=current_user.id,
    )
