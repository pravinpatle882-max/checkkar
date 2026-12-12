"""Paginated detection history endpoints scoped to the authenticated user."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.schemas import PaginatedResponse
from app.services.auth_service import get_current_user
from app.services.dashboard_service import get_login_history, get_network_history, get_url_history

router = APIRouter(prefix="/api/history", tags=["History"])


@router.get("/urls", response_model=PaginatedResponse)
def history_urls(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> PaginatedResponse:
    """Return paginated phishing URL scan history ordered newest first for the signed-in user."""
    return get_url_history(db, page=page, page_size=page_size, owner_user_id=current_user.id)


@router.get("/logins", response_model=PaginatedResponse)
def history_logins(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> PaginatedResponse:
    """Return paginated login analysis history ordered newest first for the signed-in user."""
    return get_login_history(db, page=page, page_size=page_size, owner_user_id=current_user.id)


@router.get("/network", response_model=PaginatedResponse)
def history_network(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> PaginatedResponse:
    """Return paginated network log analysis history ordered newest first for the signed-in user."""
    return get_network_history(db, page=page, page_size=page_size, owner_user_id=current_user.id)
