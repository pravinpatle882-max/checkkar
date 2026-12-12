"""User feedback (strictly per-user isolated) and admin review endpoints."""

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import ScanFeedback, UrlScanLog, User, utc_now
from app.schemas import (
    AdminFeedbackItem,
    FeedbackRequest,
    FeedbackResponse,
    FeedbackReviewRequest,
)
from app.services.auth_service import get_current_user, require_admin

router = APIRouter(tags=["Feedback"])


@router.post("/api/feedback", response_model=FeedbackResponse, status_code=status.HTTP_201_CREATED)
def submit_feedback(
    payload: FeedbackRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> FeedbackResponse:
    """Persist user correction feedback on the user's own scanned URL (starts unreviewed)."""
    scan = (
        db.query(UrlScanLog)
        .filter(UrlScanLog.id == payload.scan_id, UrlScanLog.owner_user_id == current_user.id)
        .first()
    )
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"URL scan #{payload.scan_id} not found.",
        )

    fb = ScanFeedback(
        owner_user_id=current_user.id,
        scan_id=payload.scan_id,
        user_says=payload.user_says,
        comment=payload.comment.strip() if payload.comment else None,
        submitted_by=current_user.username,
        reviewed=False,
    )
    db.add(fb)
    db.commit()
    db.refresh(fb)

    return FeedbackResponse(
        id=fb.id,
        scan_id=fb.scan_id,
        user_says=fb.user_says,  # type: ignore[arg-type]
        comment=fb.comment,
        submitted_by=fb.submitted_by,
        reviewed=fb.reviewed,
        reviewed_by=fb.reviewed_by,
        reviewed_at=fb.reviewed_at,
        created_at=fb.created_at,
    )


@router.get("/api/feedback", response_model=List[FeedbackResponse])
def list_my_feedback(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[FeedbackResponse]:
    """Return feedback submissions created strictly by the authenticated user."""
    rows = (
        db.query(ScanFeedback)
        .filter(ScanFeedback.owner_user_id == current_user.id)
        .order_by(ScanFeedback.created_at.desc(), ScanFeedback.id.desc())
        .limit(100)
        .all()
    )
    return [
        FeedbackResponse(
            id=fb.id,
            scan_id=fb.scan_id,
            user_says=fb.user_says,  # type: ignore[arg-type]
            comment=fb.comment,
            submitted_by=fb.submitted_by,
            reviewed=fb.reviewed,
            reviewed_by=fb.reviewed_by,
            reviewed_at=fb.reviewed_at,
            created_at=fb.created_at,
        )
        for fb in rows
    ]


@router.get("/api/admin/feedback", response_model=List[AdminFeedbackItem])
def list_feedback_for_admin(
    reviewed: Optional[bool] = Query(None, description="Filter by review status (true/false)."),
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> List[AdminFeedbackItem]:
    """List submitted URL scan feedback items for admin review."""
    query = (
        db.query(ScanFeedback, UrlScanLog)
        .join(UrlScanLog, UrlScanLog.id == ScanFeedback.scan_id)
        .order_by(ScanFeedback.created_at.desc(), ScanFeedback.id.desc())
    )
    if reviewed is not None:
        query = query.filter(ScanFeedback.reviewed == reviewed)

    rows = query.limit(limit).all()
    return [
        AdminFeedbackItem(
            id=fb.id,
            scan_id=fb.scan_id,
            url=scan.url,
            predicted_label=scan.label,
            predicted_risk=scan.risk_percentage,
            user_says=fb.user_says,  # type: ignore[arg-type]
            comment=fb.comment,
            submitted_by=fb.submitted_by,
            reviewed=fb.reviewed,
            reviewed_by=fb.reviewed_by,
            reviewed_at=fb.reviewed_at,
            created_at=fb.created_at,
        )
        for fb, scan in rows
    ]


@router.patch("/api/admin/feedback/{feedback_id}/review", response_model=AdminFeedbackItem)
def review_feedback(
    feedback_id: int,
    payload: FeedbackReviewRequest,
    db: Session = Depends(get_db),
    admin_user: User = Depends(require_admin),
) -> AdminFeedbackItem:
    """Approve or unapprove a feedback submission for training inclusion (admin-only)."""
    row = (
        db.query(ScanFeedback, UrlScanLog)
        .join(UrlScanLog, UrlScanLog.id == ScanFeedback.scan_id)
        .filter(ScanFeedback.id == feedback_id)
        .first()
    )
    if not row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Feedback #{feedback_id} not found.",
        )

    fb, scan = row
    fb.reviewed = payload.reviewed
    if payload.user_says is not None:
        fb.user_says = payload.user_says
    fb.reviewed_by = admin_user.username if payload.reviewed else None
    fb.reviewed_at = utc_now() if payload.reviewed else None
    db.commit()
    db.refresh(fb)

    return AdminFeedbackItem(
        id=fb.id,
        scan_id=fb.scan_id,
        url=scan.url,
        predicted_label=scan.label,
        predicted_risk=scan.risk_percentage,
        user_says=fb.user_says,  # type: ignore[arg-type]
        comment=fb.comment,
        submitted_by=fb.submitted_by,
        reviewed=fb.reviewed,
        reviewed_by=fb.reviewed_by,
        reviewed_at=fb.reviewed_at,
        created_at=fb.created_at,
    )
