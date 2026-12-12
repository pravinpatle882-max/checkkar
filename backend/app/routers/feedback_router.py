"""User feedback endpoints for reporting misclassified URL scans."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import ScanFeedback, UrlScanLog, User
from app.schemas import FeedbackRequest, FeedbackResponse
from app.services.auth_service import get_current_user

router = APIRouter(tags=["Feedback"])


@router.post("/api/feedback", response_model=FeedbackResponse, status_code=status.HTTP_201_CREATED)
def submit_feedback(
    payload: FeedbackRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> FeedbackResponse:
    """Persist user correction feedback on a scanned URL."""
    scan = db.query(UrlScanLog).filter(UrlScanLog.id == payload.scan_id).first()
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"URL scan #{payload.scan_id} not found.",
        )

    fb = ScanFeedback(
        scan_id=payload.scan_id,
        user_says=payload.user_says,
        comment=payload.comment.strip() if payload.comment else None,
        submitted_by=current_user.username,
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
        created_at=fb.created_at,
    )
