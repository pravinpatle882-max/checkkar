"""Incident Report creation, retrieval, and PDF export endpoints scoped to the authenticated user."""

from typing import List

from fastapi import APIRouter, Depends, Response, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.schemas import IncidentReportOut, ReportGenerateRequest
from app.services.auth_service import get_current_user
from app.services.report_service import (
    build_report_pdf,
    generate_incident_report,
    get_report,
    list_reports,
)

router = APIRouter(prefix="/api/reports", tags=["Incident Reports"])


@router.post("/generate", response_model=IncidentReportOut, status_code=status.HTTP_201_CREATED)
async def generate_report_endpoint(
    payload: ReportGenerateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> IncidentReportOut:
    """Generate and persist a full incident report for the user's correlated incident."""
    return await generate_incident_report(payload.incident_id, db, owner_user_id=current_user.id)


@router.get("", response_model=List[IncidentReportOut])
def list_reports_endpoint(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[IncidentReportOut]:
    """List all generated incident reports belonging to the signed-in user newest first."""
    return list_reports(db, owner_user_id=current_user.id)


@router.get("/{report_id}", response_model=IncidentReportOut)
def get_report_endpoint(
    report_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> IncidentReportOut:
    """Retrieve a single persisted incident report belonging to the signed-in user."""
    return get_report(report_id, db, owner_user_id=current_user.id)


@router.get("/{report_id}/pdf")
def download_report_pdf(
    report_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """Generate and download a PDF version of the user's incident report."""
    pdf_bytes = build_report_pdf(report_id, db, owner_user_id=current_user.id)
    headers = {"Content-Disposition": f'attachment; filename="cybershield_report_{report_id}.pdf"'}
    return Response(content=pdf_bytes, media_type="application/pdf", headers=headers)
