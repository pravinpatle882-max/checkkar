"""Incident Report generation, persistence, and ReportLab PDF export."""

from __future__ import annotations

import io
import json
from datetime import datetime, timezone
from typing import List

from fastapi import HTTPException, status
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session

from app.models import CorrelatedIncident, IncidentReport
from app.schemas import ExplainRequest, IncidentReportOut
from app.services.explain import explain_event_or_incident


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _report_to_schema(row: IncidentReport) -> IncidentReportOut:
    return IncidentReportOut(
        id=row.id,
        incident_id=row.incident_id,
        timestamp=_ensure_utc(row.timestamp),
        evidence=json.loads(row.evidence_json),
        ml_scores=json.loads(row.ml_scores_json),
        ai_explanation=json.loads(row.ai_explanation_json),
        severity=row.severity,
        recommended_actions=json.loads(row.recommended_actions_json),
        created_at=_ensure_utc(row.created_at),
    )


async def generate_incident_report(incident_id: int, db: Session, owner_user_id: int) -> IncidentReportOut:
    """Create and persist a structured incident report combining ML evidence & explanation."""
    incident = (
        db.query(CorrelatedIncident)
        .filter(CorrelatedIncident.id == incident_id, CorrelatedIncident.owner_user_id == owner_user_id)
        .first()
    )
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Correlated incident #{incident_id} not found.",
        )

    explanation = await explain_event_or_incident(
        ExplainRequest(event_type="incident", event_id=incident.id),
        db,
        owner_user_id=owner_user_id,
    )

    evidence = {
        "correlation_key": incident.correlation_key,
        "user_id": incident.user_id,
        "source_ip": incident.source_ip,
        "window_start": _ensure_utc(incident.window_start).isoformat(),
        "window_end": _ensure_utc(incident.window_end).isoformat(),
        "summary": incident.summary,
        "timeline": json.loads(incident.timeline_json),
        "involved_events": json.loads(incident.involved_events_json),
    }

    score_breakdown = json.loads(incident.score_breakdown_json)
    ml_scores = {
        "combined_score": incident.combined_score,
        "layer_max_scores": score_breakdown.get("layer_max_scores", {}),
        "weights": score_breakdown.get("weights", {}),
        "multi_source_bonus": score_breakdown.get("multi_source_bonus", 0.0),
        "suspicious_sources": score_breakdown.get("suspicious_sources", []),
    }

    ai_explanation = {
        "what_was_detected": explanation.what_was_detected,
        "why_it_is_dangerous": explanation.why_it_is_dangerous,
        "severity": explanation.severity,
        "source": explanation.source,
    }

    report = IncidentReport(
        owner_user_id=owner_user_id,
        incident_id=incident.id,
        evidence_json=json.dumps(evidence),
        ml_scores_json=json.dumps(ml_scores),
        ai_explanation_json=json.dumps(ai_explanation),
        severity=incident.severity,
        recommended_actions_json=json.dumps(explanation.recommended_actions),
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return _report_to_schema(report)


def list_reports(db: Session, owner_user_id: int) -> List[IncidentReportOut]:
    rows = (
        db.query(IncidentReport)
        .filter(IncidentReport.owner_user_id == owner_user_id)
        .order_by(IncidentReport.created_at.desc(), IncidentReport.id.desc())
        .all()
    )
    return [_report_to_schema(r) for r in rows]


def get_report(report_id: int, db: Session, owner_user_id: int) -> IncidentReportOut:
    row = (
        db.query(IncidentReport)
        .filter(IncidentReport.id == report_id, IncidentReport.owner_user_id == owner_user_id)
        .first()
    )
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Report #{report_id} not found.")
    return _report_to_schema(row)


def build_report_pdf(report_id: int, db: Session, owner_user_id: int) -> bytes:
    """Render an IncidentReport into a polished PDF document using ReportLab."""
    report = get_report(report_id, db, owner_user_id=owner_user_id)

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=0.65 * inch,
        leftMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "CS_Title",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "CS_H2",
        parent=styles["Heading2"],
        fontSize=12.5,
        textColor=colors.HexColor("#1e3a8a"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "CS_Body",
        parent=styles["BodyText"],
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#1f2937"),
    )

    elements = []
    elements.append(Paragraph("CheckKar — Security Incident Report", title_style))
    elements.append(
        Paragraph(
            "<i>Check any link before you click • Educational beta assessment (predictions, not guarantees)</i>",
            body_style,
        )
    )
    elements.append(Spacer(1, 4))
    elements.append(
        Paragraph(
            f"<b>Report ID:</b> #{report.id} &nbsp;&nbsp;|&nbsp;&nbsp; "
            f"<b>Incident ID:</b> #{report.incident_id} &nbsp;&nbsp;|&nbsp;&nbsp; "
            f"<b>Severity:</b> {report.severity} &nbsp;&nbsp;|&nbsp;&nbsp; "
            f"<b>Generated:</b> {report.timestamp.strftime('%Y-%m-%d %H:%M UTC')}",
            body_style,
        )
    )
    elements.append(Spacer(1, 10))

    # Metadata & ML Scores Table
    elements.append(Paragraph("1. Incident Overview & ML Risk Scoring", h2_style))
    layer_scores = report.ml_scores.get("layer_max_scores", {})
    meta_rows = [
        ["Field", "Value"],
        ["Target User ID", str(report.evidence.get("user_id") or "N/A")],
        ["Primary Source IP", str(report.evidence.get("source_ip") or "N/A")],
        ["Combined Risk Score", f"{report.ml_scores.get('combined_score', 0):.2f} / 100"],
        [
            "Layer Max Scores",
            f"URL: {layer_scores.get('url', 0):.1f}% | Login: {layer_scores.get('login', 0):.1f}% | Network: {layer_scores.get('network', 0):.1f}%",
        ],
        ["Multi-Source Bonus", f"+{report.ml_scores.get('multi_source_bonus', 0):.1f}"],
        ["Rule Summary", str(report.evidence.get("summary", ""))],
    ]
    meta_table = Table(meta_rows, colWidths=[1.8 * inch, 5.2 * inch])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    elements.append(meta_table)

    # AI Explanation
    elements.append(Paragraph("2. Threat Explanation", h2_style))
    ai_exp = report.ai_explanation
    elements.append(
        Paragraph(
            f"<b>Source:</b> {ai_exp.get('source', 'template').upper()}<br/>"
            f"<b>What Was Detected:</b> {ai_exp.get('what_was_detected', '')}<br/><br/>"
            f"<b>Why It Is Dangerous:</b> {ai_exp.get('why_it_is_dangerous', '')}",
            body_style,
        )
    )

    # Chronological Timeline
    elements.append(Paragraph("3. Chronological Evidence Timeline", h2_style))
    tl_rows = [["Timestamp (UTC)", "Layer", "Risk", "Summary"]]
    for item in report.evidence.get("timeline", []):
        tl_rows.append(
            [
                str(item.get("timestamp", ""))[:19].replace("T", " "),
                str(item.get("event_type", "")).upper(),
                f"{float(item.get('risk_score', 0)):.1f}%",
                Paragraph(str(item.get("summary", "")), body_style),
            ]
        )
    tl_table = Table(tl_rows, colWidths=[1.45 * inch, 0.75 * inch, 0.65 * inch, 4.15 * inch])
    tl_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e3a8a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    elements.append(tl_table)

    # Recommended Actions
    elements.append(Paragraph("4. Recommended Remediation Actions", h2_style))
    for idx, action in enumerate(report.recommended_actions, start=1):
        elements.append(Paragraph(f"{idx}. {action}", body_style))
        elements.append(Spacer(1, 3))

    doc.build(elements)
    pdf_bytes = buffer.getvalue()
    buffer.close()
    return pdf_bytes
