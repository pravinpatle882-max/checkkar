"""AI Explanation service using Gemini REST API with deterministic template fallback.

SECURITY NOTE:
    Only pre-computed ML outputs (scores, feature contributions, reasons, timeline)
    are sent to Gemini. Gemini never decides whether an input is malicious.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Tuple

import httpx
from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import CorrelatedIncident, LoginAnalysisLog, NetworkAnalysisLog, UrlScanLog
from app.schemas import ExplainRequest, ExplainResponse

logger = logging.getLogger(__name__)


def _load_target_ml_payload(
    event_type: str,
    event_id: int,
    db: Session,
) -> Tuple[str, Dict[str, Any]]:
    """Fetch ML outputs for the requested event or correlated incident."""
    if event_type == "url":
        row = db.query(UrlScanLog).filter(UrlScanLog.id == event_id).first()
        if not row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"URL scan #{event_id} not found.")
        contribs = json.loads(row.top_contributions_json)
        return row.severity.title(), {
            "event_type": "url",
            "classification": row.label,
            "risk_percentage": row.risk_percentage,
            "severity": row.severity.title(),
            "top_5_contributions": contribs,
            "user_id": row.user_id,
            "source_ip": row.source_ip,
        }

    if event_type == "login":
        row = db.query(LoginAnalysisLog).filter(LoginAnalysisLog.id == event_id).first()
        if not row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Login analysis #{event_id} not found.")
        reasons = json.loads(row.reasons_json)
        return row.severity.title(), {
            "event_type": "login",
            "anomaly_flag": row.anomaly_flag,
            "risk_score": row.risk_score,
            "severity": row.severity.title(),
            "features": {
                "hour_of_day": row.hour_of_day,
                "failed_attempts_10m": row.failed_attempts_10m,
                "new_device": row.new_device,
                "new_country": row.new_country,
                "distance_from_usual_km": row.distance_from_usual_km,
                "login_frequency": row.login_frequency,
            },
            "reasons": reasons,
            "user_id": row.user_id,
            "source_ip": row.source_ip,
        }

    if event_type == "network":
        row = db.query(NetworkAnalysisLog).filter(NetworkAnalysisLog.id == event_id).first()
        if not row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Network analysis #{event_id} not found.")
        summary = json.loads(row.summary_json)
        return row.severity.title(), {
            "event_type": "network",
            "filename": row.filename,
            "total_rows": row.total_rows,
            "malicious_rows": row.malicious_rows,
            "risk_score": row.risk_score,
            "severity": row.severity.title(),
            "threat_breakdown": summary.get("threat_breakdown", {}),
            "flagged_source_ips": summary.get("flagged_source_ips", []),
            "user_id": row.user_id,
            "source_ip": row.source_ip,
        }

    if event_type == "incident":
        row = db.query(CorrelatedIncident).filter(CorrelatedIncident.id == event_id).first()
        if not row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Incident #{event_id} not found.")
        return row.severity, {
            "event_type": "correlated_incident",
            "incident_id": row.id,
            "user_id": row.user_id,
            "source_ip": row.source_ip,
            "combined_score": row.combined_score,
            "severity": row.severity,
            "summary": row.summary,
            "score_breakdown": json.loads(row.score_breakdown_json),
            "timeline": json.loads(row.timeline_json),
        }

    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Unsupported event_type '{event_type}'.")


def _build_template_explanation(
    target_type: str,
    target_id: int,
    severity: str,
    ml_payload: Dict[str, Any],
) -> ExplainResponse:
    """Construct a deterministic explanation from ML features, contributions, and reasons."""
    if target_type == "url":
        label = ml_payload["classification"]
        risk = ml_payload["risk_percentage"]
        contribs = ml_payload.get("top_5_contributions", [])
        top_risk_factors = [c for c in contribs if c.get("impact") == "increases_risk"][:3]
        factor_text = (
            ", ".join(f"{c['label']} (value={c['value']}, +{c['contribution']}%)" for c in top_risk_factors)
            or "overall lexical structure"
        )
        if label == "phishing":
            what = f"The Random Forest URL detector classified this URL as PHISHING with {risk:.1f}% risk."
            why = f"Key risk-increasing lexical indicators include {factor_text}, patterns frequently seen in credential-harvesting links."
            actions = [
                "Block the domain/URL at the secure web gateway and email filter.",
                "Do not visit or submit credentials on the flagged URL.",
                "Search proxy logs for any users who clicked this link and force password resets if accessed.",
            ]
        else:
            what = f"The Random Forest URL detector classified this URL as LEGITIMATE ({risk:.1f}% risk)."
            why = "Feature contributions indicate benign domain structure without strong phishing indicators."
            actions = [
                "No immediate containment required; continue passive monitoring.",
                "Verify domain ownership only if unexpected authentication prompts appear.",
            ]

    elif target_type == "login":
        risk = ml_payload["risk_score"]
        reasons = ml_payload.get("reasons", [])
        reasons_text = "; ".join(reasons[:3]) if reasons else "baseline behavioral deviation"
        if ml_payload.get("anomaly_flag"):
            what = f"The Isolation Forest + rule engine flagged a suspicious login event (risk score {risk:.1f}/100)."
            why = f"Triggered signals: {reasons_text}. Combined behavioral deviation suggests potential account takeover or brute-force activity."
            actions = [
                "Invalidate active user sessions and require immediate MFA step-up verification.",
                "Temporarily lock or rate-limit the account if failed attempts continue.",
                "Verify recent IP geolocation and device fingerprint directly with the account owner.",
            ]
        else:
            what = f"Login behavior evaluated as normal (risk score {risk:.1f}/100)."
            why = f"Observed context ({reasons_text}) remains within normal user baseline thresholds."
            actions = [
                "Allow access under standard session monitoring.",
            ]

    elif target_type == "network":
        mal_rows = ml_payload["malicious_rows"]
        total_rows = ml_payload["total_rows"]
        breakdown = ml_payload.get("threat_breakdown", {})
        active_threats = [f"{k.replace('_', ' ')} ({v})" for k, v in breakdown.items() if v > 0]
        threat_text = ", ".join(active_threats) if active_threats else "anomalous flow behavior"
        if mal_rows > 0:
            what = f"Network log analyzer detected {mal_rows} malicious flow(s) out of {total_rows} records (risk {ml_payload['risk_score']:.1f}%)."
            why = f"Observed attack signatures: {threat_text}. These patterns indicate reconnaissance, brute-force attempts, C2 communication, or data exfiltration."
            actions = [
                "Isolate or rate-limit the flagged source IP(s) at the perimeter firewall.",
                "Inspect destination hosts and unusual ports for unauthorized shells or lateral movement.",
                "Review outbound byte spikes for potential sensitive data exfiltration.",
            ]
        else:
            what = f"All {total_rows} network flows evaluated as normal baseline traffic."
            why = "No port scans, brute-force bursts, traffic spikes, or high-risk backdoor ports were observed."
            actions = ["Maintain standard firewall and NetFlow logging."]

    else:  # correlated_incident
        score = ml_payload["combined_score"]
        breakdown = ml_payload.get("score_breakdown", {})
        sources = ", ".join(s.upper() for s in breakdown.get("suspicious_sources", [])) or "multiple layers"
        timeline = ml_payload.get("timeline", [])
        steps_desc = " -> ".join(f"{t['event_type'].upper()} ({t['risk_score']:.0f}%)" for t in timeline[:5])
        what = f"Correlated {severity} multi-layer incident detected across {sources} (combined risk {score:.1f}/100)."
        why = (
            f"Chronological attack chain ({steps_desc}) shows coordinated threat progression "
            f"linked by user_id/source_ip within {breakdown.get('window_minutes', 30)} minutes, "
            f"indicating elevated compromise likelihood compared to isolated alerts."
        )
        actions = [
            "Contain the affected user account (revoke tokens, reset credentials, enforce hardware/app MFA).",
            "Block the correlated source IP across firewall, VPN, and web proxy controls.",
            "Quarantine any internal host exhibiting anomalous outbound traffic or C2 port usage.",
            "Preserve correlated timeline logs and generate a formal incident report for SOC review.",
        ]

    return ExplainResponse(
        target_type=target_type,
        target_id=target_id,
        what_was_detected=what,
        why_it_is_dangerous=why,
        severity=severity,
        recommended_actions=actions,
        source="template",
    )


async def _call_gemini(ml_payload: Dict[str, Any], severity: str) -> Dict[str, Any] | None:
    """Call Gemini REST API with strict 8-second timeout; return parsed JSON or None on failure."""
    settings = get_settings()
    api_key = (settings.gemini_api_key or "").strip()
    if not api_key:
        return None

    url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{settings.gemini_model}:generateContent?key={api_key}"
    )

    system_prompt = (
        "You are a SOC cybersecurity analyst assistant. You are given ONLY pre-computed ML "
        "detection outputs (scores, feature contributions, reasons, and timeline). "
        "Do NOT re-classify whether the event is malicious—accept the ML classification and severity as fixed. "
        "Return a valid JSON object with exactly these keys: "
        "`what_was_detected` (string), `why_it_is_dangerous` (string), `severity` (string), "
        "`recommended_actions` (array of 3-5 concise actionable strings)."
    )

    body = {
        "contents": [
            {
                "role": "user",
                "parts": [
                    {
                        "text": (
                            f"{system_prompt}\n\n"
                            f"Pre-computed ML Output (fixed severity={severity}):\n"
                            f"{json.dumps(ml_payload, indent=2)}"
                        )
                    }
                ],
            }
        ],
        "generationConfig": {
            "temperature": 0.2,
            "responseMimeType": "application/json",
        },
    }

    try:
        async with httpx.AsyncClient(timeout=settings.gemini_timeout_seconds) as client:
            resp = await client.post(url, json=body)
            resp.raise_for_status()
            data = resp.json()

        text = data["candidates"][0]["content"]["parts"][0]["text"]
        parsed = json.loads(text)
        required_keys = {"what_was_detected", "why_it_is_dangerous", "severity", "recommended_actions"}
        if not required_keys.issubset(parsed.keys()):
            return None
        if not isinstance(parsed["recommended_actions"], list) or len(parsed["recommended_actions"]) == 0:
            return None
        return parsed
    except Exception as exc:
        logger.warning("Gemini API call failed or timed out; falling back to template: %s", exc)
        return None


async def explain_event_or_incident(req: ExplainRequest, db: Session) -> ExplainResponse:
    """Generate a structured explanation via Gemini API with automatic template fallback."""
    if req.incident_id is not None:
        target_type = "incident"
        target_id = req.incident_id
    elif req.event_id is not None:
        target_type = req.event_type
        target_id = req.event_id
    else:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Provide `event_id` (with `event_type`) or `incident_id`.",
        )

    severity, ml_payload = _load_target_ml_payload(target_type, target_id, db)

    gemini_result = await _call_gemini(ml_payload, severity)
    if gemini_result is not None:
        return ExplainResponse(
            target_type=target_type,
            target_id=target_id,
            what_was_detected=str(gemini_result["what_was_detected"]),
            why_it_is_dangerous=str(gemini_result["why_it_is_dangerous"]),
            severity=severity,
            recommended_actions=[str(a) for a in gemini_result["recommended_actions"]],
            source="gemini",
        )

    return _build_template_explanation(target_type, target_id, severity, ml_payload)
