"""Network Log CSV validation and ML + behavioral threat detection service."""

from __future__ import annotations

import io
import ipaddress
import json
from collections import Counter
from datetime import datetime
from typing import Any, Dict, List, Optional

import pandas as pd
from fastapi import HTTPException, UploadFile, status
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import NetworkAnalysisLog, utc_now
from app.schemas import NetworkAnalyzeResponse, NetworkRowFinding
from app.services.model_loader import registry
from ml.feature_extractors import (
    HIGH_RISK_PORTS,
    NETWORK_FEATURE_NAMES,
    REQUIRED_NETWORK_COLUMNS,
    extract_network_features,
)


def _validate_ip(val: str, col_name: str, row_idx: int) -> str:
    cleaned = str(val).strip()
    try:
        ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Row {row_idx}: invalid IP address in '{col_name}': '{cleaned}'",
        ) from exc
    return cleaned


def _detect_row_threats(feat_row: pd.Series, dst_port: int, bytes_val: int, ml_prob: float) -> List[str]:
    threats: List[str] = []
    if feat_row["src_unique_dst_ports"] >= 4:
        threats.append("port_scan")
    if bytes_val >= 500_000 or feat_row["bytes_zscore"] >= 2.0 or feat_row["bytes_per_sec"] >= 250_000:
        threats.append("traffic_spike")
    if feat_row["src_dst_port_repeat_count"] >= 4:
        threats.append("repeated_attempts")
    if dst_port in HIGH_RISK_PORTS or (feat_row["is_uncommon_port"] >= 1.0 and ml_prob >= 0.5):
        threats.append("unusual_port")
    return threats


def _build_explanation(threats: List[str], feat_row: pd.Series, dst_port: int, bytes_val: int, ml_prob: float) -> str:
    if not threats and ml_prob < 0.5:
        return "Traffic matches normal network baseline."

    parts: List[str] = []
    if "port_scan" in threats:
        parts.append(f"Source contacted {int(feat_row['src_unique_dst_ports'])} distinct ports")
    if "repeated_attempts" in threats:
        parts.append(f"{int(feat_row['src_dst_port_repeat_count'])} repeated connections to port {dst_port}")
    if "traffic_spike" in threats:
        parts.append(f"High byte transfer ({bytes_val:,} bytes)")
    if "unusual_port" in threats:
        parts.append(f"Unusual/high-risk destination port {dst_port}")
    if not parts:
        parts.append(f"ML model flagged anomalous flow pattern ({ml_prob * 100:.1f}% risk)")
    return "; ".join(parts) + "."


def analyze_network_dataframe(
    df: pd.DataFrame,
    filename: str,
    db: Session,
    user_id: Optional[str] = None,
    source_ip: Optional[str] = None,
    created_at: Optional[datetime] = None,
    owner_user_id: Optional[int] = None,
) -> NetworkAnalyzeResponse:
    """Validate a parsed network DataFrame, run ML + behavioral rules, and persist summary."""
    if registry.network_bundle is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Network log model is not loaded. Run training scripts first.",
        )

    df = df.copy()
    df.columns = [str(c).strip().lower() for c in df.columns]
    missing_cols = [col for col in REQUIRED_NETWORK_COLUMNS if col not in df.columns]
    if missing_cols:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Missing required CSV columns: {missing_cols}. Required: {REQUIRED_NETWORK_COLUMNS}",
        )

    if len(df) == 0:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="CSV contains headers but no data rows.")
    if df[REQUIRED_NETWORK_COLUMNS].isna().any().any():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="CSV contains missing/null values in required columns.",
        )

    for idx, row in df.iterrows():
        row_num = int(idx) + 1
        _validate_ip(row["src_ip"], "src_ip", row_num)
        _validate_ip(row["dst_ip"], "dst_ip", row_num)
        try:
            port = int(row["dst_port"])
            byte_cnt = int(row["bytes"])
            dur = float(row["duration"])
        except (TypeError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Row {row_num}: dst_port, bytes, and duration must be numeric.",
            ) from exc
        if not (0 <= port <= 65535):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Row {row_num}: dst_port {port} out of range (0-65535).",
            )
        if byte_cnt < 0 or dur < 0:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Row {row_num}: bytes and duration must be non-negative.",
            )

    bundle = registry.network_bundle
    clf = bundle["model"]
    feature_names: List[str] = bundle.get("feature_names", NETWORK_FEATURE_NAMES)

    X = extract_network_features(df)[feature_names]
    probs = clf.predict_proba(X)[:, 1]

    findings: List[NetworkRowFinding] = []
    threat_counter: Counter[str] = Counter(
        {"port_scan": 0, "traffic_spike": 0, "repeated_attempts": 0, "unusual_port": 0}
    )
    src_ip_threats: Dict[str, Dict[str, Any]] = {}

    for idx, row in df.iterrows():
        i = int(idx)
        feat_row = X.iloc[i]
        ml_prob = float(probs[i])
        dst_port = int(row["dst_port"])
        bytes_val = int(row["bytes"])

        threats = _detect_row_threats(feat_row, dst_port, bytes_val, ml_prob)
        is_malicious = bool(ml_prob >= 0.5 or len(threats) > 0)
        risk_score = round(
            min(100.0, max(ml_prob * 100.0, 72.0 if threats else ml_prob * 100.0)),
            2,
        )
        prediction = "malicious" if is_malicious else "normal"
        explanation = _build_explanation(threats, feat_row, dst_port, bytes_val, ml_prob)

        if is_malicious:
            for t in threats:
                threat_counter[t] += 1
            src = str(row["src_ip"]).strip()
            entry = src_ip_threats.setdefault(
                src, {"src_ip": src, "malicious_flows": 0, "threat_types": set()}
            )
            entry["malicious_flows"] += 1
            entry["threat_types"].update(threats)

        findings.append(
            NetworkRowFinding(
                row_index=i + 1,
                timestamp=str(row["timestamp"]),
                src_ip=str(row["src_ip"]).strip(),
                dst_ip=str(row["dst_ip"]).strip(),
                dst_port=dst_port,
                protocol=str(row["protocol"]).strip().upper(),
                bytes=bytes_val,
                duration=float(row["duration"]),
                flags=str(row["flags"]).strip().upper(),
                prediction=prediction,
                risk_score=risk_score,
                threat_types=threats,
                explanation=explanation,
            )
        )

    flagged_rows = [f for f in findings if f.prediction == "malicious"]
    flagged_source_ips = [
        {
            "src_ip": item["src_ip"],
            "malicious_flows": item["malicious_flows"],
            "threat_types": sorted(item["threat_types"]),
        }
        for item in sorted(src_ip_threats.values(), key=lambda x: x["malicious_flows"], reverse=True)
    ]

    if flagged_rows:
        overall_risk = round(max(f.risk_score for f in flagged_rows), 2)
        malicious_ratio = len(flagged_rows) / max(1, len(findings))
        if overall_risk >= 85.0 or malicious_ratio >= 0.4:
            severity = "critical"
        elif overall_risk >= 65.0:
            severity = "high"
        else:
            severity = "medium"
    else:
        overall_risk = round(max((f.risk_score for f in findings), default=0.0), 2)
        severity = "low"

    effective_source_ip = source_ip or (flagged_source_ips[0]["src_ip"] if flagged_source_ips else None)
    threat_breakdown = dict(threat_counter)

    safe_filename = (filename or "upload.csv").strip()[:255] or "upload.csv"
    log_entry = NetworkAnalysisLog(
        owner_user_id=owner_user_id,
        filename=safe_filename,
        total_rows=len(findings),
        malicious_rows=len(flagged_rows),
        risk_score=overall_risk,
        severity=severity,
        user_id=user_id,
        source_ip=effective_source_ip,
        flagged_source_ips_json=json.dumps(flagged_source_ips),
        summary_json=json.dumps({"threat_breakdown": threat_breakdown, "flagged_source_ips": flagged_source_ips}),
        created_at=created_at or utc_now(),
    )
    db.add(log_entry)
    db.commit()
    db.refresh(log_entry)

    return NetworkAnalyzeResponse(
        id=log_entry.id,
        filename=filename,
        total_rows=len(findings),
        malicious_rows=len(flagged_rows),
        normal_rows=len(findings) - len(flagged_rows),
        risk_score=overall_risk,
        severity=severity,
        user_id=user_id,
        source_ip=effective_source_ip,
        threat_breakdown=threat_breakdown,
        flagged_source_ips=flagged_source_ips,
        flagged_rows=flagged_rows,
        rows=findings,
        model_version=registry.get_version("network_log"),
    )


ALLOWED_CSV_CONTENT_TYPES = {
    "text/csv",
    "application/csv",
    "application/vnd.ms-excel",
    "text/plain",
}


async def analyze_network_csv(
    file: UploadFile,
    db: Session,
    user_id: Optional[str] = None,
    source_ip: Optional[str] = None,
    owner_user_id: Optional[int] = None,
) -> NetworkAnalyzeResponse:
    """Safely validate and parse an uploaded CSV in memory (max 2 MB, 20,000 rows; never written to disk)."""
    filename = (file.filename or "uploaded_logs.csv").strip()
    if not filename.lower().endswith(".csv"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file must have a .csv extension.",
        )

    content_type = (file.content_type or "").split(";", 1)[0].strip().lower()
    if not content_type or content_type not in ALLOWED_CSV_CONTENT_TYPES:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail=f"Unsupported content type '{content_type or 'unknown'}'. Upload a valid text/csv file.",
        )

    settings = get_settings()
    max_bytes = settings.max_csv_upload_mb * 1024 * 1024
    # Stream-read at most max_bytes + 1 so oversized uploads fail fast without exhausting RAM
    chunks: List[bytes] = []
    total_read = 0
    while True:
        chunk = await file.read(65536)
        if not chunk:
            break
        total_read += len(chunk)
        if total_read > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"CSV exceeds maximum allowed size of {settings.max_csv_upload_mb} MB.",
            )
        chunks.append(chunk)

    raw_bytes = b"".join(chunks)
    if len(raw_bytes) == 0:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded CSV file is empty.")
    if b"\x00" in raw_bytes:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid binary null bytes inside CSV upload.")

    try:
        raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="CSV must be valid UTF-8 text.") from exc

    max_rows = settings.max_csv_rows
    try:
        df = pd.read_csv(io.BytesIO(raw_bytes), nrows=max_rows + 1)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unable to parse CSV file: {exc}",
        ) from exc

    if len(df) > max_rows:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"CSV exceeds maximum allowed {max_rows:,} rows.",
        )

    return analyze_network_dataframe(
        df,
        filename=filename,
        db=db,
        user_id=user_id,
        source_ip=source_ip,
        owner_user_id=owner_user_id,
    )
