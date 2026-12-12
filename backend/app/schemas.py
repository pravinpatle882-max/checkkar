"""Pydantic request/response schemas and strict input validators."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, field_validator

FORBIDDEN_URL_SCHEMES = ("javascript:", "data:", "vbscript:", "file:")
VALID_HOST_CHARS = re.compile(r"^[A-Za-z0-9.\-_:\[\]/?=&#%@+~!*(),;$']+$")
EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
USERNAME_REGEX = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")

COMMON_PASSWORDS = {
    "password",
    "password123",
    "password1234",
    "1234567890",
    "123456789012",
    "qwerty12345",
    "qwertyuiop",
    "admin12345",
    "administrator",
    "letmein123",
    "welcome123",
    "changeme123",
    "cybershield",
    "cybershield123",
    "iloveyou12",
    "passw0rd123",
    "0000000000",
    "1111111111",
    "abcdefghij",
    "abc1234567",
}


def validate_strong_password(password: str) -> str:
    """Enforce >= 10 chars and reject well-known weak/common passwords."""
    if len(password) < 10:
        raise ValueError("Password must be at least 10 characters long.")
    lower = password.strip().lower()
    if lower in COMMON_PASSWORDS:
        raise ValueError("Password is too common. Choose a less predictable passphrase.")
    if len(set(password)) <= 2:
        raise ValueError("Password must not consist of repeated single characters.")
    return password


def _validate_optional_ip(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    try:
        ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: '{cleaned}'") from exc
    return cleaned


def _validate_optional_user_id(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if len(cleaned) > 128 or any(ord(ch) < 32 for ch in cleaned):
        raise ValueError("Invalid user_id.")
    return cleaned


# ---------------------------------------------------------------------------
# System & Auth Schemas
# ---------------------------------------------------------------------------

class HealthResponse(BaseModel):
    """Health check response indicating overall status, loaded models, DB status, and feed availability."""

    status: Literal["healthy", "degraded"]
    environment: str
    models_loaded: Dict[str, bool]
    model_versions: Dict[str, str] = {}
    database_connected: bool = True
    threat_feed_loaded: bool = False
    threat_feed_count: int = 0


class AuthRegisterRequest(BaseModel):
    """Register a new platform user."""

    username: str = Field(..., min_length=3, max_length=64)
    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=10, max_length=128)

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str) -> str:
        cleaned = value.strip()
        if not USERNAME_REGEX.match(cleaned):
            raise ValueError("Username must be 3-64 chars (letters, numbers, '.', '_', '-').")
        return cleaned

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not EMAIL_REGEX.match(cleaned):
            raise ValueError("Invalid email address.")
        return cleaned

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        return validate_strong_password(value)


class AuthLoginRequest(BaseModel):
    """Authenticate an existing user by username or email."""

    username_or_email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)

    @field_validator("username_or_email")
    @classmethod
    def clean_identifier(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("username_or_email cannot be empty.")
        return cleaned


class UserOut(BaseModel):
    """Public user representation (never includes hashed_password)."""

    id: int
    username: str
    email: str
    role: str
    is_active: bool = True
    email_verified: bool = False
    created_at: datetime


class UserApprovalResponse(BaseModel):
    """Admin response after approving a pending beta account."""

    status: Literal["approved"] = "approved"
    message: str
    user: UserOut


class AuthResponse(BaseModel):
    """Authentication response; tokens live in httpOnly Secure SameSite=Lax cookies."""

    token_type: Literal["cookie", "bearer"] = "cookie"
    access_token: Optional[str] = None
    message: str = "Authenticated"
    user: UserOut


class EmailVerifyRequest(BaseModel):
    token: str = Field(..., min_length=16, max_length=256)


class ResendVerificationRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=255)


class ForgotPasswordRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=255)


class ResetPasswordRequest(BaseModel):
    token: str = Field(..., min_length=16, max_length=256)
    new_password: str = Field(..., min_length=10, max_length=128)

    @field_validator("new_password")
    @classmethod
    def check_new_password(cls, value: str) -> str:
        return validate_strong_password(value)


# ---------------------------------------------------------------------------
# Stage 1 Detection Schemas (with Stage 2 linking fields)
# ---------------------------------------------------------------------------

class UrlScanRequest(BaseModel):
    """Input payload for static phishing URL analysis."""

    url: str = Field(..., min_length=3, max_length=2048, description="URL string to inspect statically.")
    user_id: Optional[str] = Field(None, max_length=128, description="Optional user identifier for correlation.")
    source_ip: Optional[str] = Field(None, max_length=64, description="Optional source IP for correlation.")

    @field_validator("url")
    @classmethod
    def validate_url_string(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("URL cannot be empty or whitespace.")
        if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
            raise ValueError("URL must not contain whitespace or control characters.")
        lower = cleaned.lower()
        if lower.startswith(FORBIDDEN_URL_SCHEMES):
            raise ValueError("Unsupported or unsafe URL scheme.")
        if "." not in cleaned and not lower.startswith(("http://", "https://")):
            raise ValueError("Input must be a valid URL or domain string.")
        if not VALID_HOST_CHARS.match(cleaned):
            raise ValueError("URL contains invalid characters.")
        return cleaned

    @field_validator("user_id")
    @classmethod
    def check_user_id(cls, value: Optional[str]) -> Optional[str]:
        return _validate_optional_user_id(value)

    @field_validator("source_ip")
    @classmethod
    def check_source_ip(cls, value: Optional[str]) -> Optional[str]:
        return _validate_optional_ip(value)


class FeatureContribution(BaseModel):
    """Single feature contribution toward phishing classification."""

    feature: str
    label: str
    value: float
    contribution: float
    impact: Literal["increases_risk", "decreases_risk"]


class UrlScanResponse(BaseModel):
    """Result of static phishing URL classification and explainability."""

    id: int
    url: str
    label: Literal["phishing", "legitimate"]
    verdict: Literal["Safe", "Suspicious", "Phishing"]
    verdict_display: str
    risk_percentage: float = Field(..., ge=0.0, le=100.0)
    ml_probability: float = Field(..., ge=0.0, le=100.0)
    rule_signals: List[str]
    data_sources: List[str]
    domain_age_days: Optional[int] = None
    confidence: float = Field(..., ge=0.0, le=100.0)
    severity: str
    user_id: Optional[str] = None
    source_ip: Optional[str] = None
    top_5_contributions: List[FeatureContribution]
    extracted_features: Dict[str, float]
    model_version: str = "2.1.0"


class FeedbackRequest(BaseModel):
    """User correction feedback for a URL scan result."""

    scan_id: int = Field(..., ge=1)
    user_says: Literal["safe", "phishing"]
    comment: Optional[str] = Field(None, max_length=1000)


class FeedbackResponse(BaseModel):
    """Persisted feedback confirmation."""

    id: int
    scan_id: int
    user_says: Literal["safe", "phishing"]
    comment: Optional[str] = None
    submitted_by: Optional[str] = None
    reviewed: bool = False
    reviewed_by: Optional[str] = None
    reviewed_at: Optional[datetime] = None
    created_at: datetime


class AdminFeedbackItem(BaseModel):
    """Admin review view of URL scan feedback paired with original scan verdict."""

    id: int
    scan_id: int
    url: str
    predicted_label: str
    predicted_risk: float
    user_says: Literal["safe", "phishing"]
    comment: Optional[str] = None
    submitted_by: Optional[str] = None
    reviewed: bool
    reviewed_by: Optional[str] = None
    reviewed_at: Optional[datetime] = None
    created_at: datetime


class FeedbackReviewRequest(BaseModel):
    """Admin approval/rejection payload for user scan feedback."""

    reviewed: bool = True
    user_says: Optional[Literal["safe", "phishing"]] = None


class LoginAnalyzeRequest(BaseModel):
    """Input payload for suspicious login detection."""

    hour_of_day: int = Field(..., ge=0, le=23, description="Login hour in 24h UTC/local time (0-23).")
    failed_attempts_10m: int = Field(..., ge=0, le=1000, description="Failed login attempts in past 10 minutes.")
    new_device: bool = Field(..., description="Whether login comes from an unrecognized device.")
    new_country: bool = Field(..., description="Whether login originates from a new country.")
    distance_from_usual_km: float = Field(..., ge=0.0, le=25000.0, description="Distance from usual location in km.")
    login_frequency: float = Field(..., ge=0.0, le=500.0, description="Observed logins in the past 24 hours.")
    user_id: Optional[str] = Field(None, max_length=128, description="Optional user identifier for correlation.")
    source_ip: Optional[str] = Field(None, max_length=64, description="Optional source IP for correlation.")

    @field_validator("user_id")
    @classmethod
    def check_user_id(cls, value: Optional[str]) -> Optional[str]:
        return _validate_optional_user_id(value)

    @field_validator("source_ip")
    @classmethod
    def check_source_ip(cls, value: Optional[str]) -> Optional[str]:
        return _validate_optional_ip(value)


class LoginAnalyzeResponse(BaseModel):
    """Result of suspicious login hybrid ML + rule analysis."""

    id: int
    risk_score: float = Field(..., ge=0.0, le=100.0)
    anomaly_flag: bool
    severity: Literal["low", "medium", "high", "critical"]
    ml_anomaly_score: float = Field(..., ge=0.0, le=100.0)
    rule_score: float = Field(..., ge=0.0, le=100.0)
    user_id: Optional[str] = None
    source_ip: Optional[str] = None
    reasons: List[str]
    model_version: str = "1.0.0"


class NetworkRowFinding(BaseModel):
    """Per-flow network log classification and threat indicators."""

    row_index: int
    timestamp: str
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    bytes: int
    duration: float
    flags: str
    prediction: Literal["normal", "malicious"]
    risk_score: float = Field(..., ge=0.0, le=100.0)
    threat_types: List[str]
    explanation: str


class NetworkAnalyzeResponse(BaseModel):
    """Summary and row-level detections for an uploaded network CSV."""

    id: int
    filename: str
    total_rows: int
    malicious_rows: int
    normal_rows: int
    risk_score: float = Field(..., ge=0.0, le=100.0)
    severity: str
    user_id: Optional[str] = None
    source_ip: Optional[str] = None
    threat_breakdown: Dict[str, int]
    flagged_source_ips: List[Dict[str, Any]]
    flagged_rows: List[NetworkRowFinding]
    rows: List[NetworkRowFinding]
    model_version: str = "1.0.0"


class ModelsMetricsResponse(BaseModel):
    """Evaluation metrics for all trained models."""

    models: Dict[str, Any]


# ---------------------------------------------------------------------------
# Stage 2 History, Dashboard, Alerts, Correlation, Explainability & Reports
# ---------------------------------------------------------------------------

class PaginatedResponse(BaseModel):
    """Generic paginated response container."""

    items: List[Dict[str, Any]]
    total: int
    page: int
    page_size: int
    total_pages: int


class DashboardSummaryResponse(BaseModel):
    """Aggregated telemetry summary for SOC dashboard."""

    total_scans: int
    threats_detected: int
    correlated_incidents: int
    severity_counts: Dict[str, int]
    threat_counts_by_type: Dict[str, int]
    trend_7_days: List[Dict[str, Any]]
    security_health_score: float = Field(..., ge=0.0, le=100.0)


class CorrelatedIncidentOut(BaseModel):
    """Structured correlated security incident."""

    id: int
    correlation_key: str
    user_id: Optional[str] = None
    source_ip: Optional[str] = None
    window_start: datetime
    window_end: datetime
    involved_events: List[Dict[str, Any]]
    timeline: List[Dict[str, Any]]
    score_breakdown: Dict[str, Any]
    combined_score: float
    severity: Literal["Low", "Medium", "High", "Critical"]
    summary: str
    created_at: datetime


class ExplainRequest(BaseModel):
    """Request AI/template explanation for a single event or correlated incident."""

    event_type: Literal["url", "login", "network", "incident"] = "incident"
    event_id: Optional[int] = Field(None, ge=1)
    incident_id: Optional[int] = Field(None, ge=1, description="Shortcut alias when explaining an incident.")


class ExplainResponse(BaseModel):
    """Fixed structured AI or template explanation."""

    target_type: str
    target_id: int
    what_was_detected: str
    why_it_is_dangerous: str
    severity: str
    recommended_actions: List[str]
    source: Literal["gemini", "template"]


class ReportGenerateRequest(BaseModel):
    """Request to generate and persist a formal incident report."""

    incident_id: int = Field(..., ge=1)


class IncidentReportOut(BaseModel):
    """Persisted incident report payload."""

    id: int
    incident_id: int
    timestamp: datetime
    evidence: Dict[str, Any]
    ml_scores: Dict[str, Any]
    ai_explanation: Dict[str, Any]
    severity: str
    recommended_actions: List[str]
    created_at: datetime
