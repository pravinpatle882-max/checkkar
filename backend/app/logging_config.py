"""Structured JSON logging with strict redaction of secrets, tokens, passwords, and URL query strings."""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

from ml.feature_extractors import get_registered_domain

_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
_APIKEY_RE = re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b")
_KV_SECRET_RE = re.compile(
    r"((?:password|passwd|pwd|secret|token|api_key|apikey|gemini_api_key|authorization|cookie)\s*[:=]\s*)([^\s,;'\"]+)",
    re.IGNORECASE,
)


def _redact_url_match(match: re.Match[str]) -> str:
    raw_url = match.group(0)
    try:
        host = (urlparse(raw_url).hostname or "").lower()
    except ValueError:
        host = ""
    if not host:
        return "[domain:unknown]"
    reg = get_registered_domain(host)
    return f"[domain:{reg}]"


def sanitize_log_text(text: str) -> str:
    """Strip secrets, tokens, passwords, and full URLs (keeping registered domain only)."""
    if not text:
        return ""
    cleaned = _APIKEY_RE.sub("[REDACTED_KEY]", text)
    cleaned = _JWT_RE.sub("[REDACTED_JWT]", cleaned)
    cleaned = _BEARER_RE.sub(r"\1[REDACTED_TOKEN]", cleaned)
    cleaned = _KV_SECRET_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _URL_RE.sub(_redact_url_match, cleaned)
    return cleaned


class SanitizingLogFilter(logging.Filter):
    """Logging filter that scrubs sensitive data before records leave the process."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            record.msg = sanitize_log_text(rendered)
            record.args = ()
        except Exception:
            pass
        return True


class StructuredJsonFormatter(logging.Formatter):
    """Emit structured single-line JSON logs for SOC / audit ingestion."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": sanitize_log_text(record.getMessage()),
        }
        event_extra = getattr(record, "event_data", None)
        if isinstance(event_extra, dict):
            safe_extra = {}
            for k, v in event_extra.items():
                if any(s in str(k).lower() for s in ("password", "token", "secret", "key", "cookie")):
                    safe_extra[k] = "[REDACTED]"
                elif isinstance(v, str):
                    safe_extra[k] = sanitize_log_text(v)
                else:
                    safe_extra[k] = v
            payload["data"] = safe_extra
        return json.dumps(payload, default=str)


def configure_logging() -> None:
    """Configure sanitized structured JSON logging to stdout and suppress verbose HTTP URL logs."""
    root = logging.getLogger("cybershield")
    root.setLevel(logging.INFO)
    if not root.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(StructuredJsonFormatter())
        handler.addFilter(SanitizingLogFilter())
        root.addHandler(handler)
    root.propagate = False

    # Prevent httpx from logging full request URLs containing API keys or query strings
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


def init_sentry(dsn: str, environment: str = "development", traces_sample_rate: float = 0.1) -> bool:
    """Initialize Sentry SDK cleanly when SENTRY_DSN is set (PII and secret scrubbing enabled)."""
    cleaned = (dsn or "").strip()
    if not cleaned:
        return False

    import sentry_sdk

    def _scrub_event(event: dict, _hint: dict) -> Optional[dict]:
        req = event.get("request")
        if isinstance(req, dict):
            req.pop("cookies", None)
            headers = req.get("headers")
            if isinstance(headers, dict):
                for key in list(headers.keys()):
                    if key.lower() in ("authorization", "cookie", "x-csrf-token"):
                        headers[key] = "[REDACTED]"
            if isinstance(req.get("url"), str):
                req["url"] = sanitize_log_text(req["url"])
        return event

    sentry_sdk.init(
        dsn=cleaned,
        environment=environment,
        traces_sample_rate=traces_sample_rate,
        send_default_pii=False,
        before_send=_scrub_event,
    )
    get_logger("observability").info("Sentry error monitoring initialized (environment=%s)", environment)
    return True


def get_logger(name: str) -> logging.Logger:
    """Return a sanitized child logger under `cybershield`."""
    configure_logging()
    return logging.getLogger(f"cybershield.{name}")
