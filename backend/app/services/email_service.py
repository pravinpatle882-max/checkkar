"""Pluggable email notification service for email verification and password reset."""

from __future__ import annotations

import smtplib
from email.message import EmailMessage
from typing import Dict, List, Protocol

from app.config import get_settings
from app.logging_config import get_logger

logger = get_logger("email")

# In-memory dev/test outbox (cleared by tests; never populated in production)
_DEV_OUTBOX: List[Dict[str, str]] = []


class EmailProvider(Protocol):
    """Protocol for pluggable verification and reset email senders."""

    def send(self, to_email: str, subject: str, body: str) -> None: ...


class ConsoleEmailProvider:
    """Development email provider that logs links safely to console/outbox."""

    def send(self, to_email: str, subject: str, body: str) -> None:
        settings = get_settings()
        masked = to_email.split("@", 1)[0][:2] + "***@" + to_email.split("@", 1)[-1]
        if not settings.is_production:
            _DEV_OUTBOX.append({"to": to_email, "subject": subject, "body": body})
            if len(_DEV_OUTBOX) > 50:
                del _DEV_OUTBOX[:-50]
            logger.info("DEV EMAIL [%s] to %s: %s", subject, masked, body)
        else:
            logger.info("Email dispatched [%s] to %s", subject, masked)


class SMTPEmailProvider:
    """Production SMTP email provider configured via SMTP_* settings in .env."""

    def send(self, to_email: str, subject: str, body: str) -> None:
        settings = get_settings()
        missing = []
        if not settings.smtp_host.strip():
            missing.append("SMTP_HOST")
        if not settings.smtp_user.strip():
            missing.append("SMTP_USER")
        if not settings.smtp_password.strip():
            missing.append("SMTP_PASSWORD")
        if not settings.smtp_from.strip():
            missing.append("SMTP_FROM")
        if missing:
            raise RuntimeError(
                "EMAIL_BACKEND=smtp is selected, but required SMTP settings are missing: "
                + ", ".join(missing)
            )

        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = settings.smtp_from
        msg["To"] = to_email
        msg.set_content(body)
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=8) as server:
            server.starttls()
            server.login(settings.smtp_user, settings.smtp_password)
            server.send_message(msg)


def get_email_provider() -> EmailProvider:
    settings = get_settings()
    backend = settings.email_backend.strip().lower()
    if backend == "smtp":
        if not settings.smtp_host.strip():
            raise RuntimeError(
                "EMAIL_BACKEND=smtp is configured without SMTP_HOST. "
                "Configure SMTP_HOST/SMTP_USER/SMTP_PASSWORD/SMTP_FROM or enable ADMIN_APPROVAL_MODE=on."
            )
        return SMTPEmailProvider()
    if backend == "console":
        return ConsoleEmailProvider()
    raise ValueError(f"Unsupported EMAIL_BACKEND='{settings.email_backend}'. Use 'console' or 'smtp'.")


def get_dev_outbox() -> List[Dict[str, str]]:
    """Return captured dev/test emails (only populated in non-production environments)."""
    return list(_DEV_OUTBOX)


def clear_dev_outbox() -> None:
    _DEV_OUTBOX.clear()


def send_verification_email(to_email: str, username: str, token: str) -> None:
    settings = get_settings()
    app_label = settings.app_name or "CheckKar"
    link = f"{settings.frontend_url.rstrip('/')}/verify-email?token={token}"
    body = (
        f"Hello {username},\n\n"
        f"Verify your {app_label} account using this single-use link (expires in 24 hours):\n"
        f"{link}\n"
    )
    get_email_provider().send(to_email, f"Verify your {app_label} email", body)


def send_password_reset_email(to_email: str, username: str, token: str) -> None:
    settings = get_settings()
    app_label = settings.app_name or "CheckKar"
    link = f"{settings.frontend_url.rstrip('/')}/reset-password?token={token}"
    body = (
        f"Hello {username},\n\n"
        f"Reset your {app_label} password using this single-use link (expires in 30 minutes):\n"
        f"{link}\n"
    )
    get_email_provider().send(to_email, f"Reset your {app_label} password", body)
