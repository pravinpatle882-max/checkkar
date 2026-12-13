"""Hardened JWT cookie, refresh rotation, lockout, email verification/reset, and CSRF utilities."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

import bcrypt
from fastapi import Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from jwt import PyJWTError
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.database import SessionLocal, get_db
from app.logging_config import get_logger
from app.models import (
    AuthToken,
    CorrelatedIncident,
    IncidentReport,
    LoginAnalysisLog,
    NetworkAnalysisLog,
    RefreshToken,
    ScanFeedback,
    UrlScanLog,
    User,
    utc_now,
)
from app.schemas import AuthLoginRequest, AuthRegisterRequest, AuthResponse, UserOut, validate_strong_password
from app.services.email_service import send_password_reset_email, send_verification_email

logger = get_logger("auth")

ACCESS_COOKIE_NAME = "cybershield_access"
REFRESH_COOKIE_NAME = "cybershield_refresh"
CSRF_COOKIE_NAME = "cybershield_csrf"
CSRF_HEADER_NAME = "x-csrf-token"

bearer_scheme = HTTPBearer(auto_error=False)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def hash_password(password: str) -> str:
    """Hash a plaintext password using bcrypt."""
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against its bcrypt hash."""
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed_password.encode("utf-8"))
    except ValueError:
        return False


def create_access_token(user: User) -> str:
    """Create a short-lived signed JWT access token (default 15 minutes)."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    expire = now + timedelta(minutes=settings.access_token_expire_minutes)
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "role": user.role,
        "type": "access",
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    return jwt.encode(payload, settings.effective_jwt_secret, algorithm=settings.jwt_algorithm)


def issue_refresh_token(user: User, db: Session) -> str:
    """Create and persist a hashed refresh token for rotation/revocation."""
    settings = get_settings()
    raw = secrets.token_urlsafe(48)
    expires_at = utc_now() + timedelta(days=settings.refresh_token_expire_days)
    db.add(
        RefreshToken(
            user_id=user.id,
            token_hash=_hash_token(raw),
            expires_at=expires_at,
            revoked=False,
        )
    )
    db.commit()
    return raw


def _sign_csrf_token(raw_nonce: str) -> str:
    secret = get_settings().effective_csrf_secret.encode("utf-8")
    sig = hmac.new(secret, raw_nonce.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{raw_nonce}.{sig}"


def _verify_csrf_signature(token: str) -> bool:
    if "." not in token:
        return False
    nonce, sig = token.rsplit(".", 1)
    if not nonce or not sig:
        return False
    expected = _sign_csrf_token(nonce)
    return secrets.compare_digest(token, expected)


def set_auth_cookies(response: Response, access_token: str, refresh_token: str) -> str:
    """Set httpOnly Secure SameSite=Lax access/refresh cookies plus HMAC-signed double-submit CSRF cookie."""
    settings = get_settings()
    csrf_token = _sign_csrf_token(secrets.token_urlsafe(24))
    response.set_cookie(
        key=ACCESS_COOKIE_NAME,
        value=access_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        max_age=settings.access_token_expire_minutes * 60,
        path="/",
    )
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=refresh_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        max_age=settings.refresh_token_expire_days * 86400,
        path="/api/auth",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        secure=settings.cookie_secure,
        samesite="lax",
        max_age=settings.refresh_token_expire_days * 86400,
        path="/",
    )
    return csrf_token


def clear_auth_cookies(response: Response) -> None:
    """Clear authentication and CSRF cookies on logout."""
    settings = get_settings()
    for name, path in ((ACCESS_COOKIE_NAME, "/"), (REFRESH_COOKIE_NAME, "/api/auth"), (CSRF_COOKIE_NAME, "/")):
        response.delete_cookie(
            key=name,
            path=path,
            secure=settings.cookie_secure,
            samesite="lax",
        )


def _user_to_out(user: User) -> UserOut:
    return UserOut(
        id=user.id,
        username=user.username,
        email=user.email,
        role=user.role,
        is_active=bool(user.is_active),
        email_verified=bool(user.email_verified),
        created_at=user.created_at,
    )


def _create_single_use_auth_token(user: User, purpose: str, ttl_minutes: int, db: Session) -> str:
    raw = secrets.token_urlsafe(32)
    db.add(
        AuthToken(
            user_id=user.id,
            purpose=purpose,
            token_hash=_hash_token(raw),
            expires_at=utc_now() + timedelta(minutes=ttl_minutes),
            used=False,
        )
    )
    db.commit()
    return raw


def register_user(req: AuthRegisterRequest, db: Session, response: Response) -> AuthResponse:
    """Register a new user, enforcing optional invite-only admin approval mode or email verification."""
    settings = get_settings()
    if req.password.strip().lower() in (req.username.strip().lower(), req.email.split("@", 1)[0].lower()):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Password must not match your username or email address.",
        )

    existing = (
        db.query(User)
        .filter(or_(User.username == req.username, User.email == req.email))
        .first()
    )
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with that username or email already exists.",
        )

    approval_required = settings.admin_approval_enabled
    user = User(
        username=req.username,
        email=req.email,
        hashed_password=hash_password(req.password),
        role="analyst",
        is_active=not approval_required,
        email_verified=False,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    if approval_required:
        clear_auth_cookies(response)
        logger.info("User registered pending admin approval (user_id=%s)", user.id)
        return AuthResponse(
            token_type="cookie",
            access_token=None,
            message="Account created and is pending admin approval before sign-in.",
            user=_user_to_out(user),
        )

    verify_tok = _create_single_use_auth_token(user, "verify_email", ttl_minutes=24 * 60, db=db)
    send_verification_email(user.email, user.username, verify_tok)

    access_token = create_access_token(user)
    refresh_token = issue_refresh_token(user, db)
    set_auth_cookies(response, access_token, refresh_token)
    logger.info("User registered (user_id=%s, role=%s)", user.id, user.role)

    return AuthResponse(
        token_type="cookie",
        access_token=None,
        message="Account registered. Check your email for the verification link.",
        user=_user_to_out(user),
    )


def authenticate_user(req: AuthLoginRequest, db: Session, response: Response) -> AuthResponse:
    """Verify credentials with 5-attempt / 15-min lockout and issue httpOnly cookies."""
    settings = get_settings()
    identifier = req.username_or_email.strip()
    user = (
        db.query(User)
        .filter(or_(User.username == identifier, User.email == identifier.lower()))
        .first()
    )

    now = utc_now()
    if user and user.locked_until and _ensure_utc(user.locked_until) > now:
        remaining_secs = int((_ensure_utc(user.locked_until) - now).total_seconds())
        remaining_mins = max(1, (remaining_secs + 59) // 60)
        logger.warning("Blocked login for locked account (user_id=%s)", user.id)
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail=f"Account temporarily locked due to repeated failed attempts. Try again in {remaining_mins} minute(s).",
        )

    if not user or not verify_password(req.password, user.hashed_password):
        if user:
            user.failed_login_attempts = int(user.failed_login_attempts or 0) + 1
            if user.failed_login_attempts >= settings.max_failed_login_attempts:
                user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
                db.commit()
                logger.warning("Account locked after %d failed logins (user_id=%s)", user.failed_login_attempts, user.id)
                raise HTTPException(
                    status_code=status.HTTP_423_LOCKED,
                    detail=f"Account locked for {settings.lockout_minutes} minutes after repeated failed login attempts.",
                )
            db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username/email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is inactive or awaiting admin approval.",
        )

    if settings.is_production and not settings.admin_approval_enabled and not user.email_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email verification required before signing in.",
        )

    user.failed_login_attempts = 0
    user.locked_until = None
    db.commit()

    access_token = create_access_token(user)
    refresh_token = issue_refresh_token(user, db)
    set_auth_cookies(response, access_token, refresh_token)
    logger.info("User signed in (user_id=%s)", user.id)

    return AuthResponse(
        token_type="cookie",
        access_token=None,
        message="Signed in successfully.",
        user=_user_to_out(user),
    )


def rotate_refresh_session(request: Request, response: Response, db: Session) -> AuthResponse:
    """Validate refresh cookie, rotate persisted refresh token, and issue fresh cookies."""
    raw_refresh = request.cookies.get(REFRESH_COOKIE_NAME)
    if not raw_refresh:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing refresh token cookie.")

    tok_hash = _hash_token(raw_refresh)
    record = db.query(RefreshToken).filter(RefreshToken.token_hash == tok_hash).first()
    now = utc_now()
    if not record or record.revoked or _ensure_utc(record.expires_at) <= now:
        if record and not record.revoked:
            record.revoked = True
            db.commit()
        clear_auth_cookies(response)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token is invalid or expired.")

    user = db.query(User).filter(User.id == record.user_id).first()
    if not user or not user.is_active:
        clear_auth_cookies(response)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User account unavailable.")

    # Rotate single-use refresh token
    record.revoked = True
    db.commit()

    new_access = create_access_token(user)
    new_refresh = issue_refresh_token(user, db)
    set_auth_cookies(response, new_access, new_refresh)
    return AuthResponse(token_type="cookie", access_token=None, message="Session refreshed.", user=_user_to_out(user))


def logout_session(request: Request, response: Response, db: Session) -> dict:
    """Revoke refresh token in DB and clear auth/CSRF cookies."""
    raw_refresh = request.cookies.get(REFRESH_COOKIE_NAME)
    if raw_refresh:
        record = db.query(RefreshToken).filter(RefreshToken.token_hash == _hash_token(raw_refresh)).first()
        if record and not record.revoked:
            record.revoked = True
            db.commit()
    clear_auth_cookies(response)
    return {"status": "logged_out"}


def verify_email_token(raw_token: str, db: Session) -> dict:
    """Consume single-use verification token and mark user email_verified=True."""
    record = (
        db.query(AuthToken)
        .filter(AuthToken.token_hash == _hash_token(raw_token), AuthToken.purpose == "verify_email")
        .first()
    )
    now = utc_now()
    if not record or record.used or _ensure_utc(record.expires_at) <= now:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired verification token.")

    user = db.query(User).filter(User.id == record.user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found.")

    record.used = True
    user.email_verified = True
    db.commit()
    logger.info("Email verified (user_id=%s)", user.id)
    return {"status": "verified", "email": user.email}


def resend_verification_email(email: str, db: Session) -> dict:
    """Issue a new verification email if account exists and is unverified (constant response)."""
    user = db.query(User).filter(User.email == email.strip().lower()).first()
    if user and not user.email_verified:
        tok = _create_single_use_auth_token(user, "verify_email", ttl_minutes=24 * 60, db=db)
        send_verification_email(user.email, user.username, tok)
    return {"status": "ok", "message": "If an unverified account matches that email, a verification link was sent."}


def request_password_reset(email: str, db: Session) -> dict:
    """Issue a single-use 30-minute password reset link via email service (constant response)."""
    user = db.query(User).filter(User.email == email.strip().lower()).first()
    if user and user.is_active:
        tok = _create_single_use_auth_token(user, "reset_password", ttl_minutes=30, db=db)
        send_password_reset_email(user.email, user.username, tok)
    return {"status": "ok", "message": "If an account matches that email, a password reset link was sent."}


def complete_password_reset(raw_token: str, new_password: str, db: Session) -> dict:
    """Validate single-use reset token, update password, clear lockout, and revoke refresh tokens."""
    record = (
        db.query(AuthToken)
        .filter(AuthToken.token_hash == _hash_token(raw_token), AuthToken.purpose == "reset_password")
        .first()
    )
    now = utc_now()
    if not record or record.used or _ensure_utc(record.expires_at) <= now:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired password reset token.")

    user = db.query(User).filter(User.id == record.user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found.")

    record.used = True
    user.hashed_password = hash_password(new_password)
    user.failed_login_attempts = 0
    user.locked_until = None
    # Revoke all existing refresh sessions on password change
    db.query(RefreshToken).filter(RefreshToken.user_id == user.id, RefreshToken.revoked.is_(False)).update(
        {"revoked": True}
    )
    db.commit()
    logger.info("Password reset completed (user_id=%s)", user.id)
    return {"status": "password_reset"}


def _extract_access_token(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None,
) -> Optional[str]:
    cookie_tok = request.cookies.get(ACCESS_COOKIE_NAME)
    if cookie_tok:
        return cookie_tok
    if credentials is not None and credentials.scheme.lower() == "bearer":
        return credentials.credentials
    return None


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """FastAPI dependency validating short-lived JWT from httpOnly cookie (or Bearer fallback)."""
    token = _extract_access_token(request, credentials)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing authentication credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    settings = get_settings()
    try:
        payload = jwt.decode(
            token,
            settings.effective_jwt_secret,
            algorithms=[settings.jwt_algorithm],
        )
        if payload.get("type") not in (None, "access"):
            raise ValueError("Invalid token type")
        user_id_raw = payload.get("sub")
        if user_id_raw is None:
            raise ValueError("Missing subject claim")
        user_id = int(user_id_raw)
    except (PyJWTError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    user = db.query(User).filter(User.id == user_id).first()
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found or inactive.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def list_pending_users(db: Session) -> list[UserOut]:
    """List inactive accounts awaiting administrator approval."""
    rows = db.query(User).filter(User.is_active.is_(False)).order_by(User.created_at.asc(), User.id.asc()).all()
    return [_user_to_out(u) for u in rows]


def approve_pending_user(user_id: int, admin_user: User, db: Session) -> UserOut:
    """Activate an account and mark verified so approved invite-only beta users can log in."""
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"User #{user_id} not found.")
    user.is_active = True
    user.email_verified = True
    db.commit()
    db.refresh(user)
    logger.info("Admin approved user account (target_user_id=%s, admin_id=%s)", user.id, admin_user.id)
    return _user_to_out(user)


def delete_current_user_and_data(user: User, response: Response, db: Session) -> dict:
    """Permanently delete the authenticated user and every owned scan, incident, report, token, and feedback."""
    uid = user.id
    deleted_reports = db.query(IncidentReport).filter(IncidentReport.owner_user_id == uid).delete(synchronize_session=False)
    deleted_incidents = (
        db.query(CorrelatedIncident).filter(CorrelatedIncident.owner_user_id == uid).delete(synchronize_session=False)
    )
    deleted_feedback = db.query(ScanFeedback).filter(ScanFeedback.owner_user_id == uid).delete(synchronize_session=False)
    deleted_urls = db.query(UrlScanLog).filter(UrlScanLog.owner_user_id == uid).delete(synchronize_session=False)
    deleted_logins = db.query(LoginAnalysisLog).filter(LoginAnalysisLog.owner_user_id == uid).delete(synchronize_session=False)
    deleted_network = (
        db.query(NetworkAnalysisLog).filter(NetworkAnalysisLog.owner_user_id == uid).delete(synchronize_session=False)
    )
    db.query(RefreshToken).filter(RefreshToken.user_id == uid).delete(synchronize_session=False)
    db.query(AuthToken).filter(AuthToken.user_id == uid).delete(synchronize_session=False)
    db.query(User).filter(User.id == uid).delete(synchronize_session=False)
    db.commit()

    clear_auth_cookies(response)
    logger.info("User account and owned data deleted (user_id=%s)", uid)
    return {
        "status": "deleted",
        "user_id": uid,
        "deleted": {
            "reports": int(deleted_reports or 0),
            "incidents": int(deleted_incidents or 0),
            "feedback": int(deleted_feedback or 0),
            "url_scans": int(deleted_urls or 0),
            "login_analyses": int(deleted_logins or 0),
            "network_analyses": int(deleted_network or 0),
        },
    }


def bootstrap_initial_admin(settings_override: Optional[Settings] = None, db_session: Optional[Session] = None) -> bool:
    """Create one initial admin from ADMIN_BOOTSTRAP_EMAIL/PASSWORD if no admin exists yet; ignore afterwards."""
    cfg = settings_override or get_settings()
    email = (cfg.admin_bootstrap_email or "").strip().lower()
    password = cfg.admin_bootstrap_password or ""
    if not email or not password:
        return False

    owns_session = db_session is None
    db = db_session or SessionLocal()
    try:
        existing_admin = db.query(User).filter(User.role == "admin").first()
        if existing_admin is not None:
            return False

        validate_strong_password(password)
        existing_user = db.query(User).filter(User.email == email).first()
        if existing_user is not None:
            existing_user.role = "admin"
            existing_user.is_active = True
            existing_user.email_verified = True
            existing_user.hashed_password = hash_password(password)
            db.commit()
            logger.info("Bootstrapped existing user to initial admin (user_id=%s)", existing_user.id)
            return True

        base_name = "".join(ch for ch in email.split("@", 1)[0] if ch.isalnum() or ch in "._-")[:48] or "admin"
        username = base_name if len(base_name) >= 3 else f"{base_name}_admin"
        if db.query(User).filter(User.username == username).first() is not None:
            username = f"{username[:56]}_{secrets.token_hex(3)}"

        admin_user = User(
            username=username,
            email=email,
            hashed_password=hash_password(password),
            role="admin",
            is_active=True,
            email_verified=True,
        )
        db.add(admin_user)
        db.commit()
        db.refresh(admin_user)
        logger.info("Bootstrapped initial admin user (user_id=%s)", admin_user.id)
        return True
    finally:
        if owns_session:
            db.close()


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    """FastAPI dependency enforcing admin role access."""
    if (current_user.role or "").lower() != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required for this action.",
        )
    return current_user


def verify_csrf_protection(request: Request) -> None:
    """Enforce Double-Submit CSRF protection for cookie-authenticated state-changing requests."""
    if request.method.upper() not in ("POST", "PUT", "PATCH", "DELETE"):
        return

    path = request.url.path
    pre_auth_exempt = {
        "/api/auth/login",
        "/api/auth/register",
        "/api/auth/verify-email",
        "/api/auth/resend-verification",
        "/api/auth/forgot-password",
        "/api/auth/reset-password",
    }
    if path in pre_auth_exempt or not path.startswith("/api"):
        return

    has_cookie_auth = bool(
        request.cookies.get(ACCESS_COOKIE_NAME)
        or request.cookies.get(REFRESH_COOKIE_NAME)
        or request.cookies.get(CSRF_COOKIE_NAME)
    )
    # Require CSRF header whenever cookies are present or refresh/logout is called
    if has_cookie_auth or path in ("/api/auth/refresh", "/api/auth/logout"):
        csrf_cookie = request.cookies.get(CSRF_COOKIE_NAME) or ""
        csrf_header = request.headers.get(CSRF_HEADER_NAME) or ""
        if (
            not csrf_cookie
            or not csrf_header
            or not secrets.compare_digest(csrf_cookie, csrf_header)
            or not _verify_csrf_signature(csrf_cookie)
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="CSRF validation failed or missing X-CSRF-Token header.",
            )
