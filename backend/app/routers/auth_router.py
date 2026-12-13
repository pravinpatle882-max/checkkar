"""Authentication, cookie rotation, email verification, and password reset endpoints."""

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.rate_limit import limiter
from app.schemas import (
    AuthLoginRequest,
    AuthRegisterRequest,
    AuthResponse,
    EmailVerifyRequest,
    ForgotPasswordRequest,
    ResendVerificationRequest,
    ResetPasswordRequest,
    UserApprovalResponse,
    UserOut,
)
from app.services.auth_service import (
    approve_pending_user,
    authenticate_user,
    complete_password_reset,
    delete_current_user_and_data,
    get_current_user,
    list_pending_users,
    logout_session,
    register_user,
    request_password_reset,
    require_admin,
    resend_verification_email,
    rotate_refresh_session,
    verify_email_token,
)
from app.services.retention_service import purge_old_scan_history

router = APIRouter(prefix="/api/auth", tags=["Authentication"])
admin_router = APIRouter(prefix="/api/admin/users", tags=["Admin Users"])


@router.post("/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
@limiter.limit("3/hour")
def register(
    request: Request,
    response: Response,
    payload: AuthRegisterRequest,
    db: Session = Depends(get_db),
) -> AuthResponse:
    """Register a new analyst account with password policy and httpOnly cookie session."""
    return register_user(payload, db, response)


@router.post("/login", response_model=AuthResponse)
@limiter.limit("5/minute")
def login(
    request: Request,
    response: Response,
    payload: AuthLoginRequest,
    db: Session = Depends(get_db),
) -> AuthResponse:
    """Authenticate an existing user (with 5-attempt lockout) and set httpOnly cookies."""
    return authenticate_user(payload, db, response)


@router.post("/refresh", response_model=AuthResponse)
def refresh_tokens(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthResponse:
    """Rotate refresh cookie and issue a fresh 15-minute access cookie."""
    return rotate_refresh_session(request, response, db)


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> dict:
    """Revoke refresh token in database and clear authentication cookies."""
    return logout_session(request, response, db)


@router.get("/me", response_model=UserOut)
def get_me(current_user: User = Depends(get_current_user)) -> UserOut:
    """Return the currently authenticated user's profile."""
    return UserOut(
        id=current_user.id,
        username=current_user.username,
        email=current_user.email,
        role=current_user.role,
        is_active=bool(current_user.is_active),
        email_verified=bool(current_user.email_verified),
        created_at=current_user.created_at,
    )


@router.delete("/me")
def delete_me(
    response: Response,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict:
    """Permanently delete the authenticated user account and all associated telemetry data."""
    return delete_current_user_and_data(current_user, response, db)


@router.post("/verify-email")
def verify_email(payload: EmailVerifyRequest, db: Session = Depends(get_db)) -> dict:
    """Confirm an email address with a single-use verification token."""
    return verify_email_token(payload.token, db)


@router.post("/resend-verification")
@limiter.limit("3/hour")
def resend_verification(
    request: Request,
    response: Response,
    payload: ResendVerificationRequest,
    db: Session = Depends(get_db),
) -> dict:
    """Resend a verification email if the account exists and is unverified."""
    return resend_verification_email(payload.email, db)


@router.post("/forgot-password")
@limiter.limit("5/minute")
def forgot_password(
    request: Request,
    response: Response,
    payload: ForgotPasswordRequest,
    db: Session = Depends(get_db),
) -> dict:
    """Send a password reset link via the configured email provider."""
    return request_password_reset(payload.email, db)


@router.post("/reset-password")
@limiter.limit("5/minute")
def reset_password(
    request: Request,
    response: Response,
    payload: ResetPasswordRequest,
    db: Session = Depends(get_db),
) -> dict:
    """Reset account password using a single-use token."""
    return complete_password_reset(payload.token, payload.new_password, db)


@admin_router.get("/pending", response_model=list[UserOut])
def get_pending_users(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> list[UserOut]:
    """List newly registered inactive accounts awaiting admin approval (invite-only beta)."""
    return list_pending_users(db)


@admin_router.patch("/{user_id}/approve", response_model=UserApprovalResponse)
def approve_user(
    user_id: int,
    db: Session = Depends(get_db),
    admin_user: User = Depends(require_admin),
) -> UserApprovalResponse:
    """Approve and activate a pending beta user account (admin-only)."""
    approved = approve_pending_user(user_id, admin_user, db)
    return UserApprovalResponse(
        status="approved",
        message=f"User '{approved.username}' approved and activated.",
        user=approved,
    )


@admin_router.post("/cleanup-retention")
def run_retention_cleanup(
    retention_days: int | None = None,
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> dict:
    """Delete scan history, incidents, reports, feedback, and expired tokens older than 90 days."""
    return purge_old_scan_history(db, retention_days=retention_days)
