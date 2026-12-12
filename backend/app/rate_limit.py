"""SlowAPI rate limiting configuration with IP and authenticated-user key functions."""

from __future__ import annotations

from fastapi import Request
import jwt
from jwt import PyJWTError
from slowapi import Limiter
from slowapi.util import get_remote_address

from app.config import get_settings


def user_rate_limit_key(request: Request) -> str:
    """Identify caller by authenticated user ID (cookie/Bearer), falling back to client IP."""
    token = request.cookies.get("cybershield_access")
    if not token:
        auth = request.headers.get("Authorization") or ""
        if auth.lower().startswith("bearer "):
            token = auth.split(" ", 1)[1].strip()

    if token:
        settings = get_settings()
        try:
            payload = jwt.decode(token, settings.effective_jwt_secret, algorithms=[settings.jwt_algorithm])
            sub = payload.get("sub")
            if sub:
                return f"user:{sub}"
        except PyJWTError:
            pass

    return f"ip:{get_remote_address(request)}"


limiter = Limiter(key_func=get_remote_address, default_limits=[], headers_enabled=True)
