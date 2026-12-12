"""SlowAPI rate limiting with Redis backend support, memory fallback, and trusted-proxy IP parsing."""

from __future__ import annotations

import ipaddress
from typing import Optional

import jwt
from fastapi import Request
from jwt import PyJWTError
from slowapi import Limiter

from app.config import Settings, get_settings
from app.logging_config import get_logger

logger = get_logger("rate_limit")


def _peer_is_trusted(peer_host: str, trusted_entries: list[str]) -> bool:
    if not peer_host or not trusted_entries:
        return False
    if peer_host in trusted_entries:
        return True
    try:
        peer_ip = ipaddress.ip_address(peer_host)
    except ValueError:
        return False

    for entry in trusted_entries:
        try:
            if "/" in entry:
                if peer_ip in ipaddress.ip_network(entry, strict=False):
                    return True
            elif peer_ip == ipaddress.ip_address(entry):
                return True
        except ValueError:
            continue
    return False


def get_client_ip(request: Request, settings_override: Optional[Settings] = None) -> str:
    """Resolve client IP, honoring X-Forwarded-For strictly when peer is a trusted proxy."""
    cfg = settings_override or get_settings()
    peer_host = request.client.host if request.client and request.client.host else "127.0.0.1"

    trusted = cfg.trusted_proxies
    if _peer_is_trusted(peer_host, trusted):
        xff = (request.headers.get("x-forwarded-for") or "").strip()
        if xff:
            parts = [p.strip() for p in xff.split(",") if p.strip()]
            # Walk right-to-left skipping known trusted proxy hops; take first untrusted client IP
            for candidate in reversed(parts):
                if not _peer_is_trusted(candidate, trusted):
                    try:
                        ipaddress.ip_address(candidate)
                        return candidate
                    except ValueError:
                        break
            # Fallback to left-most valid IP if all hops matched trusted ranges
            for candidate in parts:
                try:
                    ipaddress.ip_address(candidate)
                    return candidate
                except ValueError:
                    continue

    return peer_host


def user_rate_limit_key(request: Request) -> str:
    """Identify caller by authenticated user ID (cookie/Bearer), falling back to verified client IP."""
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

    return f"ip:{get_client_ip(request)}"


def build_limiter(settings_override: Optional[Settings] = None) -> Limiter:
    """Construct Limiter backed by Redis when REDIS_URL is set, with memory fallback."""
    cfg = settings_override or get_settings()
    redis_url = (cfg.redis_url or "").strip()
    if redis_url:
        logger.info("Rate limiter configured with Redis backend.")
        return Limiter(
            key_func=get_client_ip,
            default_limits=[],
            headers_enabled=True,
            storage_uri=redis_url,
            in_memory_fallback_enabled=True,
        )

    logger.info("Rate limiter configured with in-memory store (REDIS_URL not set).")
    return Limiter(
        key_func=get_client_ip,
        default_limits=[],
        headers_enabled=True,
        in_memory_fallback_enabled=True,
    )


limiter = build_limiter()
