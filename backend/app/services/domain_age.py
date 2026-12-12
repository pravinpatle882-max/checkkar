"""RDAP Domain Age lookup with 24-hour SQLite caching.

PRIVACY & SAFETY:
    - Never connects to the scanned website itself.
    - Queries public RDAP (`https://rdap.org/domain/{reg_domain}`) ONLY with the
      extracted registered domain and a strict 3-second timeout.
    - Skips silently on timeout, offline environment, or RDAP errors.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

import httpx
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import DomainIntelCache

logger = logging.getLogger(__name__)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_iso_dt(value: str) -> Optional[datetime]:
    try:
        cleaned = value.strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        return _ensure_utc(dt)
    except Exception:
        return None


def _extract_registration_date(rdap_json: dict) -> Optional[datetime]:
    for event in rdap_json.get("events") or []:
        action = str(event.get("eventAction") or "").lower()
        if action in ("registration", "registered"):
            dt = _parse_iso_dt(str(event.get("eventDate") or ""))
            if dt is not None:
                return dt
    return None


def get_cached_rdap(reg_domain: str, db: Optional[Session]) -> Tuple[bool, Optional[int]]:
    """Return (cache_hit, domain_age_days) from 24h SQLite cache."""
    if db is None or not reg_domain:
        return False, None
    ttl = timedelta(hours=get_settings().domain_cache_ttl_hours)
    now = datetime.now(timezone.utc)
    cached = db.query(DomainIntelCache).filter(DomainIntelCache.domain == reg_domain).first()
    if cached and cached.rdap_checked and (now - _ensure_utc(cached.checked_at)) < ttl:
        return True, cached.domain_age_days
    return False, None


def fetch_rdap_http(reg_domain: str) -> Tuple[Optional[int], Optional[datetime], bool]:
    """Pure HTTP RDAP lookup (thread-safe, no DB access). Returns (age_days, reg_dt, succeeded)."""
    settings = get_settings()
    if not reg_domain or "." not in reg_domain or not settings.enable_external_intel:
        return None, None, False
    try:
        with httpx.Client(timeout=settings.external_lookup_timeout_seconds, follow_redirects=True) as client:
            resp = client.get(
                f"https://rdap.org/domain/{reg_domain}",
                headers={"Accept": "application/rdap+json, application/json"},
            )
            if resp.status_code != 200:
                return None, None, False
            data = resp.json()
    except Exception as exc:
        logger.debug("RDAP lookup skipped for %s: %s", reg_domain, exc)
        return None, None, False

    now = datetime.now(timezone.utc)
    reg_dt = _extract_registration_date(data)
    age_days = max(0, (now - reg_dt).days) if reg_dt else None
    return age_days, reg_dt, True


def save_rdap_cache(reg_domain: str, age_days: Optional[int], reg_dt: Optional[datetime], db: Optional[Session]) -> None:
    """Persist RDAP lookup result into 24h DomainIntelCache."""
    if db is None or not reg_domain:
        return
    now = datetime.now(timezone.utc)
    cached = db.query(DomainIntelCache).filter(DomainIntelCache.domain == reg_domain).first()
    if cached:
        cached.domain_age_days = age_days
        cached.registered_at = reg_dt
        cached.rdap_checked = True
        cached.checked_at = now
    else:
        db.add(
            DomainIntelCache(
                domain=reg_domain,
                domain_age_days=age_days,
                registered_at=reg_dt,
                rdap_checked=True,
                checked_at=now,
            )
        )
    db.commit()


def get_domain_age_days(
    reg_domain: str,
    db: Optional[Session],
    allow_external: bool = True,
) -> Tuple[Optional[int], bool]:
    """Return `(domain_age_days, rdap_ran)` using 24h SQLite cache or live RDAP."""
    if not reg_domain or "." not in reg_domain:
        return None, False
    hit, cached_age = get_cached_rdap(reg_domain, db)
    if hit:
        return cached_age, True
    if not allow_external:
        return None, False
    age_days, reg_dt, succeeded = fetch_rdap_http(reg_domain)
    if succeeded:
        save_rdap_cache(reg_domain, age_days, reg_dt, db)
        return age_days, True
    return None, False


def get_domain_age_days(
    reg_domain: str,
    db: Optional[Session],
    allow_external: bool = True,
) -> Tuple[Optional[int], bool]:
    """Return `(domain_age_days, rdap_ran)` using 24h SQLite cache or RDAP lookup."""
    from ml.feature_extractors import _is_ip_hostname

    if not reg_domain or _is_ip_hostname(reg_domain) or "." not in reg_domain:
        return None, False

    hit, cached_age = get_cached_rdap(reg_domain, db)
    if hit:
        return cached_age, True

    if not allow_external:
        return None, False

    age_days, reg_dt, succeeded = fetch_rdap_http(reg_domain)
    if not succeeded:
        return None, False

    save_rdap_cache(reg_domain, age_days, reg_dt, db)
    return age_days, True
