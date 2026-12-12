"""Optional Certificate Transparency (crt.sh) lookup with 24h cache and silent fallback.

PRIVACY & SAFETY:
    - Queries ONLY `https://crt.sh/?q=<registered_domain>&output=json`.
    - Never opens a TLS connection to the target website itself.
    - Skips silently if crt.sh is slow, returns an error, or is unavailable.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

import httpx
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import DomainIntelCache
from ml.feature_extractors import _is_ip_hostname

logger = logging.getLogger(__name__)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def get_cached_crt(reg_domain: str, db: Optional[Session]) -> Tuple[bool, Optional[int]]:
    """Return `(cache_hit, earliest_cert_days)` from 24h SQLite cache."""
    if db is None or not reg_domain or _is_ip_hostname(reg_domain) or "." not in reg_domain:
        return False, None
    ttl = timedelta(hours=get_settings().domain_cache_ttl_hours)
    now = datetime.now(timezone.utc)
    cached = db.query(DomainIntelCache).filter(DomainIntelCache.domain == reg_domain).first()
    if cached and cached.crt_checked and (now - _ensure_utc(cached.checked_at)) < ttl:
        return True, cached.earliest_cert_days
    return False, None


def fetch_crt_http(reg_domain: str, timeout_seconds: Optional[float] = None) -> Tuple[Optional[int], bool]:
    """Thread-safe pure-HTTP crt.sh lookup (no DB access). Returns `(earliest_days, succeeded)`."""
    settings = get_settings()
    if not reg_domain or _is_ip_hostname(reg_domain) or "." not in reg_domain or not settings.external_lookups_enabled:
        return None, False

    timeout = float(timeout_seconds or settings.external_lookup_timeout_seconds)
    crt_url = f"https://crt.sh/?q={reg_domain}&output=json"
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get(crt_url, headers={"Accept": "application/json"})
            if resp.status_code != 200:
                return None, False
            entries = resp.json()
    except Exception as exc:
        logger.debug("crt.sh lookup skipped for %s: %s", reg_domain, exc)
        return None, False

    if not isinstance(entries, list) or len(entries) == 0:
        return None, False

    now = datetime.now(timezone.utc)
    dates = []
    for entry in entries[:250]:
        raw_dt = entry.get("not_before") or entry.get("entry_timestamp")
        if not raw_dt:
            continue
        try:
            dt = datetime.fromisoformat(str(raw_dt).replace("Z", "+00:00"))
            dates.append(_ensure_utc(dt))
        except ValueError:
            continue

    earliest_days = max(0, (now - min(dates)).days) if dates else None
    return earliest_days, True


def save_crt_cache(reg_domain: str, earliest_days: Optional[int], db: Optional[Session]) -> None:
    """Persist crt.sh earliest certificate age into 24h DomainIntelCache."""
    if db is None or not reg_domain:
        return
    now = datetime.now(timezone.utc)
    cached = db.query(DomainIntelCache).filter(DomainIntelCache.domain == reg_domain).first()
    if cached:
        cached.earliest_cert_days = earliest_days
        cached.crt_checked = True
        cached.checked_at = now
    else:
        db.add(
            DomainIntelCache(
                domain=reg_domain,
                earliest_cert_days=earliest_days,
                crt_checked=True,
                checked_at=now,
            )
        )
    db.commit()


def get_earliest_cert_days(
    reg_domain: str,
    db: Optional[Session],
    allow_external: bool = True,
) -> Tuple[Optional[int], bool]:
    """Return `(earliest_cert_age_days, crt_ran)` using 24h cache or crt.sh JSON query."""
    if not reg_domain or _is_ip_hostname(reg_domain) or "." not in reg_domain:
        return None, False

    hit, cached_days = get_cached_crt(reg_domain, db)
    if hit:
        return cached_days, True

    if not allow_external or not get_settings().external_lookups_enabled:
        return None, False

    earliest_days, succeeded = fetch_crt_http(reg_domain)
    if not succeeded:
        return None, False

    save_crt_cache(reg_domain, earliest_days, db)
    return earliest_days, True
