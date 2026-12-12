"""Optional Certificate Transparency (crt.sh) lookup with 24h cache and silent fallback.

PRIVACY & SAFETY:
    - Queries ONLY `https://crt.sh/?q=<registered_domain>&output=json`.
    - Never opens a TLS connection to the target website itself.
    - Skips silently if crt.sh is slow (>2.0s), returns an error, or is unavailable.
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


def get_earliest_cert_days(
    reg_domain: str,
    db: Session,
    allow_external: bool = True,
) -> Tuple[Optional[int], bool]:
    """Return `(earliest_cert_age_days, crt_ran)` using 24h cache or crt.sh JSON query."""
    if not reg_domain or _is_ip_hostname(reg_domain) or "." not in reg_domain:
        return None, False

    settings = get_settings()
    now = datetime.now(timezone.utc)
    ttl = timedelta(hours=settings.domain_cache_ttl_hours)

    cached = db.query(DomainIntelCache).filter(DomainIntelCache.domain == reg_domain).first()
    if cached and cached.crt_checked and (now - _ensure_utc(cached.checked_at)) < ttl:
        return cached.earliest_cert_days, True

    if not allow_external or not settings.enable_external_intel:
        return None, False

    crt_url = f"https://crt.sh/?q={reg_domain}&output=json"
    try:
        with httpx.Client(timeout=2.0) as client:
            resp = client.get(crt_url, headers={"Accept": "application/json"})
            if resp.status_code != 200:
                return None, False
            entries = resp.json()
    except Exception as exc:
        logger.debug("crt.sh lookup skipped for %s: %s", reg_domain, exc)
        return None, False

    if not isinstance(entries, list) or len(entries) == 0:
        return None, False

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

    if cached:
        cached.earliest_cert_days = earliest_days
        cached.crt_checked = True
        cached.checked_at = now
    else:
        cached = DomainIntelCache(
            domain=reg_domain,
            earliest_cert_days=earliest_days,
            crt_checked=True,
            checked_at=now,
        )
        db.add(cached)
    db.commit()

    return earliest_days, True
