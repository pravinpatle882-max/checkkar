"""Authoritative RDAP Domain Age lookup via IANA RDAP bootstrap with rate limiting, retries, and 24h SQLite cache.

PRIVACY & SAFETY:
    - Never connects to the scanned website itself.
    - Uses local IANA RDAP bootstrap (`ml/data/iana_rdap_dns.json`) to query ONLY the
      authoritative TLD registry RDAP server with the extracted registered domain.
    - Applies per-RDAP-host rate limiting, exponential backoff retries, and skips silently
      when EXTERNAL_LOOKUPS=off, the TLD lacks an IANA RDAP endpoint, or the request times out.
"""

from __future__ import annotations

import json
import logging
import random
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx
from sqlalchemy.orm import Session

from app.config import DATA_DIR, get_settings
from app.models import DomainIntelCache
from ml.feature_extractors import _is_ip_hostname

logger = logging.getLogger(__name__)

IANA_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
IANA_BOOTSTRAP_PATH = DATA_DIR / "iana_rdap_dns.json"
BOOTSTRAP_TTL_DAYS = 7

_BOOTSTRAP_LOCK = threading.Lock()
_IANA_TLD_MAP: Optional[Dict[str, List[str]]] = None

_RATE_LOCK = threading.Lock()
_HOST_NEXT_ALLOWED: Dict[str, float] = {}
PER_HOST_MIN_INTERVAL_SEC = 0.20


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


def _parse_iana_bootstrap_data(payload: dict) -> Dict[str, List[str]]:
    mapping: Dict[str, List[str]] = {}
    for entry in payload.get("services") or []:
        if not isinstance(entry, list) or len(entry) < 2:
            continue
        tlds, urls = entry[0], entry[1]
        if not isinstance(tlds, list) or not isinstance(urls, list):
            continue
        cleaned_urls = [str(u).strip() for u in urls if str(u).strip().startswith(("https://", "http://"))]
        cleaned_urls.sort(key=lambda u: 0 if u.startswith("https://") else 1)
        if not cleaned_urls:
            continue
        for tld in tlds:
            norm_tld = str(tld).strip().lstrip(".").lower()
            if norm_tld:
                mapping[norm_tld] = cleaned_urls
    return mapping


def load_iana_rdap_map(allow_refresh: bool = False) -> Dict[str, List[str]]:
    """Load and cache IANA RDAP DNS bootstrap `{tld: [base_urls...]}`."""
    global _IANA_TLD_MAP
    if _IANA_TLD_MAP is not None:
        return _IANA_TLD_MAP

    with _BOOTSTRAP_LOCK:
        if _IANA_TLD_MAP is not None:
            return _IANA_TLD_MAP

        needs_download = not IANA_BOOTSTRAP_PATH.exists()
        if not needs_download:
            age_sec = time.time() - IANA_BOOTSTRAP_PATH.stat().st_mtime
            if age_sec > BOOTSTRAP_TTL_DAYS * 86400 and allow_refresh:
                needs_download = True

        if needs_download and allow_refresh:
            try:
                with httpx.Client(timeout=5.0, follow_redirects=True) as client:
                    resp = client.get(IANA_BOOTSTRAP_URL)
                    resp.raise_for_status()
                    IANA_BOOTSTRAP_PATH.parent.mkdir(parents=True, exist_ok=True)
                    IANA_BOOTSTRAP_PATH.write_text(resp.text, encoding="utf-8")
            except Exception as exc:
                logger.debug("IANA RDAP bootstrap refresh skipped: %s", exc)

        if IANA_BOOTSTRAP_PATH.exists():
            try:
                payload = json.loads(IANA_BOOTSTRAP_PATH.read_text(encoding="utf-8"))
                _IANA_TLD_MAP = _parse_iana_bootstrap_data(payload)
                return _IANA_TLD_MAP
            except Exception as exc:
                logger.warning("Failed to parse IANA RDAP bootstrap: %s", exc)

        _IANA_TLD_MAP = {}
        return _IANA_TLD_MAP


def resolve_rdap_urls(reg_domain: str, allow_refresh: bool = False) -> List[str]:
    """Return authoritative registry RDAP query URLs for `reg_domain` from IANA bootstrap."""
    if not reg_domain or "." not in reg_domain or _is_ip_hostname(reg_domain):
        return []
    tld_map = load_iana_rdap_map(allow_refresh=allow_refresh)
    parts = [p for p in reg_domain.lower().split(".") if p]
    if len(parts) < 2:
        return []

    candidates = [f"{parts[-2]}.{parts[-1]}", parts[-1]] if len(parts) >= 3 else [parts[-1]]
    for tld in candidates:
        base_urls = tld_map.get(tld)
        if base_urls:
            return [f"{base.rstrip('/')}/domain/{reg_domain}" for base in base_urls]
    return []


def _wait_per_host_rate_limit(rdap_url: str, deadline: float) -> bool:
    """Enforce polite per-RDAP-host pacing; return False if waiting would exceed `deadline`."""
    host = (urlparse(rdap_url).hostname or "").lower()
    if not host:
        return True
    with _RATE_LOCK:
        now = time.monotonic()
        next_ok = _HOST_NEXT_ALLOWED.get(host, now)
        scheduled = max(now, next_ok)
        if scheduled > deadline - 0.15:
            return False
        _HOST_NEXT_ALLOWED[host] = scheduled + PER_HOST_MIN_INTERVAL_SEC
    delay = scheduled - time.monotonic()
    if delay > 0:
        time.sleep(delay)
    return True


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


def fetch_rdap_http_detailed(
    reg_domain: str,
    timeout_seconds: Optional[float] = None,
) -> Tuple[Optional[int], Optional[datetime], bool, str]:
    """Query authoritative IANA RDAP server directly with per-host rate limiting & backoff retries.

    Returns:
        `(age_days, reg_dt, succeeded, status_reason)`
    """
    settings = get_settings()
    if not reg_domain or "." not in reg_domain or _is_ip_hostname(reg_domain):
        return None, None, False, "invalid_domain"
    if not settings.external_lookups_enabled:
        return None, None, False, "disabled"

    endpoints = resolve_rdap_urls(reg_domain, allow_refresh=True)
    if not endpoints:
        return None, None, False, "no_iana_bootstrap"

    total_budget = float(timeout_seconds or settings.external_lookup_timeout_seconds or 2.0)
    deadline = time.monotonic() + total_budget
    target_url = endpoints[0]
    last_reason = "error"

    for attempt in range(3):
        remaining = deadline - time.monotonic()
        if remaining <= 0.15:
            return None, None, False, "timeout"
        if not _wait_per_host_rate_limit(target_url, deadline):
            return None, None, False, "timeout"

        req_timeout = max(0.3, min(remaining, 1.8))
        try:
            with httpx.Client(timeout=req_timeout, follow_redirects=True) as client:
                resp = client.get(
                    target_url,
                    headers={"Accept": "application/rdap+json, application/json"},
                )
            if resp.status_code == 200:
                data = resp.json()
                now = datetime.now(timezone.utc)
                reg_dt = _extract_registration_date(data)
                if reg_dt is None:
                    return None, None, True, "ok_no_reg_date"
                age_days = max(0, (now - reg_dt).days)
                return age_days, reg_dt, True, "ok"
            if resp.status_code in (400, 404):
                return None, None, False, f"http_{resp.status_code}"
            if resp.status_code == 429:
                last_reason = "rate_limited_429"
            else:
                last_reason = f"http_{resp.status_code}"
        except httpx.TimeoutException:
            last_reason = "timeout"
        except Exception as exc:
            logger.debug("RDAP lookup attempt %d error for %s: %s", attempt + 1, reg_domain, exc)
            last_reason = "error"

        # Jittered exponential backoff within the remaining time budget
        if attempt < 2:
            backoff = min(0.15 * (2**attempt) + random.uniform(0.02, 0.08), max(0.0, deadline - time.monotonic() - 0.25))
            if backoff <= 0.02:
                break
            time.sleep(backoff)

    return None, None, False, last_reason


def fetch_rdap_http(
    reg_domain: str,
    timeout_seconds: Optional[float] = None,
) -> Tuple[Optional[int], Optional[datetime], bool]:
    """Thread-safe RDAP lookup returning `(age_days, reg_dt, succeeded)`."""
    age_days, reg_dt, succeeded, _ = fetch_rdap_http_detailed(reg_domain, timeout_seconds=timeout_seconds)
    return age_days, reg_dt, succeeded


def save_rdap_cache(
    reg_domain: str,
    age_days: Optional[int],
    reg_dt: Optional[datetime],
    db: Optional[Session],
) -> None:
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
    """Return `(domain_age_days, rdap_ran)` using 24h SQLite cache or authoritative RDAP lookup."""
    if not reg_domain or _is_ip_hostname(reg_domain) or "." not in reg_domain:
        return None, False

    hit, cached_age = get_cached_rdap(reg_domain, db)
    if hit:
        return cached_age, True

    if not allow_external or not get_settings().external_lookups_enabled:
        return None, False

    age_days, reg_dt, succeeded = fetch_rdap_http(reg_domain)
    if not succeeded:
        return None, False

    save_rdap_cache(reg_domain, age_days, reg_dt, db)
    return age_days, True
