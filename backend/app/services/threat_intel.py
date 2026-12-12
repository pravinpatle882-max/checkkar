"""Threat Intelligence layer: in-memory local phishing feed + Google Safe Browsing Lookup.

PRIVACY & SAFETY:
    - Never visits or connects to scanned URLs.
    - External Safe Browsing lookup queries ONLY `https://<registered_domain>/`,
      never the full path or query string.
    - Skips Google Safe Browsing silently when GOOGLE_SAFE_BROWSING_API_KEY is
      unset or the API call fails/times out (3s).
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Set, Tuple
from urllib.parse import urlparse

import httpx

from app.config import DATA_DIR, get_settings
from ml.feature_extractors import URL_SHORTENERS, get_registered_domain

logger = logging.getLogger(__name__)

KNOWN_PHISHING_FEED_PATH = DATA_DIR / "known_phishing_urls.txt"
SCHEME_RE = re.compile(r"^https?://", re.IGNORECASE)


def _normalize_exact_url(url: str) -> str:
    return SCHEME_RE.sub("", url.strip()).strip("/").lower()


class ThreatIntelStore:
    """In-memory local feed store loaded at startup."""

    def __init__(self) -> None:
        self.exact_urls: Set[str] = set()
        self.blocked_domains: Set[str] = set()
        self.loaded: bool = False
        self.feed_available: bool = False

    def load_local_feed(self, feed_path: Path = KNOWN_PHISHING_FEED_PATH) -> int:
        """Load known phishing URLs from disk into memory."""
        self.exact_urls.clear()
        self.blocked_domains.clear()

        if not feed_path.exists():
            self.loaded = True
            self.feed_available = False
            logger.info("Local phishing feed not found at %s; continuing without local feed.", feed_path)
            return 0

        for line in feed_path.read_text(encoding="utf-8").splitlines():
            raw = line.strip()
            if not raw or raw.startswith("#"):
                continue
            norm = _normalize_exact_url(raw)
            if not norm:
                continue
            self.exact_urls.add(norm)

            candidate = raw if "://" in raw else f"https://{raw}"
            try:
                host = (urlparse(candidate).hostname or "").lower()
            except ValueError:
                host = ""
            if host:
                reg = get_registered_domain(host)
                if reg and reg not in URL_SHORTENERS:
                    self.blocked_domains.add(reg)

        self.loaded = True
        self.feed_available = len(self.exact_urls) > 0
        logger.info(
            "Loaded local phishing feed: %d exact URLs, %d domains",
            len(self.exact_urls),
            len(self.blocked_domains),
        )
        return len(self.exact_urls)

    def check_local_feed(self, url: str, reg_domain: str) -> Tuple[bool, str | None, bool]:
        """Return `(is_listed, signal_text, feed_available)` against in-memory local feed."""
        if not self.loaded:
            self.load_local_feed()

        if not self.feed_available:
            return False, None, False

        norm = _normalize_exact_url(url)
        if norm in self.exact_urls:
            return True, "Listed in local phishing feed (exact URL)", True
        if reg_domain and reg_domain in self.blocked_domains:
            return True, f"Listed in local phishing feed (domain: {reg_domain})", True
        return False, None, True


threat_intel_store = ThreatIntelStore()
threat_intel_service = threat_intel_store


def check_threat_intelligence(
    url: str,
    reg_domain: str,
    allow_external: bool = True,
) -> dict:
    """Run local feed check and optional Safe Browsing check."""
    data_sources = []
    signals = []
    is_listed = False

    hit_local, local_sig, feed_avail = threat_intel_store.check_local_feed(url, reg_domain)
    if feed_avail:
        data_sources.append("local feed")
        if hit_local and local_sig:
            is_listed = True
            signals.append(local_sig)

    if allow_external:
        hit_gsb, gsb_sig, ran_gsb = check_google_safe_browsing(reg_domain)
        if ran_gsb:
            data_sources.append("Safe Browsing")
            if hit_gsb and gsb_sig:
                is_listed = True
                signals.append(gsb_sig)

    return {
        "is_listed": is_listed,
        "data_sources": data_sources,
        "signals": signals,
    }


def check_google_safe_browsing(reg_domain: str) -> Tuple[bool, str | None, bool]:
    """Query Google Safe Browsing Lookup v4 using ONLY the registered domain.

    Returns:
        (is_flagged, signal_text, ran_successfully)
    """
    settings = get_settings()
    api_key = (settings.google_safe_browsing_api_key or "").strip()
    if not api_key or not settings.enable_external_intel or not reg_domain:
        return False, None, False

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = {
        "client": {"clientId": "cybershield-ai", "clientVersion": "2.0.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            # Privacy rule: query ONLY registered domain, never full path or query string
            "threatEntries": [{"url": f"https://{reg_domain}/"}],
        },
    }
    try:
        with httpx.Client(timeout=settings.external_lookup_timeout_seconds) as client:
            resp = client.post(endpoint, json=payload)
            resp.raise_for_status()
            data = resp.json()
        matches = data.get("matches") or []
        if matches:
            threat_type = matches[0].get("threatType", "SOCIAL_ENGINEERING")
            return True, f"Flagged by Google Safe Browsing ({threat_type})", True
        return False, None, True
    except Exception as exc:
        logger.debug("Google Safe Browsing lookup skipped (%s): %s", reg_domain, exc)
        return False, None, False


threat_intel_service = threat_intel_store


def check_threat_intelligence(
    url: str,
    reg_domain: str,
    allow_external: bool = True,
) -> dict:
    """Run local feed check and optional Google Safe Browsing lookup."""
    data_sources = []
    signals = []
    is_listed = False

    hit_local, local_sig, feed_available = threat_intel_store.check_local_feed(url, reg_domain)
    if feed_available:
        data_sources.append("local feed")
        if hit_local and local_sig:
            is_listed = True
            signals.append(local_sig)

    if allow_external:
        hit_gsb, gsb_sig, ran_gsb = check_google_safe_browsing(reg_domain)
        if ran_gsb:
            data_sources.append("Safe Browsing")
            if hit_gsb and gsb_sig:
                is_listed = True
                signals.append(gsb_sig)

    return {
        "is_listed": is_listed,
        "data_sources": data_sources,
        "signals": signals,
    }
