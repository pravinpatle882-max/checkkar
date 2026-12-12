"""Shared static feature extraction for Phishing URL, Login, and Network Log models.

SECURITY NOTE:
    URL analysis is strictly static string/lexical inspection using urllib.parse
    and offline Tranco top-100k domain lookup. It NEVER performs DNS resolution,
    HTTP requests, or network connections.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

import numpy as np
import pandas as pd

# ---------------------------------------------------------------------------
# 1. Phishing URL Feature Extraction (24 static lexical, entropy & Tranco features)
# ---------------------------------------------------------------------------

DATA_DIR = Path(__file__).resolve().parent / "data"
TRUSTED_DOMAINS_PATH = DATA_DIR / "trusted_domains.txt"

SUSPICIOUS_KEYWORDS = (
    "login",
    "verify",
    "update",
    "secure",
    "bank",
    "account",
    "signin",
    "confirm",
    "password",
    "wallet",
    "billing",
    "suspend",
    "unlock",
    "webscr",
)

PROTECTED_BRANDS = (
    "paypal",
    "google",
    "microsoft",
    "apple",
    "amazon",
    "facebook",
    "instagram",
    "netflix",
    "chase",
    "bankofamerica",
    "wellsfargo",
    "citibank",
    "linkedin",
    "github",
    "dropbox",
    "adobe",
    "yahoo",
    "outlook",
    "whatsapp",
    "binance",
    "coinbase",
    "irctc",
    "hdfc",
    "icici",
    "paytm",
    "sbi",
)

HANDWRITTEN_TRUSTED_DOMAINS = {
    "sbi.co.in",
    "hdfcbank.com",
    "icicibank.com",
    "onlinesbi.sbi",
    "irctc.co.in",
}

TRUSTED_SUFFIXES = (".gov.in", ".ac.in", ".edu")

CURATED_EXTRA_BRAND_DOMAINS = (
    "paypal.com",
    "google.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "facebook.com",
    "instagram.com",
    "netflix.com",
    "chase.com",
    "bankofamerica.com",
    "wellsfargo.com",
    "citibank.com",
    "linkedin.com",
    "github.com",
    "dropbox.com",
    "adobe.com",
    "yahoo.com",
    "outlook.com",
    "whatsapp.com",
    "binance.com",
    "coinbase.com",
    "sbi.co.in",
    "hdfcbank.com",
    "icicibank.com",
    "onlinesbi.sbi",
    "irctc.co.in",
)

COMMON_ADDON_WORDS = {
    "support",
    "login",
    "signin",
    "verify",
    "update",
    "secure",
    "security",
    "auth",
    "portal",
    "online",
    "account",
    "accounts",
    "service",
    "services",
    "help",
    "official",
    "mail",
    "billing",
    "center",
    "app",
    "web",
    "bank",
    "banking",
    "netbanking",
    "kyc",
    "alert",
    "alerts",
    "renew",
    "payment",
    "confirm",
    "unlock",
    "session",
    "user",
    "check",
    "info",
    "id",
    "my",
}

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "adf.ly",
    "rb.gy",
    "cutt.ly",
    "tiny.cc",
    "shorturl.at",
    "bit.do",
    "mcaf.ee",
}

HIGH_RISK_TLDS = {
    "xyz",
    "top",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "work",
    "click",
    "zip",
    "buzz",
    "support",
    "cam",
    "monster",
    "rest",
    "icu",
    "loan",
}

MEDIUM_RISK_TLDS = {
    "info",
    "biz",
    "online",
    "site",
    "club",
    "cc",
    "ru",
    "cn",
    "pw",
    "me",
    "co",
    "io",
}

PUBLIC_SECOND_LEVEL_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "nic.in", "firm.in", "gen.in", "ind.in",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp",
    "co.nz", "co.za", "co.kr", "com.br", "com.mx", "com.sg", "com.tr", "com.cn", "com.hk",
}

SPECIAL_CHARS_PATTERN = re.compile(r"[?=&%_~!$*+,;#]")
TOKEN_SPLIT_PATTERN = re.compile(r"[.\-/_?=&:@]+")
IPV4_REGEX = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")

URL_FEATURE_NAMES: List[str] = [
    "url_length",
    "hostname_length",
    "dot_count",
    "hyphen_count",
    "subdomain_count",
    "has_ip_address",
    "has_at_symbol",
    "uses_https",
    "digit_count",
    "special_char_count",
    "suspicious_keyword_count",
    "is_url_shortener",
    "path_length",
    "query_length",
    "domain_entropy",
    "tld_risk",
    "digit_ratio",
    "is_punycode",
    "digit_to_letter_ratio",
    "longest_token_length",
    "path_segment_count",
    "brand_in_subdomain_or_path",
    "min_edit_distance_top_domain",
    "is_trusted_domain",
]

URL_FEATURE_LABELS: Dict[str, str] = {
    "url_length": "Total URL length",
    "hostname_length": "Hostname length",
    "dot_count": "Number of dots",
    "hyphen_count": "Number of hyphens",
    "subdomain_count": "Subdomain depth",
    "has_ip_address": "Uses raw IP address",
    "has_at_symbol": "Contains '@' symbol",
    "uses_https": "Uses HTTPS scheme",
    "digit_count": "Digit count in URL",
    "special_char_count": "Special character count",
    "suspicious_keyword_count": "Suspicious phishing keywords",
    "is_url_shortener": "Known URL shortener",
    "path_length": "URL path length",
    "query_length": "Query string length",
    "domain_entropy": "Hostname Shannon entropy",
    "tld_risk": "TLD risk tier",
    "digit_ratio": "Ratio of digits to URL length",
    "is_punycode": "Punycode (xn--) domain",
    "digit_to_letter_ratio": "Digit-to-letter ratio",
    "longest_token_length": "Longest URL token length",
    "path_segment_count": "Number of path segments",
    "brand_in_subdomain_or_path": "Brand keyword outside registered domain",
    "min_edit_distance_top_domain": "Edit distance to nearest curated brand",
    "is_trusted_domain": "Trusted domain (Tranco 100k / Allowlist)",
}


def get_registered_domain(hostname: str) -> str:
    """Extract registered domain offline (e.g., accounts.google.com -> google.com, www.sbi.co.in -> sbi.co.in)."""
    host = hostname.strip(".").lower()
    if not host or "." not in host:
        return host
    if _is_ip_hostname(host):
        return host
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    last_two = f"{parts[-2]}.{parts[-1]}"
    if last_two in PUBLIC_SECOND_LEVEL_TLDS and len(parts) >= 3:
        return f"{parts[-3]}.{last_two}"
    return last_two


def _split_domain_sld(reg_domain: str) -> str:
    """Extract the main domain label before the public suffix (e.g. paypal.com -> paypal)."""
    if not reg_domain or "." not in reg_domain:
        return reg_domain
    parts = reg_domain.split(".")
    if len(parts) >= 3 and f"{parts[-2]}.{parts[-1]}" in PUBLIC_SECOND_LEVEL_TLDS:
        return parts[-3]
    return parts[0]


@lru_cache(maxsize=1)
def load_trusted_domains() -> Tuple[set[str], Dict[int, List[Tuple[str, str]]]]:
    """Load Tranco top-100k + allowlist and index curated top-300 brand SLDs by length."""
    tranco_list: List[str] = []
    if TRUSTED_DOMAINS_PATH.exists():
        tranco_list = [
            line.strip().lower()
            for line in TRUSTED_DOMAINS_PATH.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    trusted_set = set(tranco_list) | HANDWRITTEN_TRUSTED_DOMAINS

    # Curated brand comparison set: top 300 Tranco domains + explicit impersonated brands/banks
    curated_domains: List[str] = []
    for dom in list(CURATED_EXTRA_BRAND_DOMAINS) + tranco_list[:300]:
        reg = get_registered_domain(dom)
        if reg not in curated_domains:
            curated_domains.append(reg)

    by_len: Dict[int, List[Tuple[str, str]]] = {}
    seen_sld = set()
    for reg in curated_domains:
        sld = _split_domain_sld(reg)
        if len(sld) < 4 or sld in seen_sld:
            continue
        seen_sld.add(sld)
        by_len.setdefault(len(sld), []).append((reg, sld))

    return trusted_set, by_len


def _bounded_levenshtein(a: str, b: str, max_dist: int = 4) -> int:
    """Compute Levenshtein edit distance, returning max_dist + 1 early if exceeded."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > max_dist:
        return max_dist + 1
    if la > lb:
        a, b = b, a
        la, lb = lb, la

    prev = list(range(la + 1))
    for j in range(1, lb + 1):
        curr = [j] + [0] * la
        bj = b[j - 1]
        row_min = j
        for i in range(1, la + 1):
            cost = 0 if a[i - 1] == bj else 1
            val = min(prev[i] + 1, curr[i - 1] + 1, prev[i - 1] + cost)
            curr[i] = val
            if val < row_min:
                row_min = val
        if row_min > max_dist:
            return max_dist + 1
        prev = curr
    return prev[la]


def _differs_only_by_common_word(cand: str, brand_sld: str) -> bool:
    """Return True if cand equals brand_sld with only a common addon word prepended/appended."""
    if cand == brand_sld:
        return True
    for w in COMMON_ADDON_WORDS:
        if cand in (f"{brand_sld}{w}", f"{w}{brand_sld}", f"{brand_sld}-{w}", f"{w}-{brand_sld}"):
            return True
    return False


def _leet_normalize_variants(token: str) -> List[str]:
    """Normalize common look-alike substitutions (0->o, 1->l/i, 3->e, 5->s, 4->a, vv->w, rn->m)."""
    base = (
        token.replace("0", "o")
        .replace("3", "e")
        .replace("5", "s")
        .replace("4", "a")
        .replace("vv", "w")
        .replace("rn", "m")
    )
    variants = [token]
    if "1" in base:
        for ch in ("l", "i"):
            v = base.replace("1", ch)
            if v not in variants:
                variants.append(v)
    elif base != token:
        variants.append(base)
    return variants


@lru_cache(maxsize=65536)
def find_nearest_curated_brand(reg_domain: str, is_ip: bool) -> Tuple[int, Optional[str]]:
    """Find minimum edit distance (<= 5) against the curated ~300-brand list with strict guards.

    Guards:
        - Applies leet/homoglyph normalization before comparison so short look-alikes
          like g00gle.com are caught without lowering edit-distance limits.
        - Distance 2 allowed ONLY when both candidate and brand SLD are >= 8 chars;
          shorter labels (< 8 chars) allow distance 1 only for typosquat matching.
        - Ignores common addon words and cases differing only by a common word.
    """
    if is_ip or not reg_domain:
        return 5, None

    trusted_set, by_len = load_trusted_domains()
    if reg_domain in trusted_set or any(reg_domain.endswith(suf) for suf in TRUSTED_SUFFIXES):
        return 0, reg_domain
    if not by_len:
        return 5, None

    sld = _split_domain_sld(reg_domain)
    candidates = [sld]
    for tok in sld.split("-"):
        if len(tok) >= 4 and tok != sld and tok not in COMMON_ADDON_WORDS:
            candidates.append(tok)

    best_dist = 5
    best_domain: Optional[str] = None

    for raw_cand in candidates:
        if len(raw_cand) < 4 or raw_cand in COMMON_ADDON_WORDS:
            continue
        for cand in _leet_normalize_variants(raw_cand):
            if len(cand) < 4 or cand in COMMON_ADDON_WORDS:
                continue
            allowed_for_cand = 2 if len(cand) >= 8 else 1
            cand_len = len(cand)

            for target_len in range(max(4, cand_len - allowed_for_cand), cand_len + allowed_for_cand + 1):
                for top_reg, top_sld in by_len.get(target_len, ()):
                    if cand == top_sld:
                        # Exact match ONLY after leet normalization -> treat as typosquat distance 1
                        if raw_cand != cand:
                            return 1, top_reg
                        continue
                    if _differs_only_by_common_word(cand, top_sld):
                        continue
                    effective_max = 2 if (len(cand) >= 8 and len(top_sld) >= 8) else 1
                    dist = _bounded_levenshtein(cand, top_sld, max_dist=min(effective_max, best_dist - 1))
                    if dist <= effective_max and dist < best_dist:
                        best_dist = dist
                        best_domain = top_reg
                        if best_dist == 1:
                            return 1, best_domain

    return best_dist, best_domain


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy of a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return float(-sum((c / length) * math.log2(c / length) for c in counts.values()))


def _is_ip_hostname(hostname: str) -> bool:
    """Check whether hostname represents an IPv4 or IPv6 literal without network calls."""
    cleaned = hostname.strip("[]")
    if not cleaned:
        return False
    if IPV4_REGEX.match(cleaned):
        return True
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def _compute_tld_risk(hostname: str, is_ip: bool) -> float:
    """Assign a heuristic risk tier to the hostname TLD."""
    if is_ip or not hostname or "." not in hostname:
        return 0.8 if is_ip else 0.5
    tld = hostname.rsplit(".", 1)[-1].lower()
    if tld in HIGH_RISK_TLDS:
        return 1.0
    if tld in MEDIUM_RISK_TLDS:
        return 0.5
    return 0.0


def extract_url_features_with_context(url: str) -> Tuple[Dict[str, float], Dict[str, object]]:
    """Extract all 24 static URL features plus interpretable metadata for hybrid rules."""
    raw_url = url.strip()
    candidate = raw_url if "://" in raw_url else f"https://{raw_url}"
    try:
        parsed = urlparse(candidate)
        hostname = (parsed.hostname or "").lower()
    except ValueError:
        parsed = urlparse("https://invalid.local/")
        hostname = ""

    if not hostname and parsed.netloc:
        hostname = parsed.netloc.split("@")[-1].split(":")[0].lower()

    is_ip = _is_ip_hostname(hostname)
    reg_domain = get_registered_domain(hostname)
    reg_sld = _split_domain_sld(reg_domain)

    subdomain_part = ""
    if not is_ip and hostname.endswith(reg_domain) and len(hostname) > len(reg_domain):
        subdomain_part = hostname[: len(hostname) - len(reg_domain)].rstrip(".")

    subdomain_count = 0 if is_ip else max(0, len(hostname.split(".")) - len(reg_domain.split(".")))

    lower_url = raw_url.lower()
    digit_count = sum(ch.isdigit() for ch in raw_url)
    letter_count = sum(ch.isalpha() for ch in raw_url)
    special_char_count = len(SPECIAL_CHARS_PATTERN.findall(raw_url))
    suspicious_keyword_count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in lower_url)

    path_str = parsed.path or ""
    query_str = parsed.query or ""
    path_segment_count = len([seg for seg in path_str.split("/") if seg])

    tokens = [tok for tok in TOKEN_SPLIT_PATTERN.split(lower_url) if tok and tok not in ("http", "https")]
    longest_token_length = max((len(tok) for tok in tokens), default=0)

    is_punycode = 1.0 if "xn--" in hostname else 0.0
    is_shortener = 1.0 if (hostname in URL_SHORTENERS or reg_domain in URL_SHORTENERS) else 0.0

    trusted_set, _ = load_trusted_domains()
    in_trusted_set = (not is_ip) and (reg_domain in trusted_set)
    in_trusted_suffix = (not is_ip) and any(reg_domain.endswith(suf) for suf in TRUSTED_SUFFIXES)
    is_trusted = 1.0 if (in_trusted_set or in_trusted_suffix) else 0.0

    trust_source = None
    if reg_domain in HANDWRITTEN_TRUSTED_DOMAINS:
        trust_source = f"Trusted bank/gov allowlist: {reg_domain}"
    elif in_trusted_suffix:
        matched_suf = next(suf for suf in TRUSTED_SUFFIXES if reg_domain.endswith(suf))
        trust_source = f"Trusted institutional TLD ({matched_suf}): {reg_domain}"
    elif in_trusted_set:
        trust_source = f"Trusted domain (Tranco 100k): {reg_domain}"

    # Brand keyword outside registered domain (use token boundaries for short brands <= 4 chars)
    outside_reg_text = f"{subdomain_part}/{path_str}?{query_str}".lower()
    matched_brand: Optional[str] = None
    for brand in PROTECTED_BRANDS:
        if brand in reg_domain:
            continue
        if len(brand) <= 4:
            if re.search(rf"(?<![a-z0-9]){re.escape(brand)}(?![a-z0-9])", outside_reg_text):
                matched_brand = brand
                break
        elif brand in outside_reg_text:
            matched_brand = brand
            break
    brand_in_sub_or_path = 1.0 if matched_brand else 0.0

    min_edit_dist, nearest_top = find_nearest_curated_brand(reg_domain, is_ip)

    domain_entropy = round(shannon_entropy(hostname), 4)
    tld_risk = _compute_tld_risk(hostname, is_ip)
    url_len = len(raw_url)

    features = {
        "url_length": float(url_len),
        "hostname_length": float(len(hostname)),
        "dot_count": float(raw_url.count(".")),
        "hyphen_count": float(raw_url.count("-")),
        "subdomain_count": float(subdomain_count),
        "has_ip_address": 1.0 if is_ip else 0.0,
        "has_at_symbol": 1.0 if "@" in raw_url else 0.0,
        "uses_https": 1.0 if parsed.scheme.lower() == "https" else 0.0,
        "digit_count": float(digit_count),
        "special_char_count": float(special_char_count),
        "suspicious_keyword_count": float(suspicious_keyword_count),
        "is_url_shortener": is_shortener,
        "path_length": float(len(path_str)),
        "query_length": float(len(query_str)),
        "domain_entropy": domain_entropy,
        "tld_risk": tld_risk,
        "digit_ratio": round(digit_count / max(1, url_len), 4),
        "is_punycode": is_punycode,
        "digit_to_letter_ratio": round(digit_count / max(1, letter_count), 4),
        "longest_token_length": float(longest_token_length),
        "path_segment_count": float(path_segment_count),
        "brand_in_subdomain_or_path": brand_in_sub_or_path,
        "min_edit_distance_top_domain": float(min_edit_dist),
        "is_trusted_domain": is_trusted,
    }

    context = {
        "hostname": hostname,
        "registered_domain": reg_domain,
        "registered_sld": reg_sld,
        "nearest_top_domain": nearest_top,
        "matched_brand": matched_brand,
        "trust_source": trust_source,
    }
    return features, context


def extract_url_features(url: str) -> Dict[str, float]:
    """Extract 24 static features from a URL string without visiting or resolving it."""
    features, _ = extract_url_features_with_context(url)
    return features


def extract_url_features_batch(urls: List[str]) -> pd.DataFrame:
    """Convert a list of URL strings into an ordered DataFrame of 24 features."""
    rows = [extract_url_features(u) for u in urls]
    return pd.DataFrame(rows, columns=URL_FEATURE_NAMES)


# ---------------------------------------------------------------------------
# 2. Suspicious Login Feature Extraction
# ---------------------------------------------------------------------------

LOGIN_FEATURE_NAMES: List[str] = [
    "hour_of_day",
    "failed_attempts_10m",
    "new_device",
    "new_country",
    "distance_from_usual_km",
    "login_frequency",
]


def extract_login_feature_vector(payload: Dict[str, float | int | bool]) -> np.ndarray:
    """Build ordered 2D numpy array for a single login analysis request."""
    row = [
        float(payload["hour_of_day"]),
        float(payload["failed_attempts_10m"]),
        1.0 if payload["new_device"] else 0.0,
        1.0 if payload["new_country"] else 0.0,
        float(payload["distance_from_usual_km"]),
        float(payload["login_frequency"]),
    ]
    return np.array([row], dtype=float)


# ---------------------------------------------------------------------------
# 3. Network Log Feature Extraction
# ---------------------------------------------------------------------------

REQUIRED_NETWORK_COLUMNS: List[str] = [
    "timestamp",
    "src_ip",
    "dst_ip",
    "dst_port",
    "protocol",
    "bytes",
    "duration",
    "flags",
]

COMMON_SAFE_PORTS = {
    20, 21, 22, 25, 53, 80, 110, 123, 143, 443,
    465, 587, 993, 995, 3306, 5432, 6379, 8000, 8080, 8443,
}

HIGH_RISK_PORTS = {
    23, 135, 139, 445, 1337, 1433, 3389, 4444, 5555, 5900, 6667, 8888, 9001, 31337,
}

PROTOCOL_MAP = {"TCP": 0, "UDP": 1, "ICMP": 2}

NETWORK_FEATURE_NAMES: List[str] = [
    "dst_port",
    "is_high_risk_port",
    "is_uncommon_port",
    "protocol_code",
    "log_bytes",
    "duration",
    "bytes_per_sec",
    "is_syn_only",
    "is_rst_flag",
    "src_unique_dst_ports",
    "src_connection_count",
    "src_dst_port_repeat_count",
    "src_dst_repeat_count",
    "bytes_zscore",
]


def extract_network_features(df: pd.DataFrame) -> pd.DataFrame:
    """Extract flow-level and per-source behavioral features from network logs."""
    work = df.copy()
    work["dst_port"] = pd.to_numeric(work["dst_port"], errors="raise").astype(int)
    work["bytes"] = pd.to_numeric(work["bytes"], errors="raise").astype(float).clip(lower=0.0)
    work["duration"] = pd.to_numeric(work["duration"], errors="raise").astype(float).clip(lower=0.0)
    work["protocol_norm"] = work["protocol"].astype(str).str.strip().str.upper()
    work["flags_norm"] = work["flags"].astype(str).str.strip().str.upper()

    group_prefix = ["batch_id"] if "batch_id" in work.columns else []

    work["src_unique_dst_ports"] = work.groupby(group_prefix + ["src_ip"])["dst_port"].transform("nunique")
    work["src_connection_count"] = work.groupby(group_prefix + ["src_ip"])["dst_port"].transform("count")
    work["src_dst_port_repeat_count"] = work.groupby(
        group_prefix + ["src_ip", "dst_ip", "dst_port"]
    )["dst_port"].transform("count")
    work["src_dst_repeat_count"] = work.groupby(
        group_prefix + ["src_ip", "dst_ip"]
    )["dst_port"].transform("count")

    work["log_bytes"] = np.log1p(work["bytes"])
    if "batch_id" in work.columns:
        batch_mean = work.groupby("batch_id")["log_bytes"].transform("mean")
        batch_std = work.groupby("batch_id")["log_bytes"].transform("std").fillna(1.0).clip(lower=0.25)
    else:
        batch_mean = float(work["log_bytes"].mean())
        batch_std = max(float(work["log_bytes"].std(ddof=0)), 0.25)

    work["bytes_zscore"] = (work["log_bytes"] - batch_mean) / batch_std
    work["bytes_per_sec"] = work["bytes"] / np.maximum(work["duration"], 0.01)

    work["is_high_risk_port"] = work["dst_port"].isin(HIGH_RISK_PORTS).astype(float)
    work["is_uncommon_port"] = (~work["dst_port"].isin(COMMON_SAFE_PORTS)).astype(float)
    work["protocol_code"] = work["protocol_norm"].map(PROTOCOL_MAP).fillna(3).astype(float)

    work["is_syn_only"] = work["flags_norm"].isin({"SYN", "S"}).astype(float)
    work["is_rst_flag"] = work["flags_norm"].str.contains("RST|REJ", regex=True).astype(float)

    return work[NETWORK_FEATURE_NAMES].astype(float)
