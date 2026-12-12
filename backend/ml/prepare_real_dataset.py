"""Prepare a clean, deduplicated, length-matched real-world Phishing URL dataset.

Sources (in ml/data/):
    - phishing_site_urls.csv (columns: URL, Label with 'good' / 'bad')
    - top-1m.csv             (no header: rank, domain from Tranco)

Outputs (in ml/data/):
    - phishing_urls.csv      (up to 150,000 balanced rows: url, label)
    - trusted_domains.txt    (top 100,000 Tranco registered domains, one per line)

Normalization & Anti-Artifact Design:
    1. Both classes are normalized identically to `https://` so `uses_https` never leaks.
    2. Tranco legitimate URLs include varied paths, multi-segment slugs, subdomains, and queries.
    3. Length-bucket stratified resampling aligns phishing and legitimate URL length distributions.
"""

from __future__ import annotations

import random
import re
from pathlib import Path
from typing import Dict, List
from urllib.parse import urlparse

import numpy as np
import pandas as pd

from ml.feature_extractors import (
    HANDWRITTEN_TRUSTED_DOMAINS,
    TRUSTED_SUFFIXES,
    get_registered_domain,
)

DATA_DIR = Path(__file__).resolve().parent / "data"
PHISHING_RAW_PATH = DATA_DIR / "phishing_site_urls.csv"
TRANCO_RAW_PATH = DATA_DIR / "top-1m.csv"
OUTPUT_CSV_PATH = DATA_DIR / "phishing_urls.csv"
TRUSTED_DOMAINS_PATH = DATA_DIR / "trusted_domains.txt"

EVAL_EXCLUSION_FILES = (
    "eval_unknown_legit_300.csv",
    "eval_real_phishing_200.csv",
    "manual_test_urls.csv",
    "holdout_urls.csv",
    "final_test_urls.csv",
)

SCHEME_PREFIX_RE = re.compile(r"^https?://", re.IGNORECASE)
NORMALIZED_SCHEME = "https://"
RNG_SEED = 42

TRUSTED_LIMIT = 100_000
MAX_TOTAL_ROWS = 150_000  # 75,000 per class
LENGTH_BINS = [0, 30, 45, 60, 80, 110, 160, 1025]
LENGTH_LABELS = ["<=30", "31-45", "46-60", "61-80", "81-110", "111-160", "161+"]


def _is_clean_url(raw: str) -> bool:
    """Reject empty, non-ASCII, whitespace-containing, or malformed URL strings."""
    if not raw or not isinstance(raw, str):
        return False
    s = raw.strip()
    if len(s) < 4 or len(s) > 1024:
        return False
    if not s.isascii():
        return False
    if any(ch.isspace() or ord(ch) < 32 for ch in s):
        return False
    no_scheme = SCHEME_PREFIX_RE.sub("", s)
    host = no_scheme.split("/", 1)[0].split("?", 1)[0].split(":", 1)[0]
    if "." not in host or host.startswith(".") or host.endswith("."):
        return False
    try:
        parsed = urlparse(f"{NORMALIZED_SCHEME}{no_scheme.lstrip('/')}")
        _ = parsed.hostname
    except ValueError:
        return False
    return True


def normalize_url(raw: str) -> str:
    """Strip whitespace and enforce consistent `https://` scheme across both classes."""
    cleaned = raw.strip()
    without_scheme = SCHEME_PREFIX_RE.sub("", cleaned).lstrip("/")
    return f"{NORMALIZED_SCHEME}{without_scheme}"


def _build_tranco_url(domain: str, rng: random.Random, force_long: bool = False) -> str:
    """Synthesize realistic legitimate URLs across short, medium, and long path profiles."""
    subdomains = ["", "", "", "www.", "www.", "accounts.", "docs.", "support.", "en.", "shop.", "portal."]
    short_paths = ["", "/", "/login", "/signin", "/pricing", "/about", "/docs/index.html"]
    medium_paths = [
        "/account/settings",
        "/search?q=machine+learning",
        f"/products/{rng.randint(100, 99999)}",
        "/docs/3/library/urllib.parse.html",
        "/wiki/Machine_learning",
        f"/articles/2026/{rng.randint(1, 12):02d}/release-notes",
        "/web/personal-banking/home",
    ]
    long_paths = [
        f"/orders/{rng.randint(100000, 999999)}/tracking/shipment-status?session_id={rng.randint(10000, 99999)}&utm_source=portal",
        f"/en-us/documentation/security/architecture/identity-protection-overview-{rng.randint(1000, 9999)}?view=detailed",
        f"/personal/ways-to-bank/online-banking/digital-services/account-summary-{rng.randint(100, 999)}.html",
        f"/questions/{rng.randint(1000000, 9999999)}/configuring-oauth2-authentication-and-token-validation-middleware",
        f"/catalog/category/electronics/laptops/item-{rng.randint(10000, 99999)}?sort=relevance&page={rng.randint(1, 9)}&filter=verified",
    ]

    sub = rng.choice(subdomains)
    if domain.startswith("www.") and sub:
        sub = ""
    if force_long:
        path = rng.choice(long_paths)
    else:
        roll = rng.random()
        if roll < 0.25:
            path = rng.choice(short_paths)
        elif roll < 0.65:
            path = rng.choice(medium_paths)
        else:
            path = rng.choice(long_paths)
    return f"{NORMALIZED_SCHEME}{sub}{domain}{path}"


def _print_length_stats(df: pd.DataFrame, title: str) -> None:
    print(f"\n--- URL Length Statistics ({title}) ---")
    for lbl in ("phishing", "legitimate"):
        lengths = df[df["label"] == lbl]["url"].astype(str).str.len()
        print(
            f"  {lbl:10s}: n={len(lengths):6d} | mean={lengths.mean():5.1f} | "
            f"std={lengths.std():5.1f} | p25={lengths.quantile(0.25):5.1f} | "
            f"median={lengths.median():5.1f} | p75={lengths.quantile(0.75):5.1f}"
        )


def check_dataset_artifacts(df: pd.DataFrame) -> None:
    """Warn if phishing and legitimate rows diverge sharply on formatting artifacts."""
    print("\n--- Dataset Artifact Check ---")
    stats: Dict[str, Dict[str, float]] = {}
    for lbl in ("phishing", "legitimate"):
        sub = df[df["label"] == lbl]["url"].astype(str)
        parsed = sub.map(urlparse)
        stats[lbl] = {
            "https_pct": round(float(sub.str.startswith("https://").mean()) * 100, 2),
            "http_pct": round(float(sub.str.startswith("http://").mean()) * 100, 2),
            "has_path_pct": round(float(parsed.map(lambda p: len(p.path.strip("/")) > 0).mean()) * 100, 2),
            "has_query_pct": round(float(parsed.map(lambda p: len(p.query) > 0).mean()) * 100, 2),
            "avg_len": round(float(sub.str.len().mean()), 1),
        }
        print(f"  {lbl:10s}: {stats[lbl]}")

    len_gap = abs(stats["phishing"]["avg_len"] - stats["legitimate"]["avg_len"])
    path_gap = abs(stats["phishing"]["has_path_pct"] - stats["legitimate"]["has_path_pct"])
    if len_gap > 10.0:
        print(f"  [WARNING] Mean URL length gap is {len_gap:.1f} chars!")
    if path_gap > 25.0:
        print(f"  [WARNING] Path presence gap is {path_gap:.1f}%!")
    if len_gap <= 10.0 and path_gap <= 25.0:
        print("  [OK] Scheme (100% https://), path presence, and URL length distributions are well aligned.")


def _load_eval_exclusions() -> tuple[set[str], set[str]]:
    """Collect evaluation URLs and registered domains that must never enter training data."""
    excl_urls: set[str] = set()
    excl_domains: set[str] = set()
    for fname in EVAL_EXCLUSION_FILES:
        p = DATA_DIR / fname
        if not p.exists():
            continue
        edf = pd.read_csv(p)
        col = "url" if "url" in edf.columns else edf.columns[0]
        for raw in edf[col].dropna().astype(str):
            if _is_clean_url(raw):
                norm = normalize_url(raw)
                excl_urls.add(norm)
                try:
                    host = (urlparse(norm).hostname or "").lower()
                except ValueError:
                    host = ""
                if host:
                    excl_domains.add(get_registered_domain(host))
    return excl_urls, excl_domains


def main() -> None:
    if not PHISHING_RAW_PATH.exists() or not TRANCO_RAW_PATH.exists():
        raise FileNotFoundError("Ensure phishing_site_urls.csv and top-1m.csv exist in ml/data/.")

    rng = random.Random(RNG_SEED)
    excl_urls, excl_domains = _load_eval_exclusions()

    # 1. Save Top 100,000 Tranco domains offline
    tranco_df = pd.read_csv(TRANCO_RAW_PATH, header=None, names=["rank", "domain"])
    tranco_df["domain"] = tranco_df["domain"].astype(str).str.strip().str.lower()
    tranco_df = tranco_df[tranco_df["domain"].map(lambda d: d.isascii() and "." in d and not any(c.isspace() for c in d))]

    top_100k = tranco_df.head(TRUSTED_LIMIT)["domain"].tolist()
    top_100k_set = set(top_100k) | HANDWRITTEN_TRUSTED_DOMAINS
    TRUSTED_DOMAINS_PATH.write_text("\n".join(top_100k) + "\n", encoding="utf-8")
    print(f"Saved {len(top_100k)} trusted domains -> {TRUSTED_DOMAINS_PATH}")

    # 2. Load & clean phishing_site_urls.csv (excluding any frozen eval URLs)
    raw_df = pd.read_csv(PHISHING_RAW_PATH)
    raw_df["URL"] = raw_df["URL"].astype(str).str.strip()
    raw_df["Label"] = raw_df["Label"].astype(str).str.strip().str.lower()
    raw_df = raw_df[raw_df["URL"].map(_is_clean_url)].copy()
    raw_df["url"] = raw_df["URL"].map(normalize_url)
    raw_df = raw_df[~raw_df["url"].isin(excl_urls)]
    raw_df = raw_df.drop_duplicates(subset=["url"], keep="first")

    bad_pool = raw_df[raw_df["Label"] == "bad"]["url"].tolist()
    good_pool = raw_df[raw_df["Label"] == "good"]["url"].tolist()

    # 3. Synthesize Tranco legitimate URLs heavily weighted toward unknown (100k-1M) domains
    #    so the ML classifier learns lexical features instead of using `is_trusted_domain == 0` as a shortcut.
    tranco_top = [d for d in top_100k if get_registered_domain(d) not in excl_domains]
    tranco_tail = [
        d
        for d in tranco_df.iloc[100_000:1_000_000]["domain"].tolist()
        if (
            get_registered_domain(d) not in top_100k_set
            and not any(get_registered_domain(d).endswith(suf) for suf in TRUSTED_SUFFIXES)
            and get_registered_domain(d) not in excl_domains
            and d not in excl_domains
        )
    ]
    tranco_urls: List[str] = []
    seen_all = set(bad_pool) | set(good_pool) | excl_urls
    target_tranco = 95_000
    while len(tranco_urls) < target_tranco:
        dom = rng.choice(tranco_top) if rng.random() < 0.15 else rng.choice(tranco_tail)
        force_long = rng.random() < 0.45
        cand = _build_tranco_url(dom, rng, force_long=force_long)
        if cand not in seen_all and _is_clean_url(cand):
            seen_all.add(cand)
            tranco_urls.append(cand)

    raw_before_df = pd.concat(
        [
            pd.DataFrame({"url": bad_pool, "label": "phishing"}),
            pd.DataFrame({"url": good_pool[:40_000] + tranco_urls, "label": "legitimate"}),
        ],
        ignore_index=True,
    )
    _print_length_stats(raw_before_df, "BEFORE length-bucket resampling")

    # 4. Length-bucket stratified resampling up to MAX_TOTAL_ROWS (150,000 = 75k per class)
    raw_before_df["len"] = raw_before_df["url"].str.len()
    raw_before_df["len_bin"] = pd.cut(raw_before_df["len"], bins=LENGTH_BINS, labels=LENGTH_LABELS)

    target_per_class = MAX_TOTAL_ROWS // 2
    phish_parts = []
    legit_parts = []
    matched_total = 0

    bin_pairs = []
    for b in LENGTH_LABELS:
        p_bin = raw_before_df[(raw_before_df["label"] == "phishing") & (raw_before_df["len_bin"] == b)]
        l_bin = raw_before_df[(raw_before_df["label"] == "legitimate") & (raw_before_df["len_bin"] == b)]
        cap = min(len(p_bin), len(l_bin))
        bin_pairs.append((b, p_bin, l_bin, cap))
        matched_total += cap

    scale = min(1.0, target_per_class / max(1, matched_total))
    for _, p_bin, l_bin, cap in bin_pairs:
        take = max(1, int(round(cap * scale))) if cap > 0 else 0
        if take > 0:
            phish_parts.append(p_bin.sample(n=min(take, len(p_bin)), random_state=RNG_SEED))
            legit_parts.append(l_bin.sample(n=min(take, len(l_bin)), random_state=RNG_SEED))

    phish_res = pd.concat(phish_parts, ignore_index=True)
    legit_res = pd.concat(legit_parts, ignore_index=True)
    n_final = min(len(phish_res), len(legit_res), target_per_class)

    balanced = pd.concat(
        [
            phish_res.sample(n=n_final, random_state=RNG_SEED)[["url", "label"]],
            legit_res.sample(n=n_final, random_state=RNG_SEED)[["url", "label"]],
        ],
        ignore_index=True,
    )
    balanced = balanced.sample(frac=1.0, random_state=RNG_SEED).reset_index(drop=True)

    _print_length_stats(balanced, "AFTER length-bucket resampling")
    balanced.to_csv(OUTPUT_CSV_PATH, index=False)
    print(f"\nSaved {len(balanced)} balanced real URLs -> {OUTPUT_CSV_PATH}")
    print("Final class balance:", balanced["label"].value_counts().to_dict())
    check_dataset_artifacts(balanced)


if __name__ == "__main__":
    main()
