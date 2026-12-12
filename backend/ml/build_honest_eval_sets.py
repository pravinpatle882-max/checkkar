"""Build frozen honest evaluation sets for Phase 1b (strictly disjoint from training & local feed).

Outputs in `ml/data/`:
    - eval_unknown_legit_300.csv   (300 realistic URLs from Tranco ranks 100,001-1,000,000)
    - eval_real_phishing_200.csv   (200 real phishing URLs not in phishing_urls.csv or known_phishing_urls.txt)
"""

from __future__ import annotations

import argparse
import random
import sys
from pathlib import Path
from typing import List, Set
from urllib.parse import urlparse

import pandas as pd

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.feature_extractors import (
    HANDWRITTEN_TRUSTED_DOMAINS,
    TRUSTED_SUFFIXES,
    get_registered_domain,
    load_trusted_domains,
)
from ml.prepare_real_dataset import _build_tranco_url, _is_clean_url, normalize_url

DATA_DIR = Path(__file__).resolve().parent / "data"
TRANCO_RAW_PATH = DATA_DIR / "top-1m.csv"
PHISHING_RAW_PATH = DATA_DIR / "phishing_site_urls.csv"
TRAIN_CSV_PATH = DATA_DIR / "phishing_urls.csv"
KNOWN_FEED_PATH = DATA_DIR / "known_phishing_urls.txt"

OUT_UNKNOWN_LEGIT = DATA_DIR / "eval_unknown_legit_300.csv"
OUT_REAL_PHISH = DATA_DIR / "eval_real_phishing_200.csv"


def _extract_domain(url: str) -> str:
    try:
        host = (urlparse(url if "://" in url else f"https://{url}").hostname or "").lower()
    except ValueError:
        return ""
    return get_registered_domain(host) if host else ""


def _load_existing_urls_and_domains() -> tuple[Set[str], Set[str]]:
    seen_urls: Set[str] = set()
    seen_domains: Set[str] = set()

    for csv_name in ("phishing_urls.csv", "manual_test_urls.csv", "holdout_urls.csv", "final_test_urls.csv"):
        p = DATA_DIR / csv_name
        if p.exists():
            df = pd.read_csv(p)
            col = "url" if "url" in df.columns else df.columns[0]
            for raw in df[col].dropna().astype(str):
                norm = normalize_url(raw)
                seen_urls.add(norm)
                dom = _extract_domain(norm)
                if dom:
                    seen_domains.add(dom)

    if KNOWN_FEED_PATH.exists():
        for line in KNOWN_FEED_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
            raw = line.strip()
            if not raw or raw.startswith("#"):
                continue
            norm = normalize_url(raw)
            seen_urls.add(norm)
            dom = _extract_domain(norm)
            if dom:
                seen_domains.add(dom)

    return seen_urls, seen_domains


def build_unknown_legitimate_300(seed: int = 2026) -> Path:
    """Sample 300 Tranco tail domains (ranks 100,001-1,000,000, outside trusted list & train set)."""
    trusted_set, _ = load_trusted_domains()
    seen_urls, seen_domains = _load_existing_urls_and_domains()

    tranco_df = pd.read_csv(TRANCO_RAW_PATH, header=None, names=["rank", "domain"])
    tail_df = tranco_df.iloc[100_000:1_000_000].copy()
    tail_df["domain"] = tail_df["domain"].astype(str).str.strip().str.lower()

    candidates: List[str] = []
    for dom in tail_df["domain"].tolist():
        if not dom.isascii() or "." not in dom or any(c.isspace() for c in dom):
            continue
        reg = get_registered_domain(dom)
        if (
            reg in trusted_set
            or reg in HANDWRITTEN_TRUSTED_DOMAINS
            or any(reg.endswith(suf) for suf in TRUSTED_SUFFIXES)
            or reg in seen_domains
            or dom in seen_domains
        ):
            continue
        candidates.append(dom)

    rng = random.Random(seed)
    rng.shuffle(candidates)

    rows = []
    used_regs: Set[str] = set()
    for dom in candidates:
        reg = get_registered_domain(dom)
        if reg in used_regs:
            continue
        url = _build_tranco_url(dom, rng, force_long=False)
        if url in seen_urls or not _is_clean_url(url):
            continue
        used_regs.add(reg)
        rows.append({"url": url, "expected_label": "legitimate"})
        if len(rows) == 300:
            break

    pd.DataFrame(rows).to_csv(OUT_UNKNOWN_LEGIT, index=False)
    print(f"Saved {len(rows)} unknown-legitimate evaluation URLs -> {OUT_UNKNOWN_LEGIT}")
    return OUT_UNKNOWN_LEGIT


def build_real_phishing_200(feed_file: Path | None = None, seed: int = 2026) -> Path:
    """Select 200 real phishing URLs not in local feed or training data."""
    seen_urls, _ = _load_existing_urls_and_domains()
    pool: List[str] = []

    if feed_file and feed_file.exists():
        for line in feed_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            raw = line.strip()
            if not raw or raw.startswith("#") or not _is_clean_url(raw):
                continue
            norm = normalize_url(raw)
            if norm not in seen_urls and norm not in pool:
                pool.append(norm)
        source_desc = feed_file.name
    else:
        raw_df = pd.read_csv(PHISHING_RAW_PATH)
        raw_df["URL"] = raw_df["URL"].astype(str).str.strip()
        raw_df["Label"] = raw_df["Label"].astype(str).str.strip().str.lower()
        bad_df = raw_df[raw_df["Label"] == "bad"]
        for raw in bad_df["URL"].tolist():
            if not _is_clean_url(raw):
                continue
            norm = normalize_url(raw)
            if norm not in seen_urls:
                pool.append(norm)
        pool = list(dict.fromkeys(pool))
        source_desc = "held-out phishing_site_urls.csv (bad)"

    rng = random.Random(seed)
    rng.shuffle(pool)
    chosen = pool[:200]
    rows = [{"url": u, "expected_label": "phishing"} for u in chosen]
    pd.DataFrame(rows).to_csv(OUT_REAL_PHISH, index=False)
    print(f"Saved {len(rows)} real-phishing evaluation URLs from {source_desc} -> {OUT_REAL_PHISH}")
    return OUT_REAL_PHISH


def main() -> None:
    parser = argparse.ArgumentParser(description="Build frozen Phase 1b honest evaluation CSVs.")
    parser.add_argument(
        "--phish-feed-file",
        type=Path,
        default=None,
        help="Optional local copy of downloaded OpenPhish/PhishTank feed file to sample 200 phishing URLs from.",
    )
    args = parser.parse_args()
    build_unknown_legitimate_300()
    build_real_phishing_200(feed_file=args.phish_feed_file)


if __name__ == "__main__":
    main()
