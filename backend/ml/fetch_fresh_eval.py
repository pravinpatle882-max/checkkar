"""Download a fresh OpenPhish feed snapshot into a dated evaluation CSV, strictly disjoint from training/feed/prior evals.

Usage:
    python -m ml.fetch_fresh_eval
    python ml/fetch_fresh_eval.py --feed-url https://openphish.com/feed.txt
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path
from typing import List, Set

import httpx
import pandas as pd

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.prepare_real_dataset import DATA_DIR, _is_clean_url, normalize_url

DEFAULT_FEED_URL = "https://openphish.com/feed.txt"
KNOWN_FEED_PATH = DATA_DIR / "known_phishing_urls.txt"
PRIOR_DATASETS = (
    "phishing_urls.csv",
    "phishing_site_urls.csv",
    "manual_test_urls.csv",
    "holdout_urls.csv",
    "final_test_urls.csv",
    "eval_unknown_legit_300.csv",
    "eval_real_phishing_200.csv",
    "eval_legit_platform_100.csv",
)


def _load_all_excluded_urls() -> Set[str]:
    excluded: Set[str] = set()

    for fname in PRIOR_DATASETS:
        p = DATA_DIR / fname
        if not p.exists():
            continue
        df = pd.read_csv(p)
        col = "url" if "url" in df.columns else ("URL" if "URL" in df.columns else df.columns[0])
        for raw in df[col].dropna().astype(str):
            if _is_clean_url(raw):
                excluded.add(normalize_url(raw))

    for p in DATA_DIR.glob("eval_fresh_phishing*.csv"):
        df = pd.read_csv(p)
        col = "url" if "url" in df.columns else df.columns[0]
        for raw in df[col].dropna().astype(str):
            if _is_clean_url(raw):
                excluded.add(normalize_url(raw))

    if KNOWN_FEED_PATH.exists():
        for line in KNOWN_FEED_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
            raw = line.strip()
            if raw and not raw.startswith("#") and _is_clean_url(raw):
                excluded.add(normalize_url(raw))

    return excluded


def fetch_fresh_eval(feed_url: str = DEFAULT_FEED_URL) -> Path:
    """Download feed plain-text list (never fetching URLs inside) and save dated disjoint eval CSV."""
    print(f"[fetch_fresh_eval] Downloading feed list from {feed_url} ...")
    with httpx.Client(timeout=15.0, follow_redirects=True) as client:
        resp = client.get(feed_url)
        resp.raise_for_status()

    excluded = _load_all_excluded_urls()
    fresh_urls: List[str] = []
    seen_fresh: Set[str] = set()

    raw_lines = [ln.strip() for ln in resp.text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    for raw in raw_lines:
        if not _is_clean_url(raw):
            continue
        norm = normalize_url(raw)
        if norm in excluded or norm in seen_fresh:
            continue
        seen_fresh.add(norm)
        fresh_urls.append(norm)

    date_str = datetime.now().strftime("%Y-%m-%d")
    out_path = DATA_DIR / f"eval_fresh_phishing_{date_str}.csv"
    pd.DataFrame([{"url": u, "expected_label": "phishing"} for u in fresh_urls]).to_csv(out_path, index=False)

    print(
        f"[fetch_fresh_eval] Downloaded {len(raw_lines)} lines, kept {len(fresh_urls)} fresh unseen URLs -> {out_path}"
    )
    return out_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Fetch fresh dated OpenPhish evaluation CSV without overlap.")
    parser.add_argument("--feed-url", type=str, default=DEFAULT_FEED_URL)
    args = parser.parse_args()
    fetch_fresh_eval(feed_url=args.feed_url)


if __name__ == "__main__":
    main()
