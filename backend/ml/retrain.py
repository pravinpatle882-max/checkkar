"""Scheduled retraining pipeline for CyberShield AI Phishing URL Detector.

Usage:
    python -m ml.retrain
    python ml/retrain.py --feed-url https://openphish.com/feed.txt

Steps:
    1. Optionally fetches fresh OpenPhish-style plain-text feed URLs into `ml/data/known_phishing_urls.txt`
       (skips silently if offline or `--feed-url` is omitted).
    2. Rebuilds the length-matched 150k dataset (`prepare_real_dataset.main()`) and appends any new
       clean local feed URLs + verified analyst feedback (`scan_feedback` in SQLite).
    3. Re-runs `train_phishing_model()` comparing Random Forest vs HistGradientBoosting and saves
       the winning model + updated metrics/confusion matrix PNG.
"""

from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path
from typing import List, Optional, Tuple

import httpx
import pandas as pd

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.prepare_real_dataset import (
    DATA_DIR,
    OUTPUT_CSV_PATH,
    _is_clean_url,
    main as prepare_dataset_main,
    normalize_url,
)
from ml.train_phishing_model import train_phishing_model

KNOWN_FEED_PATH = DATA_DIR / "known_phishing_urls.txt"
DB_PATH = BACKEND_DIR / "cybershield.db"


def _refresh_feed_from_url(feed_url: str) -> int:
    """Download fresh plain-text URLs and merge into known_phishing_urls.txt."""
    try:
        with httpx.Client(timeout=8.0, follow_redirects=True) as client:
            resp = client.get(feed_url)
            resp.raise_for_status()
        incoming = [
            line.strip()
            for line in resp.text.splitlines()
            if line.strip() and not line.strip().startswith("#") and _is_clean_url(line.strip())
        ]
    except Exception as exc:
        print(f"[retrain] Skipping remote feed refresh ({exc}); using existing local feed.")
        return 0

    existing = set()
    if KNOWN_FEED_PATH.exists():
        existing = {
            line.strip()
            for line in KNOWN_FEED_PATH.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }

    merged = sorted(existing | set(incoming))
    header = "# Local OpenPhish-style phishing URL feed (one URL per line)\n"
    KNOWN_FEED_PATH.write_text(header + "\n".join(merged) + "\n", encoding="utf-8")
    print(f"[retrain] Merged {len(incoming)} feed URLs -> total {len(merged)} in {KNOWN_FEED_PATH.name}")
    return len(merged)


def _load_feedback_rows() -> List[Tuple[str, str]]:
    """Read ONLY admin-reviewed analyst feedback corrections from SQLite."""
    if not DB_PATH.exists():
        return []
    try:
        conn = sqlite3.connect(str(DB_PATH))
        rows = conn.execute(
            """
            SELECT u.url, f.user_says
            FROM scan_feedback f
            JOIN url_scan_logs u ON u.id = f.scan_id
            WHERE f.reviewed = 1
            """
        ).fetchall()
        conn.close()
    except Exception:
        return []

    mapped = []
    for raw_url, user_says in rows:
        if _is_clean_url(raw_url):
            lbl = "phishing" if str(user_says).lower() == "phishing" else "legitimate"
            mapped.append((normalize_url(raw_url), lbl))
    return mapped


def run_retrain(feed_url: Optional[str] = None) -> dict:
    """Rebuild dataset from feeds + feedback and retrain the Phishing URL model."""
    print("[retrain] Step 1/3: Checking phishing feeds...")
    if feed_url:
        _refresh_feed_from_url(feed_url)

    print("[retrain] Step 2/3: Rebuilding real length-matched dataset...")
    prepare_dataset_main()

    feedback_rows = _load_feedback_rows()
    if feedback_rows:
        df = pd.read_csv(OUTPUT_CSV_PATH)
        fb_df = pd.DataFrame(feedback_rows, columns=["url", "label"])
        df = pd.concat([df, fb_df], ignore_index=True).drop_duplicates(subset=["url"], keep="last")
        df.to_csv(OUTPUT_CSV_PATH, index=False)
        print(f"[retrain] Incorporated {len(fb_df)} analyst feedback rows -> {len(df)} total rows")

    print("[retrain] Step 3/3: Training & evaluating candidate models...")
    return train_phishing_model(OUTPUT_CSV_PATH)


def main() -> None:
    parser = argparse.ArgumentParser(description="Scheduled dataset rebuild & retraining for CyberShield AI.")
    parser.add_argument(
        "--feed-url",
        type=str,
        default=None,
        help="Optional plain-text phishing feed URL (e.g. https://openphish.com/feed.txt) to merge before retraining.",
    )
    args = parser.parse_args()
    run_retrain(feed_url=args.feed_url)


if __name__ == "__main__":
    main()
