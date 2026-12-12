"""Evaluate trained phishing model + hybrid rules on a test-only URL CSV."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import joblib
import pandas as pd

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.model_loader import resolve_model_path
from app.services.url_service import predict_url_with_bundle

DEFAULT_DATA_PATH = Path(__file__).resolve().parent / "data" / "manual_test_urls.csv"
MODEL_PATH = resolve_model_path("phishing_url")


def evaluate_csv(csv_path: Path) -> None:
    bundle = joblib.load(MODEL_PATH)
    df = pd.read_csv(csv_path)

    rows = []
    wrong = []
    for _, r in df.iterrows():
        url = str(r["url"]).strip()
        expected = str(r["expected_label"]).strip().lower()
        pred = predict_url_with_bundle(url, bundle)
        predicted = pred["label"]
        verdict = pred["verdict"]
        risk = pred["risk_percentage"]
        ml_prob = pred["ml_probability"]
        rules = "; ".join(pred["rule_signals"])
        ok = predicted == expected
        rows.append((url, expected, predicted, verdict, ml_prob, risk, rules, ok))
        if not ok:
            wrong.append((url, expected, predicted, verdict, ml_prob, risk, rules, pred["top_5_contributions"]))

    print(f"\nEvaluation file: {csv_path.name} ({len(rows)} URLs)")
    print(f"{'URL':<60} | {'Expected':<10} | {'Predicted':<10} | {'Verdict':<10} | {'ML%':>6} | {'Risk%':>6} | {'Rules Fired'}")
    print("-" * 158)
    for url, exp, pred_lbl, verdict, ml_p, risk, rules, ok in rows:
        short_url = (url[:57] + "...") if len(url) > 60 else url
        mark = "" if ok else " [WRONG]"
        print(f"{short_url:<60} | {exp:<10} | {pred_lbl:<10} | {verdict:<10} | {ml_p:6.2f} | {risk:6.2f} | {rules}{mark}")

    correct = len(rows) - len(wrong)
    print(f"\nScore ({csv_path.name}): {correct}/{len(rows)} correct ({len(wrong)} wrong)")

    if wrong:
        print("\n=== Wrong Predictions Detail ===")
        for url, exp, pred_lbl, verdict, ml_p, risk, rules, top5 in wrong:
            print(f"- URL: {url}")
            print(f"  Expected: {exp}, Predicted: {pred_lbl} ({verdict}), ML%: {ml_p}, Final Risk%: {risk}")
            print(f"  Rules: {rules}")
            print(f"  Top contribs: {[(c.feature, c.value, c.contribution) for c in top5]}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate phishing model + rules on a labeled test CSV.")
    parser.add_argument("--csv", type=Path, default=DEFAULT_DATA_PATH)
    args = parser.parse_args()
    evaluate_csv(args.csv)


if __name__ == "__main__":
    main()
