"""Run Phase 1b honest evaluation (300 unknown-legitimate + 200 real-phishing, feed disabled).

Does NOT tune any thresholds or rules; strictly reports counts, rates, and 20 sample misses.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List

import joblib
import pandas as pd

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.url_service import predict_url_with_bundle

DATA_DIR = Path(__file__).resolve().parent / "data"
MODEL_PATH = Path(__file__).resolve().parent / "models" / "phishing_rf.joblib"
UNKNOWN_LEGIT_PATH = DATA_DIR / "eval_unknown_legit_300.csv"
REAL_PHISH_PATH = DATA_DIR / "eval_real_phishing_200.csv"


def _evaluate_unknown_legitimate(bundle: dict, csv_path: Path) -> Dict[str, object]:
    df = pd.read_csv(csv_path)
    total = len(df)
    safe_count = 0
    suspicious_count = 0
    phishing_count = 0
    misses: List[dict] = []

    for _, row in df.iterrows():
        url = str(row["url"]).strip()
        pred = predict_url_with_bundle(url, bundle, db=None, allow_external=False, allow_local_feed=False)
        verdict = pred["verdict"]
        if verdict == "Safe":
            safe_count += 1
        elif verdict == "Suspicious":
            suspicious_count += 1
            misses.append(pred)
        else:
            phishing_count += 1
            misses.append(pred)

    false_warning_count = suspicious_count + phishing_count
    false_warning_rate = round((false_warning_count / max(1, total)) * 100.0, 2)
    false_phishing_rate = round((phishing_count / max(1, total)) * 100.0, 2)

    print(f"\n=== Unknown-Legitimate Evaluation ({total} Tranco 100k-1M URLs, feed/external disabled) ===")
    print(f"  Safe (<30%)           : {safe_count}/{total} ({round(safe_count / max(1, total) * 100, 2)}%)")
    print(f"  Suspicious (30-70%)   : {suspicious_count}/{total}")
    print(f"  Phishing (>70%)       : {phishing_count}/{total}")
    print(f"  False-Warning Rate    : {false_warning_count}/{total} = {false_warning_rate:.2f}% (Suspicious + Phishing)")
    print(f"  False-Phishing Rate   : {phishing_count}/{total} = {false_phishing_rate:.2f}% (Phishing only)")

    print("\n--- Sample Unknown-Legitimate Misses (up to 20) ---")
    if not misses:
        print("  (None)")
    for item in misses[:20]:
        short_u = item["url"][:72] + ("..." if len(item["url"]) > 72 else "")
        sigs = "; ".join(item["rule_signals"])
        print(f"  [{item['verdict']:10s} | ML {item['ml_probability']:5.1f}% | Risk {item['risk_percentage']:5.1f}%] {short_u} -> {sigs}")

    return {
        "total": total,
        "safe": safe_count,
        "suspicious": suspicious_count,
        "phishing": phishing_count,
        "false_warning_count": false_warning_count,
        "false_warning_rate_pct": false_warning_rate,
        "false_phishing_rate_pct": false_phishing_rate,
    }


def _evaluate_real_phishing(bundle: dict, csv_path: Path) -> Dict[str, object]:
    df = pd.read_csv(csv_path)
    total = len(df)
    phishing_count = 0
    suspicious_count = 0
    safe_count = 0
    misses: List[dict] = []

    for _, row in df.iterrows():
        url = str(row["url"]).strip()
        pred = predict_url_with_bundle(url, bundle, db=None, allow_external=False, allow_local_feed=False)
        verdict = pred["verdict"]
        if verdict == "Phishing":
            phishing_count += 1
        elif verdict == "Suspicious":
            suspicious_count += 1
            misses.append(pred)
        else:
            safe_count += 1
            misses.append(pred)

    # Sort misses so full Safe misses appear first, then Suspicious
    misses.sort(key=lambda m: (0 if m["verdict"] == "Safe" else 1, m["risk_percentage"]))

    flagged_count = phishing_count + suspicious_count
    flagged_rate = round((flagged_count / max(1, total)) * 100.0, 2)
    strict_phishing_rate = round((phishing_count / max(1, total)) * 100.0, 2)
    false_negative_rate = round((safe_count / max(1, total)) * 100.0, 2)

    print(f"\n=== Real-Phishing Evaluation ({total} URLs, local feed & external lookups DISABLED) ===")
    print(f"  Phishing (>70%)       : {phishing_count}/{total} ({strict_phishing_rate:.2f}%)")
    print(f"  Suspicious (30-70%)   : {suspicious_count}/{total}")
    print(f"  Safe (<30%, missed)   : {safe_count}/{total} ({false_negative_rate:.2f}% false-negative rate)")
    print(f"  Total Flagged Rate    : {flagged_count}/{total} = {flagged_rate:.2f}% (Phishing + Suspicious)")

    print("\n--- Sample Real-Phishing Misses / Non-Phishing Verdicts (up to 20) ---")
    if not misses:
        print("  (None)")
    for item in misses[:20]:
        short_u = item["url"][:72] + ("..." if len(item["url"]) > 72 else "")
        sigs = "; ".join(item["rule_signals"])
        print(f"  [{item['verdict']:10s} | ML {item['ml_probability']:5.1f}% | Risk {item['risk_percentage']:5.1f}%] {short_u} -> {sigs}")

    return {
        "total": total,
        "phishing": phishing_count,
        "suspicious": suspicious_count,
        "safe_missed": safe_count,
        "total_flagged_rate_pct": flagged_rate,
        "strict_phishing_rate_pct": strict_phishing_rate,
        "false_negative_rate_pct": false_negative_rate,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate ML + rules honestly on 300 unknown-legit + 200 real-phish.")
    parser.add_argument("--unknown-csv", type=Path, default=UNKNOWN_LEGIT_PATH)
    parser.add_argument("--phishing-csv", type=Path, default=REAL_PHISH_PATH)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args()

    bundle = joblib.load(MODEL_PATH)
    legit_stats = _evaluate_unknown_legitimate(bundle, args.unknown_csv)
    phish_stats = _evaluate_real_phishing(bundle, args.phishing_csv)

    summary = {"unknown_legitimate": legit_stats, "real_phishing": phish_stats}
    if args.json_out:
        args.json_out.write_text(json.dumps(summary, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
