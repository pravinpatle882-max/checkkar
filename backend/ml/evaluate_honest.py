"""Run Phase 1c honest evaluation (300 unknown-legit + 200 real-phish, feed disabled).

Supports `--external off|on`:
  - `off`: static ML + rules only (local feed disabled)
  - `on`:  live authoritative IANA RDAP + optional Safe Browsing (2-second budget, local feed disabled)

Does NOT tune any thresholds or rules; strictly reports counts, rates, platform vs normal breakdown,
RDAP status audit, and 20 worst misses.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import joblib
import pandas as pd

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import get_settings
from app.database import SessionLocal, init_db
from app.models import DomainIntelCache
from app.services.domain_age import fetch_rdap_http_detailed
from app.services.model_loader import resolve_model_path
from app.services.url_service import predict_url_with_bundle
from ml.feature_extractors import extract_url_features_with_context

DATA_DIR = Path(__file__).resolve().parent / "data"
MODEL_PATH = resolve_model_path("phishing_url")
UNKNOWN_LEGIT_PATH = DATA_DIR / "eval_unknown_legit_300.csv"
REAL_PHISH_PATH = DATA_DIR / "eval_real_phishing_200.csv"


def _score_urls(
    urls: List[str],
    bundle: dict,
    allow_external: bool,
    max_workers: int = 6,
) -> List[Tuple[dict, dict]]:
    if not allow_external:
        results = []
        for u in urls:
            _, ctx = extract_url_features_with_context(u)
            pred = predict_url_with_bundle(u, bundle, db=None, allow_external=False, allow_local_feed=False)
            results.append((pred, ctx))
        return results

    def _worker(u: str) -> Tuple[dict, dict]:
        _, ctx = extract_url_features_with_context(u)
        db = SessionLocal()
        try:
            pred = predict_url_with_bundle(u, bundle, db=db, allow_external=True, allow_local_feed=False)
            return pred, ctx
        finally:
            db.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        return list(pool.map(_worker, urls))


def _evaluate_unknown_legitimate(bundle: dict, csv_path: Path, allow_external: bool, mode_label: str) -> Dict[str, object]:
    df = pd.read_csv(csv_path)
    urls = [str(u).strip() for u in df["url"].tolist()]
    scored = _score_urls(urls, bundle, allow_external=allow_external)

    total = len(scored)
    safe_count = 0
    suspicious_count = 0
    phishing_count = 0
    rdap_hits = 0
    misses: List[dict] = []

    for pred, _ in scored:
        if "RDAP" in pred.get("data_sources", []):
            rdap_hits += 1
        verdict = pred["verdict"]
        if verdict == "Safe":
            safe_count += 1
        elif verdict == "Suspicious":
            suspicious_count += 1
            misses.append(pred)
        else:
            phishing_count += 1
            misses.append(pred)

    misses.sort(key=lambda m: -m["risk_percentage"])

    false_warning_count = suspicious_count + phishing_count
    false_warning_rate = round((false_warning_count / max(1, total)) * 100.0, 2)
    false_phishing_rate = round((phishing_count / max(1, total)) * 100.0, 2)

    print(f"\n=== Unknown-Legitimate Evaluation ({total} Tranco 100k-1M URLs, lookups={mode_label}, feed=OFF) ===")
    print(f"  No threat detected (<30%) : {safe_count}/{total} ({round(safe_count / max(1, total) * 100, 2)}%)")
    print(f"  Suspicious (30-70%)       : {suspicious_count}/{total}")
    print(f"  Phishing (>70%)           : {phishing_count}/{total}")
    print(f"  False-Warning Rate        : {false_warning_count}/{total} = {false_warning_rate:.2f}% (Suspicious + Phishing)")
    print(f"  False-Phishing Rate       : {phishing_count}/{total} = {false_phishing_rate:.2f}% (Phishing only)")
    if allow_external:
        print(f"  RDAP Age Hits             : {rdap_hits}/{total}")

    print("\n--- 20 Worst Unknown-Legitimate Misses ---")
    if not misses:
        print("  (None)")
    for item in misses[:20]:
        short_u = item["url"][:68] + ("..." if len(item["url"]) > 68 else "")
        sigs = "; ".join(item["rule_signals"])
        age_str = f"age={item['domain_age_days']}d" if item.get("domain_age_days") is not None else "age=?"
        print(
            f"  [{item['verdict']:10s} | ML {item['ml_probability']:5.1f}% | Risk {item['risk_percentage']:5.1f}% | {age_str:9s}] "
            f"{short_u} -> {sigs}"
        )

    return {
        "total": total,
        "safe": safe_count,
        "suspicious": suspicious_count,
        "phishing": phishing_count,
        "false_warning_count": false_warning_count,
        "false_warning_rate_pct": false_warning_rate,
        "false_phishing_rate_pct": false_phishing_rate,
        "rdap_hits": rdap_hits,
    }


def _subset_metrics(items: List[dict]) -> Dict[str, object]:
    n = len(items)
    ph = sum(1 for p in items if p["verdict"] == "Phishing")
    su = sum(1 for p in items if p["verdict"] == "Suspicious")
    sa = sum(1 for p in items if p["verdict"] == "Safe")
    caught = ph + su
    return {
        "total": n,
        "phishing": ph,
        "suspicious": su,
        "safe_missed": sa,
        "catch_rate_pct": round((caught / max(1, n)) * 100.0, 2),
        "strict_phishing_rate_pct": round((ph / max(1, n)) * 100.0, 2),
        "miss_rate_pct": round((sa / max(1, n)) * 100.0, 2),
    }


def _evaluate_real_phishing(bundle: dict, csv_path: Path, allow_external: bool, mode_label: str) -> Dict[str, object]:
    df = pd.read_csv(csv_path)
    urls = [str(u).strip() for u in df["url"].tolist()]
    scored = _score_urls(urls, bundle, allow_external=allow_external)

    all_preds = [p for p, _ in scored]
    platform_preds = [p for p, c in scored if c.get("is_free_platform")]
    normal_preds = [p for p, c in scored if not c.get("is_free_platform")]

    overall = _subset_metrics(all_preds)
    plat_stats = _subset_metrics(platform_preds)
    norm_stats = _subset_metrics(normal_preds)

    rdap_hits = 0
    young_lt30 = 0
    young_lt180 = 0
    misses: List[dict] = []
    for pred in all_preds:
        if "RDAP" in pred.get("data_sources", []):
            rdap_hits += 1
        age = pred.get("domain_age_days")
        if age is not None:
            if age < 30:
                young_lt30 += 1
            elif age < 180:
                young_lt180 += 1
        if pred["verdict"] != "Phishing":
            misses.append(pred)

    misses.sort(key=lambda m: (0 if m["verdict"] == "Safe" else 1, m["risk_percentage"]))

    print(f"\n=== Real-Phishing Evaluation ({overall['total']} OpenPhish URLs, lookups={mode_label}, feed=OFF) ===")
    print(f"  Phishing (>70%)       : {overall['phishing']}/{overall['total']} ({overall['strict_phishing_rate_pct']:.2f}%)")
    print(f"  Suspicious (30-70%)   : {overall['suspicious']}/{overall['total']}")
    print(f"  Missed (<30%)         : {overall['safe_missed']}/{overall['total']} ({overall['miss_rate_pct']:.2f}% miss rate)")
    print(f"  Catch Rate (Susp+Phi) : {overall['phishing'] + overall['suspicious']}/{overall['total']} = {overall['catch_rate_pct']:.2f}%")
    print(
        f"    -> Free-Platform ({plat_stats['total']} URLs): Phishing={plat_stats['phishing']}, "
        f"Suspicious={plat_stats['suspicious']}, Missed={plat_stats['safe_missed']}, "
        f"Catch Rate={plat_stats['catch_rate_pct']:.2f}%"
    )
    print(
        f"    -> Normal-Domain ({norm_stats['total']} URLs): Phishing={norm_stats['phishing']}, "
        f"Suspicious={norm_stats['suspicious']}, Missed={norm_stats['safe_missed']}, "
        f"Catch Rate={norm_stats['catch_rate_pct']:.2f}%"
    )
    if allow_external:
        print(f"  RDAP Age Hits         : {rdap_hits}/{overall['total']} (<30d: {young_lt30}, 30-179d: {young_lt180})")

    print("\n--- 20 Worst Real-Phishing Misses ---")
    if not misses:
        print("  (None)")
    for item in misses[:20]:
        short_u = item["url"][:68] + ("..." if len(item["url"]) > 68 else "")
        sigs = "; ".join(item["rule_signals"])
        age_str = f"age={item['domain_age_days']}d" if item.get("domain_age_days") is not None else "age=?"
        print(
            f"  [{item['verdict']:10s} | ML {item['ml_probability']:5.1f}% | Risk {item['risk_percentage']:5.1f}% | {age_str:9s}] "
            f"{short_u} -> {sigs}"
        )

    return {
        **overall,
        "free_platform": plat_stats,
        "normal_domain": norm_stats,
        "rdap_hits": rdap_hits,
        "young_lt30": young_lt30,
        "young_lt180": young_lt180,
    }


def audit_non_platform_rdap(unknown_csv: Path, phishing_csv: Path) -> Dict[str, object]:
    """Measure direct IANA RDAP response rate across all unique non-platform ICANN domains."""
    domains: List[str] = []
    seen = set()
    for p in (unknown_csv, phishing_csv):
        for raw_u in pd.read_csv(p)["url"].dropna().astype(str):
            _, ctx = extract_url_features_with_context(raw_u)
            if ctx.get("is_free_platform"):
                continue
            reg = str(ctx.get("registered_domain") or "")
            if reg and "." in reg and reg not in seen:
                seen.add(reg)
                domains.append(reg)

    counts: Counter[str] = Counter()
    answered_with_age = 0

    def _probe(dom: str) -> Tuple[Optional[int], bool, str]:
        age, _, ok, reason = fetch_rdap_http_detailed(dom, timeout_seconds=2.0)
        return age, ok, reason

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        for age, ok, reason in pool.map(_probe, domains):
            counts[reason] += 1
            if ok and age is not None:
                answered_with_age += 1

    answered_total = counts["ok"] + counts["ok_no_reg_date"]
    print(f"\n=== Direct IANA RDAP Coverage Audit ({len(domains)} unique non-platform domains, 2.0s budget) ===")
    print(f"  Answered (with age)     : {answered_with_age}/{len(domains)} ({round(answered_with_age / max(1, len(domains)) * 100, 2)}%)")
    print(f"  Answered (incl. no date): {answered_total}/{len(domains)}")
    print(f"  Breakdown by status     : {dict(counts)}")
    return {
        "unique_non_platform_domains": len(domains),
        "answered_with_age": answered_with_age,
        "answered_total": answered_total,
        "status_breakdown": dict(counts),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate ML + rules honestly on 300 unknown-legit + 200 real-phish.")
    parser.add_argument("--unknown-csv", type=Path, default=UNKNOWN_LEGIT_PATH)
    parser.add_argument("--phishing-csv", type=Path, default=REAL_PHISH_PATH)
    parser.add_argument("--external", choices=["off", "on"], default="off")
    parser.add_argument("--audit-rdap", action="store_true", help="Run per-domain IANA RDAP coverage audit when external=on.")
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args()

    os.environ["EXTERNAL_LOOKUPS"] = args.external
    get_settings.cache_clear()
    allow_ext = args.external == "on"

    if allow_ext:
        init_db()
        db = SessionLocal()
        try:
            db.query(DomainIntelCache).delete()
            db.commit()
        finally:
            db.close()

    bundle = joblib.load(MODEL_PATH)
    legit_stats = _evaluate_unknown_legitimate(bundle, args.unknown_csv, allow_ext, args.external)
    phish_stats = _evaluate_real_phishing(bundle, args.phishing_csv, allow_ext, args.external)
    rdap_audit = audit_non_platform_rdap(args.unknown_csv, args.phishing_csv) if (allow_ext and args.audit_rdap) else None

    os.environ["EXTERNAL_LOOKUPS"] = "off"
    get_settings.cache_clear()

    summary = {
        "mode": args.external,
        "unknown_legitimate": legit_stats,
        "real_phishing": phish_stats,
        "rdap_audit": rdap_audit,
    }
    if args.json_out:
        args.json_out.write_text(json.dumps(summary, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
