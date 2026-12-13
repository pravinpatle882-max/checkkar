"""Train and compare Phishing URL models (Random Forest vs HistGradientBoosting).

Usage:
    python -m ml.train_phishing_model
    python ml/train_phishing_model.py --data path/to/kaggle_or_phishtank.csv

Expected CSV columns:
    url, label   (where label is 1/0 or phishing/legitimate or bad/good)
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

import joblib
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.model_loader import resolve_model_path
from ml.eval_utils import evaluate_and_save
from ml.feature_extractors import URL_FEATURE_NAMES, extract_url_features_batch

ML_DIR = Path(__file__).resolve().parent
DEFAULT_DATA_PATH = ML_DIR / "data" / "phishing_urls.csv"
MODELS_DIR = ML_DIR / "models"
METRICS_DIR = ML_DIR / "metrics"


def _normalize_labels(series: pd.Series) -> pd.Series:
    """Normalize numeric or string labels into binary integers (1=phishing, 0=legitimate)."""
    if pd.api.types.is_numeric_dtype(series):
        return (series.astype(float) > 0).astype(int)

    mapping = {
        "1": 1,
        "phishing": 1,
        "malicious": 1,
        "bad": 1,
        "true": 1,
        "yes": 1,
        "0": 0,
        "legitimate": 0,
        "benign": 0,
        "good": 0,
        "safe": 0,
        "false": 0,
        "no": 0,
    }
    normalized = series.astype(str).str.strip().str.lower().map(mapping)
    if normalized.isna().any():
        bad_vals = series[normalized.isna()].unique().tolist()[:5]
        raise ValueError(f"Unrecognized label values in dataset: {bad_vals}")
    return normalized.astype(int)


def _score_candidate(name: str, y_true, y_pred) -> dict:
    return {
        "model": name,
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
    }


def train_phishing_model(data_path: Path = DEFAULT_DATA_PATH) -> dict:
    """Compare calibrated Random Forest and calibrated HistGradientBoosting on the same split."""
    if not data_path.exists():
        raise FileNotFoundError(
            f"Dataset not found at {data_path}. Run `python -m ml.prepare_real_dataset` first or pass --data."
        )

    df = pd.read_csv(data_path)
    required = {"url", "label"}
    missing = required - set(df.columns.str.lower())
    if missing:
        raise ValueError(f"CSV must contain columns {sorted(required)}; missing {sorted(missing)}")

    df = df.rename(columns={c: c.lower() for c in df.columns})
    df = df.dropna(subset=["url", "label"]).copy()
    df["url"] = df["url"].astype(str).str.strip()
    df = df[df["url"] != ""]
    y = _normalize_labels(df["label"]).to_numpy()

    t0 = time.perf_counter()
    X = extract_url_features_batch(df["url"].tolist())
    print(f"Extracted {len(URL_FEATURE_NAMES)} features for {len(X)} URLs in {time.perf_counter() - t0:.2f}s")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    # Compact Companion Random Forest for Saabas local feature contributions (memory-optimized for Render Free)
    explainer_rf = RandomForestClassifier(
        n_estimators=50,
        max_depth=14,
        min_samples_leaf=8,
        random_state=42,
        n_jobs=-1,
    )
    explainer_rf.fit(X_train, y_train)

    # Candidate 1: Calibrated compact Random Forest
    rf_cal = CalibratedClassifierCV(
        estimator=RandomForestClassifier(
            n_estimators=60,
            max_depth=16,
            min_samples_leaf=6,
            random_state=42,
            n_jobs=-1,
        ),
        method="isotonic",
        cv=3,
    )
    rf_cal.fit(X_train, y_train)
    rf_pred = rf_cal.predict(X_test)
    rf_stats = _score_candidate("Calibrated Random Forest", y_test, rf_pred)

    # Candidate 2: Calibrated HistGradientBoostingClassifier
    hgb_cal = CalibratedClassifierCV(
        estimator=HistGradientBoostingClassifier(
            max_iter=300,
            learning_rate=0.08,
            max_leaf_nodes=63,
            min_samples_leaf=20,
            l2_regularization=0.1,
            random_state=42,
        ),
        method="isotonic",
        cv=3,
    )
    hgb_cal.fit(X_train, y_train)
    hgb_pred = hgb_cal.predict(X_test)
    hgb_stats = _score_candidate("Calibrated HistGradientBoosting", y_test, hgb_pred)

    print("\n=== Model Comparison on Identical 80/20 Split ===")
    print(f"Random Forest       -> Acc: {rf_stats['accuracy']:.4f}, Prec: {rf_stats['precision']:.4f}, Rec: {rf_stats['recall']:.4f}, F1: {rf_stats['f1_score']:.4f}")
    print(f"HistGradientBoost   -> Acc: {hgb_stats['accuracy']:.4f}, Prec: {hgb_stats['precision']:.4f}, Rec: {hgb_stats['recall']:.4f}, F1: {hgb_stats['f1_score']:.4f}")

    if hgb_stats["f1_score"] >= rf_stats["f1_score"]:
        winner_model = hgb_cal
        winner_pred = hgb_pred
        winner_algo = "Calibrated HistGradientBoosting + Hybrid Rules"
        print(f"Selected winner: HistGradientBoosting (F1 {hgb_stats['f1_score']:.4f} >= {rf_stats['f1_score']:.4f})")
    else:
        winner_model = rf_cal
        winner_pred = rf_pred
        winner_algo = "Calibrated Random Forest + Hybrid Rules"
        print(f"Selected winner: Random Forest (F1 {rf_stats['f1_score']:.4f} > {hgb_stats['f1_score']:.4f})")

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    model_path = resolve_model_path("phishing_url")
    bundle = {
        "model": winner_model,
        "explainer_model": explainer_rf,
        "feature_names": URL_FEATURE_NAMES,
        "dataset_source": str(data_path),
        "algorithm": winner_algo,
    }
    joblib.dump(bundle, model_path, compress=3)
    print(f"Saved compressed model bundle -> {model_path} ({model_path.stat().st_size / (1024 * 1024):.2f} MB)")

    return evaluate_and_save(
        model_key="phishing",
        model_display_name="Phishing URL Detector",
        algorithm=winner_algo,
        y_true=y_test,
        y_pred=winner_pred,
        class_labels=["Legitimate", "Phishing"],
        metrics_dir=METRICS_DIR,
        extra_info={
            "dataset_rows": int(len(df)),
            "feature_count": len(URL_FEATURE_NAMES),
            "dataset_source": data_path.name,
            "model_comparison": {
                "random_forest": rf_stats,
                "hist_gradient_boosting": hgb_stats,
            },
        },
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Train CyberShield AI Phishing URL classifier.")
    parser.add_argument(
        "--data",
        type=Path,
        default=DEFAULT_DATA_PATH,
        help="Optional path to CSV with columns `url,label` (default: ml/data/phishing_urls.csv).",
    )
    args = parser.parse_args()
    train_phishing_model(args.data)


if __name__ == "__main__":
    main()
