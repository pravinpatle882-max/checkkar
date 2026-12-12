"""Train the Suspicious Login Isolation Forest model."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.model_loader import resolve_model_path
from ml.eval_utils import evaluate_and_save
from ml.feature_extractors import LOGIN_FEATURE_NAMES

ML_DIR = Path(__file__).resolve().parent
DEFAULT_DATA_PATH = ML_DIR / "data" / "login_events.csv"
MODELS_DIR = ML_DIR / "models"
METRICS_DIR = ML_DIR / "metrics"


def train_login_model(data_path: Path = DEFAULT_DATA_PATH) -> dict:
    """Train Isolation Forest on normal baseline login traffic and evaluate on held-out mixed set."""
    if not data_path.exists():
        raise FileNotFoundError(
            f"Dataset not found at {data_path}. Run `python -m ml.generate_datasets` first."
        )

    df = pd.read_csv(data_path)
    X = df[LOGIN_FEATURE_NAMES].astype(float)
    y = df["label"].astype(int).to_numpy()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    # Isolation Forest is trained primarily on baseline normal traffic (with minor noise tolerance)
    X_train_normal = X_train[y_train == 0]

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train_normal)
    X_test_scaled = scaler.transform(X_test)

    iforest = IsolationForest(
        n_estimators=200,
        contamination=0.05,
        max_samples="auto",
        random_state=42,
        n_jobs=-1,
    )
    iforest.fit(X_train_scaled)

    # decision_function: higher = more normal, negative = more anomalous
    train_scores = iforest.decision_function(X_train_scaled)
    test_scores = iforest.decision_function(X_test_scaled)

    # Calibrate 0-100 scale bounds from training distribution
    low_bound = float(np.percentile(train_scores, 1)) - 0.12
    high_bound = float(np.percentile(train_scores, 99))

    # Predict anomaly if decision_function < 0 (IsolationForest.predict == -1)
    raw_pred = iforest.predict(X_test_scaled)
    y_pred = np.where(raw_pred == -1, 1, 0)

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    model_path = resolve_model_path("suspicious_login")
    bundle = {
        "model": iforest,
        "scaler": scaler,
        "feature_names": LOGIN_FEATURE_NAMES,
        "score_low_bound": low_bound,
        "score_high_bound": high_bound,
    }
    joblib.dump(bundle, model_path)
    print(f"Saved model bundle -> {model_path}")

    return evaluate_and_save(
        model_key="login",
        model_display_name="Suspicious Login Detector",
        algorithm="Isolation Forest + Rules",
        y_true=y_test,
        y_pred=y_pred,
        class_labels=["Normal", "Suspicious"],
        metrics_dir=METRICS_DIR,
        extra_info={
            "dataset_rows": int(len(df)),
            "feature_count": len(LOGIN_FEATURE_NAMES),
            "dataset_source": data_path.name,
            "mean_test_decision_score": round(float(np.mean(test_scores)), 4),
        },
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Train CyberShield AI Suspicious Login Isolation Forest.")
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA_PATH)
    args = parser.parse_args()
    train_login_model(args.data)


if __name__ == "__main__":
    main()
