"""Train the Network Log Threat Detector (Random Forest on flow + source features)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupShuffleSplit

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.model_loader import resolve_model_path
from ml.eval_utils import evaluate_and_save
from ml.feature_extractors import NETWORK_FEATURE_NAMES, extract_network_features

ML_DIR = Path(__file__).resolve().parent
DEFAULT_DATA_PATH = ML_DIR / "data" / "network_logs_train.csv"
MODELS_DIR = ML_DIR / "models"
METRICS_DIR = ML_DIR / "metrics"


def train_network_model(data_path: Path = DEFAULT_DATA_PATH) -> dict:
    """Train Random Forest classifier with batch-grouped split to prevent window leakage."""
    if not data_path.exists():
        raise FileNotFoundError(
            f"Dataset not found at {data_path}. Run `python -m ml.generate_datasets` first."
        )

    df = pd.read_csv(data_path)
    X = extract_network_features(df)
    y = df["label"].astype(int).to_numpy()

    if "batch_id" in df.columns:
        splitter = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=42)
        train_idx, test_idx = next(splitter.split(X, y, groups=df["batch_id"]))
        X_train, X_test = X.iloc[train_idx], X.iloc[test_idx]
        y_train, y_test = y[train_idx], y[test_idx]
    else:
        from sklearn.model_selection import train_test_split

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.25, random_state=42, stratify=y
        )

    clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=14,
        min_samples_leaf=3,
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(X_train, y_train)
    y_pred = clf.predict(X_test)

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    model_path = resolve_model_path("network_log")
    bundle = {
        "model": clf,
        "feature_names": NETWORK_FEATURE_NAMES,
    }
    joblib.dump(bundle, model_path)
    print(f"Saved model bundle -> {model_path}")

    return evaluate_and_save(
        model_key="network",
        model_display_name="Network Log Threat Analyzer",
        algorithm="Random Forest",
        y_true=y_test,
        y_pred=y_pred,
        class_labels=["Normal", "Malicious"],
        metrics_dir=METRICS_DIR,
        extra_info={
            "dataset_rows": int(len(df)),
            "feature_count": len(NETWORK_FEATURE_NAMES),
            "dataset_source": data_path.name,
        },
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Train CyberShield AI Network Log Threat model.")
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA_PATH)
    args = parser.parse_args()
    train_network_model(args.data)


if __name__ == "__main__":
    main()
