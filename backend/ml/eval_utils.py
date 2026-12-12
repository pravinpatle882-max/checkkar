"""Shared evaluation, JSON reporting, and confusion matrix plotting utilities."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)


def evaluate_and_save(
    model_key: str,
    model_display_name: str,
    algorithm: str,
    y_true: np.ndarray,
    y_pred: np.ndarray,
    class_labels: List[str],
    metrics_dir: Path,
    extra_info: Dict | None = None,
) -> Dict:
    """Compute metrics, print summary, save JSON and confusion matrix PNG."""
    metrics_dir.mkdir(parents=True, exist_ok=True)

    acc = float(accuracy_score(y_true, y_pred))
    prec = float(precision_score(y_true, y_pred, zero_division=0))
    rec = float(recall_score(y_true, y_pred, zero_division=0))
    f1 = float(f1_score(y_true, y_pred, zero_division=0))
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])

    cm_filename = f"{model_key}_confusion_matrix.png"
    cm_path = metrics_dir / cm_filename
    _save_confusion_matrix_plot(cm, class_labels, f"{model_display_name} ({algorithm})", cm_path)

    payload = {
        "model_key": model_key,
        "model_name": model_display_name,
        "algorithm": algorithm,
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1_score": round(f1, 4),
        "confusion_matrix": cm.tolist(),
        "class_labels": class_labels,
        "confusion_matrix_image": f"/metrics/{cm_filename}",
        "test_samples": int(len(y_true)),
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    if extra_info:
        payload.update(extra_info)

    json_path = metrics_dir / f"{model_key}_metrics.json"
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    print(f"\n=== {model_display_name} ({algorithm}) Evaluation ===")
    print(f"Test Samples : {len(y_true)}")
    print(f"Accuracy     : {acc:.4f} ({acc * 100:.2f}%)")
    print(f"Precision    : {prec:.4f}")
    print(f"Recall       : {rec:.4f}")
    print(f"F1-Score     : {f1:.4f}")
    print(f"Confusion Matrix:\n{cm}")
    print(f"Saved metrics -> {json_path}")
    print(f"Saved plot    -> {cm_path}")

    return payload


def _save_confusion_matrix_plot(
    cm: np.ndarray,
    class_labels: List[str],
    title: str,
    output_path: Path,
) -> None:
    """Render a clean confusion matrix PNG using matplotlib."""
    fig, ax = plt.subplots(figsize=(5.5, 4.5), dpi=150)
    im = ax.imshow(cm, interpolation="nearest", cmap="Blues")
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)

    ax.set(
        xticks=np.arange(len(class_labels)),
        yticks=np.arange(len(class_labels)),
        xticklabels=class_labels,
        yticklabels=class_labels,
        ylabel="Actual Label",
        xlabel="Predicted Label",
        title=title,
    )

    thresh = cm.max() / 2.0 if cm.max() > 0 else 0.5
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            ax.text(
                j,
                i,
                format(cm[i, j], "d"),
                ha="center",
                va="center",
                fontsize=12,
                fontweight="bold",
                color="white" if cm[i, j] > thresh else "#0f172a",
            )

    fig.tight_layout()
    fig.savefig(output_path)
    plt.close(fig)
