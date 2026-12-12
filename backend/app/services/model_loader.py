"""Centralized loader for trained ML model bundles and evaluation metrics."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, Optional

import joblib

from app.config import METRICS_DIR, MODELS_DIR

logger = logging.getLogger(__name__)


class ModelRegistry:
    """Holds loaded ML artifacts and reports readiness per model."""

    def __init__(self) -> None:
        self.phishing_bundle: Optional[Dict[str, Any]] = None
        self.login_bundle: Optional[Dict[str, Any]] = None
        self.network_bundle: Optional[Dict[str, Any]] = None
        self.load_errors: Dict[str, str] = {}

    def load_all(self) -> None:
        """Load all three .joblib bundles if present on disk."""
        self.load_errors.clear()
        self.phishing_bundle = self._load_bundle("phishing_url", MODELS_DIR / "phishing_rf.joblib")
        self.login_bundle = self._load_bundle("suspicious_login", MODELS_DIR / "login_iforest.joblib")
        self.network_bundle = self._load_bundle("network_log", MODELS_DIR / "network_model.joblib")

    def _load_bundle(self, key: str, path: Path) -> Optional[Dict[str, Any]]:
        if not path.exists():
            msg = f"Model file missing: {path}"
            logger.warning(msg)
            self.load_errors[key] = msg
            return None
        try:
            bundle = joblib.load(path)
            logger.info("Loaded model '%s' from %s", key, path)
            return bundle
        except Exception as exc:  # pragma: no cover - defensive load guard
            msg = f"Failed to load {path}: {exc}"
            logger.exception(msg)
            self.load_errors[key] = msg
            return None

    def status_map(self) -> Dict[str, bool]:
        """Return per-model load readiness flags."""
        return {
            "phishing_url": self.phishing_bundle is not None,
            "suspicious_login": self.login_bundle is not None,
            "network_log": self.network_bundle is not None,
        }

    def read_all_metrics(self) -> Dict[str, Any]:
        """Read saved JSON metrics for all models from ml/metrics/."""
        files = {
            "phishing_url": METRICS_DIR / "phishing_metrics.json",
            "suspicious_login": METRICS_DIR / "login_metrics.json",
            "network_log": METRICS_DIR / "network_metrics.json",
        }
        result: Dict[str, Any] = {}
        for key, path in files.items():
            if path.exists():
                result[key] = json.loads(path.read_text(encoding="utf-8"))
            else:
                result[key] = {"status": "not_trained", "detail": f"Metrics file not found: {path.name}"}
        return result


registry = ModelRegistry()
