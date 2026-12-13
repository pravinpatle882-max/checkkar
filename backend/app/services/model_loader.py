"""Versioned ML model registry for trained bundles and evaluation metrics."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, Optional

import joblib

from app.config import METRICS_DIR, MODELS_DIR, Settings, get_settings

logger = logging.getLogger("cybershield.model_registry")

MODEL_SPECS: Dict[str, str] = {
    "phishing_url": "phishing_rf",
    "suspicious_login": "login_iforest",
    "network_log": "network_model",
}


def resolve_model_path(model_key: str, version: Optional[str] = None, settings_override: Optional[Settings] = None) -> Path:
    """Resolve the active versioned model artifact path for a given model key."""
    cfg = settings_override or get_settings()
    base = MODEL_SPECS[model_key]
    if version is None:
        if model_key == "phishing_url":
            version = cfg.model_version_phishing
        elif model_key == "suspicious_login":
            version = cfg.model_version_login
        else:
            version = cfg.model_version_network
    clean_ver = version.strip().lstrip("v")
    return MODELS_DIR / f"{base}_v{clean_ver}.joblib"


class ModelRegistry:
    """Holds active versioned ML artifacts and reports readiness and version metadata."""

    def __init__(self) -> None:
        self.phishing_bundle: Optional[Dict[str, Any]] = None
        self.login_bundle: Optional[Dict[str, Any]] = None
        self.network_bundle: Optional[Dict[str, Any]] = None
        self.load_errors: Dict[str, str] = {}
        self.active_versions: Dict[str, str] = {}
        self.resolved_files: Dict[str, str] = {}

    def load_all(self, settings_override: Optional[Settings] = None, force: bool = False) -> None:
        """Load active versioned .joblib bundles once at startup (unless force=True)."""
        cfg = settings_override or get_settings()
        target_versions = {
            "phishing_url": cfg.model_version_phishing.strip().lstrip("v"),
            "suspicious_login": cfg.model_version_login.strip().lstrip("v"),
            "network_log": cfg.model_version_network.strip().lstrip("v"),
        }
        if not force and self.active_versions == target_versions and all(self.status_map().values()):
            return
        self.load_errors.clear()
        self.active_versions = target_versions
        self.phishing_bundle = self._load_bundle("phishing_url", self.active_versions["phishing_url"])
        self.login_bundle = self._load_bundle("suspicious_login", self.active_versions["suspicious_login"])
        self.network_bundle = self._load_bundle("network_log", self.active_versions["network_log"])

    def _load_bundle(self, key: str, version: str) -> Optional[Dict[str, Any]]:
        path = resolve_model_path(key, version=version)
        if not path.exists():
            msg = f"Versioned model file missing: {path.name}"
            logger.warning(msg)
            self.load_errors[key] = msg
            self.resolved_files[key] = ""
            return None
        try:
            bundle = joblib.load(path)
            self.resolved_files[key] = path.name
            logger.info("Loaded model '%s' version=%s (%s)", key, version, path.name)
            return bundle
        except Exception as exc:  # pragma: no cover - defensive load guard
            msg = f"Failed to load {path.name}: {exc}"
            logger.exception(msg)
            self.load_errors[key] = msg
            self.resolved_files[key] = ""
            return None

    def get_version(self, key: str) -> str:
        """Return configured active version string for a model key."""
        if key in self.active_versions:
            return self.active_versions[key]
        cfg = get_settings()
        mapping = {
            "phishing_url": cfg.model_version_phishing,
            "suspicious_login": cfg.model_version_login,
            "network_log": cfg.model_version_network,
        }
        return mapping.get(key, "unknown").strip().lstrip("v")

    def versions_map(self) -> Dict[str, str]:
        """Return active model version strings for /health."""
        return {
            key: self.get_version(key)
            for key in ("phishing_url", "suspicious_login", "network_log")
        }

    def status_map(self) -> Dict[str, bool]:
        """Return per-model load readiness flags."""
        return {
            "phishing_url": self.phishing_bundle is not None,
            "suspicious_login": self.login_bundle is not None,
            "network_log": self.network_bundle is not None,
        }

    def read_all_metrics(self) -> Dict[str, Any]:
        """Read saved JSON metrics for all models from ml/metrics/, enriched with active versions."""
        files = {
            "phishing_url": METRICS_DIR / "phishing_metrics.json",
            "suspicious_login": METRICS_DIR / "login_metrics.json",
            "network_log": METRICS_DIR / "network_metrics.json",
        }
        result: Dict[str, Any] = {}
        for key, path in files.items():
            if path.exists():
                data = json.loads(path.read_text(encoding="utf-8"))
                data["model_version"] = self.get_version(key)
                result[key] = data
            else:
                result[key] = {
                    "status": "not_trained",
                    "model_version": self.get_version(key),
                    "detail": f"Metrics file not found: {path.name}",
                }
        return result


registry = ModelRegistry()
