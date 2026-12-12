"""Convenience script to generate datasets and train all three CyberShield AI models."""

from __future__ import annotations

import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.generate_datasets import main as generate_datasets_main
from ml.train_login_model import train_login_model
from ml.train_network_model import train_network_model
from ml.train_phishing_model import train_phishing_model


def main() -> None:
    print("Step 1/4: Generating synthetic datasets...")
    generate_datasets_main()

    print("\nStep 2/4: Training Phishing URL Random Forest model...")
    train_phishing_model()

    print("\nStep 3/4: Training Suspicious Login Isolation Forest model...")
    train_login_model()

    print("\nStep 4/4: Training Network Log Threat model...")
    train_network_model()

    print("\nAll 3 models trained and evaluated successfully.")


if __name__ == "__main__":
    main()
