"""Application configuration loaded from environment variables and .env."""

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent
ML_DIR = BACKEND_DIR / "ml"
DATA_DIR = ML_DIR / "data"
MODELS_DIR = ML_DIR / "models"
METRICS_DIR = ML_DIR / "metrics"


class Settings(BaseSettings):
    """Runtime settings for CyberShield AI."""

    app_name: str = "CyberShield AI"
    environment: str = "development"
    app_secret_key: str = ""
    jwt_secret_key: str = ""
    jwt_algorithm: str = "HS256"

    # Short-lived access token + refresh token (stored in httpOnly Secure SameSite=Lax cookies)
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    jwt_expire_minutes: int = 15
    cookie_secure: bool = True

    # Account lockout & email verification/reset
    max_failed_login_attempts: int = 5
    lockout_minutes: int = 15
    email_backend: str = "console"
    frontend_url: str = "http://localhost:5173"
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = "noreply@cybershield.local"

    database_url: str = f"sqlite:///{(BACKEND_DIR / 'cybershield.db').as_posix()}"
    allowed_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    max_csv_upload_mb: int = 2
    max_csv_rows: int = 20000

    # Gemini AI explanation config (key must live only in .env)
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.0-flash"
    gemini_timeout_seconds: float = 8.0

    # Phase 1 / 1c Threat Intel & Domain Age external lookups (default off in development)
    external_lookups: str = "off"
    google_safe_browsing_api_key: str = ""
    enable_external_intel: bool = True
    enable_crt_sh: bool = False
    external_lookup_timeout_seconds: float = 2.0
    domain_cache_ttl_hours: int = 24

    # Multi-layer correlation engine weights & time window
    correlation_window_minutes: int = 30
    corr_weight_url: float = 0.35
    corr_weight_login: float = 0.35
    corr_weight_network: float = 0.30
    corr_bonus_two_sources: float = 15.0
    corr_bonus_three_sources: float = 30.0

    model_config = SettingsConfigDict(
        env_file=str(BACKEND_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def is_production(self) -> bool:
        """Return True when ENVIRONMENT is explicitly set to production."""
        return self.environment.strip().lower() == "production"

    @property
    def effective_jwt_secret(self) -> str:
        """Return JWT signing key from environment (.env), falling back to app_secret_key."""
        secret = self.jwt_secret_key or self.app_secret_key
        if not secret:
            raise RuntimeError("JWT_SECRET_KEY or APP_SECRET_KEY must be configured in .env")
        return secret

    @property
    def external_lookups_enabled(self) -> bool:
        """Return True only when EXTERNAL_LOOKUPS=on (or true/1) and intel is enabled."""
        return self.enable_external_intel and self.external_lookups.strip().lower() in ("on", "true", "1", "yes")

    @property
    def cors_origins(self) -> List[str]:
        """Parse explicit comma-separated CORS origins, rejecting wildcards."""
        origins = [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]
        if any("*" in o for o in origins):
            raise ValueError("Wildcard CORS origins ('*') are forbidden. Specify explicit origins in ALLOWED_ORIGINS.")
        return origins


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
