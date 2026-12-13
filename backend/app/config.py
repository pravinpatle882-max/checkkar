"""Application configuration, model version registry settings, and Phase 3 production guards."""

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent
ML_DIR = BACKEND_DIR / "ml"
DATA_DIR = ML_DIR / "data"
MODELS_DIR = ML_DIR / "models"
METRICS_DIR = ML_DIR / "metrics"

_PLACEHOLDER_PREFIXES = (
    "replace-with-",
    "changeme",
    "change-me",
    "your-",
    "example",
    "placeholder",
)
_WEAK_SECRETS = {
    "secret",
    "dev-secret",
    "development",
    "test",
    "testing",
    "password",
    "jwt-secret",
    "csrf-secret",
    "default",
    "cybershield",
    "checkkar",
}


def _is_placeholder_or_weak(value: str, min_len: int = 16) -> bool:
    cleaned = (value or "").strip()
    if len(cleaned) < min_len:
        return True
    lower = cleaned.lower()
    if lower in _WEAK_SECRETS:
        return True
    return any(lower.startswith(prefix) for prefix in _PLACEHOLDER_PREFIXES)


class Settings(BaseSettings):
    """Runtime settings for CheckKar (internal engine: CyberShield)."""

    app_name: str = "CheckKar"
    environment: str = "development"
    app_secret_key: str = ""
    jwt_secret_key: str = ""
    csrf_secret_key: str = ""
    jwt_algorithm: str = "HS256"

    # Short-lived access token + refresh token (stored in httpOnly Secure SameSite=Lax cookies)
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    jwt_expire_minutes: int = 15
    cookie_secure: bool = True

    # Account lockout, invite-only approval, admin bootstrap & email verification/reset
    max_failed_login_attempts: int = 5
    lockout_minutes: int = 15
    admin_approval_mode: str = "off"
    admin_bootstrap_email: str = ""
    admin_bootstrap_password: str = ""
    retention_days: int = 90
    email_backend: str = "console"
    frontend_url: str = "http://localhost:5173"
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = "noreply@checkkar.local"

    # Database & caching / rate-limiting
    database_url: str = f"sqlite:///{(BACKEND_DIR / 'cybershield.db').as_posix()}"
    redis_url: str = ""
    trusted_proxy_ips: str = ""

    # Origins & uploads
    allowed_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    max_csv_upload_mb: int = 2
    max_csv_rows: int = 20000

    # Observability
    sentry_dsn: str = ""
    sentry_traces_sample_rate: float = 0.1

    # Active versioned ML model identifiers
    model_version_phishing: str = "2.1.0"
    model_version_login: str = "1.0.0"
    model_version_network: str = "1.0.0"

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
    def admin_approval_enabled(self) -> bool:
        """Return True when ADMIN_APPROVAL_MODE=on (new accounts require admin activation)."""
        return self.admin_approval_mode.strip().lower() in ("on", "true", "1", "yes")

    @property
    def effective_database_url(self) -> str:
        """Normalize copied CLI/PaaS database strings (DATABASE_URL=, psql '...', quotes, postgres://)."""
        url = (self.database_url or "").strip().replace("\r", "").replace("\n", "")
        if url.startswith("DATABASE_URL="):
            url = url[len("DATABASE_URL=") :].strip()
        if url.lower().startswith("psql "):
            url = url[5:].strip()
        url = url.strip("'\" ")
        if url.startswith("postgres://"):
            url = "postgresql://" + url[len("postgres://") :]
        return url

    @property
    def is_sqlite(self) -> bool:
        """Return True if effective DATABASE_URL targets SQLite."""
        return self.effective_database_url.lower().startswith("sqlite")

    @property
    def effective_jwt_secret(self) -> str:
        """Return JWT signing key from environment (.env), falling back to app_secret_key."""
        secret = self.jwt_secret_key or self.app_secret_key
        if not secret:
            raise RuntimeError("JWT_SECRET_KEY or APP_SECRET_KEY must be configured in .env")
        return secret

    @property
    def effective_csrf_secret(self) -> str:
        """Return CSRF HMAC key from environment (.env), falling back in dev only."""
        if self.csrf_secret_key:
            return self.csrf_secret_key
        if self.is_production:
            raise RuntimeError("CSRF_SECRET_KEY must be explicitly configured in production.")
        return self.app_secret_key or self.jwt_secret_key or "dev-only-csrf-fallback"

    @property
    def external_lookups_enabled(self) -> bool:
        """Return True only when EXTERNAL_LOOKUPS=on (or true/1) and intel is enabled."""
        return self.enable_external_intel and self.external_lookups.strip().lower() in ("on", "true", "1", "yes")

    @property
    def trusted_proxies(self) -> List[str]:
        """Parse comma-separated trusted proxy IPs or CIDR ranges."""
        return [item.strip() for item in self.trusted_proxy_ips.split(",") if item.strip()]

    @property
    def cors_origins(self) -> List[str]:
        """Parse explicit comma-separated CORS origins, rejecting wildcards."""
        origins = [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]
        if any("*" in o for o in origins):
            raise ValueError("Wildcard CORS origins ('*') are forbidden. Specify explicit origins in ALLOWED_ORIGINS.")
        return origins

    def validate_production_settings(self) -> None:
        """Fail loudly on startup when ENVIRONMENT=production has missing or default configuration."""
        if not self.is_production:
            return

        errors: List[str] = []

        if _is_placeholder_or_weak(self.jwt_secret_key, min_len=32):
            errors.append("JWT_SECRET_KEY must be set to a non-default secret (>= 32 chars).")

        if _is_placeholder_or_weak(self.csrf_secret_key, min_len=32):
            errors.append("CSRF_SECRET_KEY must be set to a non-default secret (>= 32 chars).")

        db_url = self.effective_database_url
        if not db_url or db_url.lower().startswith("sqlite") or _is_placeholder_or_weak(db_url, min_len=12):
            errors.append("DATABASE_URL must point to a non-SQLite production database (e.g. postgresql://...).")

        origins = self.cors_origins
        default_dev_origins = {"http://localhost:5173", "http://127.0.0.1:5173"}
        if not origins or set(origins) == default_dev_origins:
            errors.append("ALLOWED_ORIGINS must be explicitly configured for production (not default localhost:5173).")

        email_mode = self.email_backend.strip().lower()
        smtp_required = (email_mode == "smtp") or (not self.admin_approval_enabled)
        if smtp_required:
            if email_mode != "smtp":
                errors.append("EMAIL_BACKEND must be 'smtp' in production (unless ADMIN_APPROVAL_MODE=on).")
            if not self.smtp_host.strip() or self.smtp_host.strip().lower() in ("localhost", "smtp.example.com"):
                errors.append("SMTP_HOST must be configured to a real mail host in production.")
            if not self.smtp_user.strip() or not self.smtp_password.strip():
                errors.append("SMTP_USER and SMTP_PASSWORD must be configured in production.")
            if not self.smtp_from.strip() or self.smtp_from.strip().lower() in ("noreply@cybershield.local", "noreply@checkkar.local"):
                errors.append("SMTP_FROM must be set to a real sender address in production.")

        if errors:
            raise RuntimeError(
                "Production startup aborted due to invalid configuration:\n- " + "\n- ".join(errors)
            )


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
