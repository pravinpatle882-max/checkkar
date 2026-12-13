"""CyberShield AI FastAPI application factory with Phase 3 production hardening & observability."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from app.config import METRICS_DIR, Settings, get_settings
from app.database import check_database_health, init_db
from app.logging_config import configure_logging, init_sentry
from app.rate_limit import limiter
from app.routers import (
    auth_router,
    dashboard_router,
    demo_router,
    explain_router,
    feedback_router,
    history_router,
    incidents_router,
    login_router,
    metrics_router,
    network_router,
    reports_router,
    url_router,
)
from app.schemas import HealthResponse
from app.services.auth_service import bootstrap_initial_admin, verify_csrf_protection
from app.services.model_loader import registry
from app.services.threat_intel import threat_intel_service


def _apply_security_headers(response, path: str, is_production: bool) -> None:
    if not is_production and path.startswith(("/docs", "/redoc")):
        csp = (
            "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; "
            "frame-ancestors 'none'; object-src 'none'; base-uri 'self'"
        )
    else:
        csp = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; "
            "frame-ancestors 'none'; object-src 'none'; base-uri 'self'"
        )
    response.headers["Content-Security-Policy"] = csp
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"


@asynccontextmanager
async def lifespan(application: FastAPI):
    """Configure stdout JSON logs, Sentry, database schema/migrations, ML registry, and threat feed."""
    cfg: Settings = getattr(application.state, "settings", None) or get_settings()
    configure_logging()
    init_sentry(cfg.sentry_dsn, environment=cfg.environment, traces_sample_rate=cfg.sentry_traces_sample_rate)
    init_db(cfg)
    bootstrap_initial_admin(cfg)
    METRICS_DIR.mkdir(parents=True, exist_ok=True)
    registry.load_all(cfg)
    threat_intel_service.load_local_feed()
    yield


def create_app(settings_override: Settings | None = None) -> FastAPI:
    """Create and configure FastAPI application with fail-fast production guards."""
    settings = settings_override or get_settings()
    settings.validate_production_settings()
    is_prod = settings.is_production

    application = FastAPI(
        title=settings.app_name,
        description="Explainable Multi-Layer AI-Powered Cyber Threat Detection and Intelligence Platform",
        version="3.0.0",
        lifespan=lifespan,
        docs_url=None if is_prod else "/docs",
        redoc_url=None if is_prod else "/redoc",
        openapi_url=None if is_prod else "/openapi.json",
    )
    application.state.settings = settings
    application.state.limiter = limiter
    application.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

    @application.middleware("http")
    async def security_and_csrf_middleware(request: Request, call_next):
        try:
            verify_csrf_protection(request)
        except HTTPException as exc:
            resp = JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
            _apply_security_headers(resp, request.url.path, is_prod)
            return resp

        response = await call_next(request)
        _apply_security_headers(response, request.url.path, is_prod)
        return response

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization", "X-CSRF-Token"],
    )

    METRICS_DIR.mkdir(parents=True, exist_ok=True)
    application.mount("/metrics", StaticFiles(directory=str(METRICS_DIR)), name="metrics")

    application.include_router(auth_router.router)
    application.include_router(auth_router.admin_router)
    application.include_router(url_router.router)
    application.include_router(login_router.router)
    application.include_router(network_router.router)
    application.include_router(metrics_router.router)
    application.include_router(history_router.router)
    application.include_router(dashboard_router.router)
    application.include_router(incidents_router.router)
    application.include_router(explain_router.router)
    application.include_router(reports_router.router)
    application.include_router(feedback_router.router)
    if not is_prod:
        application.include_router(demo_router.router)

    @application.get("/health", response_model=HealthResponse, tags=["System"])
    def health_check() -> HealthResponse:
        """Report API status, environment, active ML model versions, DB connectivity, and feed status."""
        models_loaded = registry.status_map()
        db_ok = check_database_health()
        overall = "healthy" if (all(models_loaded.values()) and db_ok) else "degraded"
        return HealthResponse(
            status=overall,
            environment=settings.environment,
            models_loaded=models_loaded,
            model_versions=registry.versions_map(),
            database_connected=db_ok,
            threat_feed_loaded=threat_intel_service.feed_available,
            threat_feed_count=len(threat_intel_service.exact_urls),
        )

    return application


app = create_app()
