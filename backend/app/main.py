"""CyberShield AI FastAPI application entry point."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from app.config import METRICS_DIR, get_settings
from app.database import init_db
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
from app.services.model_loader import registry
from app.services.threat_intel import threat_intel_service

settings = get_settings()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize SQLite tables, load ML models, and load local phishing feed at startup."""
    init_db()
    METRICS_DIR.mkdir(parents=True, exist_ok=True)
    registry.load_all()
    threat_intel_service.load_local_feed()
    yield


app = FastAPI(
    title=settings.app_name,
    description="Explainable Multi-Layer AI-Powered Cyber Threat Detection and Intelligence Platform",
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

METRICS_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/metrics", StaticFiles(directory=str(METRICS_DIR)), name="metrics")

app.include_router(auth_router.router)
app.include_router(url_router.router)
app.include_router(login_router.router)
app.include_router(network_router.router)
app.include_router(metrics_router.router)
app.include_router(history_router.router)
app.include_router(dashboard_router.router)
app.include_router(incidents_router.router)
app.include_router(explain_router.router)
app.include_router(reports_router.router)
app.include_router(demo_router.router)
app.include_router(feedback_router.router)


@app.get("/health", response_model=HealthResponse, tags=["System"])
def health_check() -> HealthResponse:
    """Report overall API health, loaded ML models, and local phishing feed status."""
    models_loaded = registry.status_map()
    overall = "healthy" if all(models_loaded.values()) else "degraded"
    return HealthResponse(
        status=overall,
        environment=settings.environment,
        models_loaded=models_loaded,
        threat_feed_loaded=threat_intel_service.feed_available,
        threat_feed_count=len(threat_intel_service.exact_urls),
    )
