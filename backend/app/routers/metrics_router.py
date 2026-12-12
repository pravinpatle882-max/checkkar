"""Model evaluation metrics endpoints."""

from fastapi import APIRouter, Depends

from app.models import User
from app.schemas import ModelsMetricsResponse
from app.services.auth_service import get_current_user
from app.services.model_loader import registry

router = APIRouter(prefix="/api/models", tags=["Model Evaluation Metrics"])


@router.get("/metrics", response_model=ModelsMetricsResponse)
def get_models_metrics(_current_user: User = Depends(get_current_user)) -> ModelsMetricsResponse:
    """Return saved evaluation metrics and confusion matrix URLs for all models."""
    return ModelsMetricsResponse(models=registry.read_all_metrics())
