"""Health check endpoints."""

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session
from sqlalchemy import text
from backend.app.api.schemas.health import HealthResponse
from backend.app.config import get_settings
from backend.app.database.session import get_db

router = APIRouter()


@router.get("/health", response_model=HealthResponse, status_code=status.HTTP_200_OK)
async def health_check(
    db: Session = Depends(get_db),
) -> HealthResponse:
    """
    Health check endpoint.
    
    Verifies database connectivity and service status.
    
    Returns:
        HealthResponse: Current service health status
    """
    settings = get_settings()
    
    # Verify database connection
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        return HealthResponse(
            status="degraded",
            service="netshield-ai",
            version=settings.APP_VERSION,
        )
    
    return HealthResponse(
        status="ok",
        service="netshield-ai",
        version=settings.APP_VERSION,
    )
