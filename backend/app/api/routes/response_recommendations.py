"""Response recommendation API routes."""

from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.app.api.dependencies.auth import get_current_user, require_permission
from backend.app.core.permissions import Permission
from backend.app.services.audit_service import AuditService
from backend.app.database.repositories.audit_repository import AuditRepository
from backend.app.database.session import get_db
from backend.app.api.schemas.response_recommendation import (
    ResponseRecommendationResponse,
    ResponseRecommendationListResponse,
    ApprovalRequest,
    ApprovalResponse,
)
from backend.app.services.response_recommendation_service import ResponseRecommendationService
from backend.app.database.repositories.response_recommendation_repository import ResponseRecommendationRepository
from backend.app.domain.users.models import User
from backend.app.core.logging import get_logger

logger = get_logger(__name__)

router = APIRouter()


def get_response_recommendation_service(db: Session = Depends(get_db)) -> ResponseRecommendationService:
    """Get response recommendation service."""
    repository = ResponseRecommendationRepository(db)
    return ResponseRecommendationService(repository)


@router.get("/pending", response_model=ResponseRecommendationListResponse)
async def list_pending_approvals(
    limit: int = 100,
    current_user: User = Depends(get_current_user),
    service: ResponseRecommendationService = Depends(get_response_recommendation_service),
):
    """List recommendations pending human approval."""
    recommendations = service.list_pending_approvals(limit)
    return ResponseRecommendationListResponse(
        items=recommendations,
        total=len(recommendations),
    )


@router.get("/statistics", response_model=dict)
async def get_statistics(
    current_user: User = Depends(get_current_user),
    service: ResponseRecommendationService = Depends(get_response_recommendation_service),
):
    """Get recommendation statistics."""
    return service.get_statistics()


@router.get("/{recommendation_id}", response_model=ResponseRecommendationResponse)
async def get_recommendation(
    recommendation_id: str,
    current_user: User = Depends(get_current_user),
    service: ResponseRecommendationService = Depends(get_response_recommendation_service),
):
    """Get a specific recommendation by ID."""
    recommendation = service.get_by_id(recommendation_id)
    if not recommendation:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Recommendation not found",
        )
    return recommendation


@router.get("/incident/{incident_id}", response_model=ResponseRecommendationListResponse)
async def get_incident_recommendations(
    incident_id: str,
    current_user: User = Depends(get_current_user),
    service: ResponseRecommendationService = Depends(get_response_recommendation_service),
):
    """Get recommendations for a specific incident."""
    recommendations = service.get_by_incident_id(incident_id)
    return ResponseRecommendationListResponse(
        items=recommendations,
        total=len(recommendations),
    )


@router.post("/{recommendation_id}/approve", response_model=ApprovalResponse)
async def approve_recommendation(
    recommendation_id: str,
    request: ApprovalRequest,
    current_user: User = Depends(require_permission(Permission.INCIDENT_RESOLVE)),
    service: ResponseRecommendationService = Depends(get_response_recommendation_service),
    db: Session = Depends(get_db),
):
    """Approve a recommendation."""
    if request.decision.upper() != "APPROVED":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Decision must be APPROVED",
        )
    
    recommendation = service.approve(
        recommendation_id,
        current_user.id,
        request.notes,
    )
    
    if not recommendation:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Recommendation not found",
        )
    
    logger.info(
        "Recommendation approved",
        recommendation_id=recommendation_id,
        user_id=current_user.id,
    )
    AuditService(repository=AuditRepository(db)).log(
        actor_user_id=current_user.id,
        actor_type="USER",
        actor_username=current_user.username,
        action="response:approve",
        resource_type="response_recommendation",
        resource_id=recommendation_id,
        outcome="SUCCESS",
        details={"notes": request.notes},
    )
    
    return ApprovalResponse(
        id=recommendation["id"],
        approval_status=recommendation["approval_status"],
        reviewed_at=recommendation["reviewed_at"],
        reviewed_by=recommendation["reviewed_by"],
        review_notes=recommendation["review_notes"],
    )


@router.post("/{recommendation_id}/reject", response_model=ApprovalResponse)
async def reject_recommendation(
    recommendation_id: str,
    request: ApprovalRequest,
    current_user: User = Depends(require_permission(Permission.INCIDENT_RESOLVE)),
    service: ResponseRecommendationService = Depends(get_response_recommendation_service),
    db: Session = Depends(get_db),
):
    """Reject a recommendation."""
    if request.decision.upper() != "REJECTED":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Decision must be REJECTED",
        )
    
    recommendation = service.reject(
        recommendation_id,
        current_user.id,
        request.notes,
    )
    
    if not recommendation:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Recommendation not found",
        )
    
    logger.info(
        "Recommendation rejected",
        recommendation_id=recommendation_id,
        user_id=current_user.id,
    )
    AuditService(repository=AuditRepository(db)).log(
        actor_user_id=current_user.id,
        actor_type="USER",
        actor_username=current_user.username,
        action="response:reject",
        resource_type="response_recommendation",
        resource_id=recommendation_id,
        outcome="SUCCESS",
        details={"notes": request.notes},
    )
    
    return ApprovalResponse(
        id=recommendation["id"],
        approval_status=recommendation["approval_status"],
        reviewed_at=recommendation["reviewed_at"],
        reviewed_by=recommendation["reviewed_by"],
        review_notes=recommendation["review_notes"],
    )
