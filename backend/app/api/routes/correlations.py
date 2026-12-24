"""Correlation API routes."""

from typing import Optional, List
from fastapi import APIRouter, Depends, Query, status, HTTPException
# Every route checks the caller's permission (these routes had no check at all).
from backend.app.api.dependencies.auth import require_permission
from backend.app.core.permissions import Permission
from backend.app.domain.users.models import User
from sqlalchemy.orm import Session

from backend.app.api.schemas.correlation import (
    CorrelationGroupResponse,
    CorrelationGroupListResponse,
    CorrelationGroupDetailResponse,
    CorrelationRelationshipResponse,
)
from backend.app.database.session import get_db
from backend.app.database.repositories.correlation_repository import CorrelationRepository
from backend.app.database.repositories.security_event_repository import SecurityEventRepository
from backend.app.correlation.service import CorrelationService
from backend.app.correlation.enums import CorrelationStatus
from backend.app.core.logging import get_logger

logger = get_logger(__name__)
router = APIRouter()


def get_correlation_service(db: Session = Depends(get_db)) -> CorrelationService:
    """Dependency injection for CorrelationService."""
    event_repo = SecurityEventRepository(db)
    correlation_repo = CorrelationRepository(db)
    return CorrelationService(
        event_repository=event_repo,
        correlation_repository=correlation_repo,
    )


@router.get(
    "/correlations",
    response_model=CorrelationGroupListResponse,
    status_code=status.HTTP_200_OK,
)
async def list_correlation_groups(
    *,
    _auth: User = Depends(require_permission(Permission.CORRELATION_READ)),
    limit: int = Query(100, ge=1, le=500, description="Number of groups to return"),
    offset: int = Query(0, ge=0, description="Number of groups to skip"),
    status: Optional[str] = Query(None, description="Filter by status"),
    source_ip: Optional[str] = Query(None, description="Filter by source IP"),
    service: CorrelationService = Depends(get_correlation_service),
) -> CorrelationGroupListResponse:
    """
    List correlation groups with filtering and pagination.
    """
    try:
        # Parse status filter
        status_filter = None
        if status:
            try:
                status_filter = CorrelationStatus(status.upper())
            except ValueError:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid status: {status}",
                )
        
        groups, total = service.list_groups(
            limit=limit,
            offset=offset,
            status=status_filter,
            source_ip=source_ip,
        )
        
        items = [CorrelationGroupResponse.from_domain(g) for g in groups]
        
        return CorrelationGroupListResponse(
            items=items,
            total=total,
            limit=limit,
            offset=offset,
        )
    
    except Exception as e:
        logger.error("Correlation listing failed", error=str(e), exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to list correlation groups",
        )


@router.get(
    "/correlations/{group_id}",
    response_model=CorrelationGroupDetailResponse,
    status_code=status.HTTP_200_OK,
)
async def get_correlation_group(
    *,
    _auth: User = Depends(require_permission(Permission.CORRELATION_READ)),
    group_id: str,
    service: CorrelationService = Depends(get_correlation_service),
) -> CorrelationGroupDetailResponse:
    """
    Get correlation group by ID with full details.
    """
    group = service.get_group(group_id)
    
    if not group:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Correlation group not found: {group_id}",
        )
    
    # Get events
    events = service.get_group_events(group_id)
    
    return CorrelationGroupDetailResponse.from_domain(group, events)


@router.post(
    "/correlations/{group_id}/close",
    response_model=CorrelationGroupResponse,
    status_code=status.HTTP_200_OK,
)
async def close_correlation_group(
    *,
    _auth: User = Depends(require_permission(Permission.CORRELATION_CREATE)),
    group_id: str,
    service: CorrelationService = Depends(get_correlation_service),
) -> CorrelationGroupResponse:
    """
    Close a correlation group.
    """
    group = service.close_group(group_id)
    
    if not group:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Correlation group not found: {group_id}",
        )
    
    return CorrelationGroupResponse.from_domain(group)


@router.get(
    "/correlations/{group_id}/relationships",
    response_model=List[CorrelationRelationshipResponse],
    status_code=status.HTTP_200_OK,
)
async def get_correlation_relationships(
    *,
    _auth: User = Depends(require_permission(Permission.CORRELATION_READ)),
    group_id: str,
    service: CorrelationService = Depends(get_correlation_service),
) -> List[CorrelationRelationshipResponse]:
    """
    Get all relationships in a correlation group.
    """
    group = service.get_group(group_id)
    
    if not group:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Correlation group not found: {group_id}",
        )
    
    return [CorrelationRelationshipResponse.from_domain(r) for r in group.relationships]
