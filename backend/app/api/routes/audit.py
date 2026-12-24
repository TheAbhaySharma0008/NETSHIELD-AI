"""Audit log API routes."""

from typing import Optional
from fastapi import APIRouter, Depends, Query, HTTPException, status
from sqlalchemy.orm import Session

from backend.app.api.dependencies.auth import require_audit_read, require_system_admin
from backend.app.api.schemas.audit import (
    AuditLogResponse,
    AuditLogListResponse,
    AuditLogQueryParams,
)
from backend.app.database.session import get_db
from backend.app.database.repositories.audit_repository import AuditRepository
from backend.app.domain.audit.models import ActorType, AuditOutcome
from backend.app.core.logging import get_logger

logger = get_logger(__name__)
router = APIRouter()


def get_audit_repository(db: Session = Depends(get_db)) -> AuditRepository:
    """Get audit repository dependency."""
    return AuditRepository(db)


@router.get("/audit", response_model=AuditLogListResponse)
async def list_audit_logs(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    actor_user_id: Optional[str] = Query(None),
    action: Optional[str] = Query(None),
    resource_type: Optional[str] = Query(None),
    resource_id: Optional[str] = Query(None),
    outcome: Optional[str] = Query(None),
    start_time: Optional[str] = Query(None),
    end_time: Optional[str] = Query(None),
    _ = Depends(require_audit_read),
    repository: AuditRepository = Depends(get_audit_repository),
) -> AuditLogListResponse:
    """
    List audit logs with filtering.
    
    Requires AUDIT_READ permission.
    """
    try:
        # Parse outcome
        outcome_filter = None
        if outcome:
            try:
                outcome_filter = AuditOutcome(outcome.upper())
            except ValueError:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid outcome: {outcome}",
                )
        
        logs, total = repository.list_logs(
            limit=limit,
            offset=offset,
            actor_user_id=actor_user_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome=outcome_filter,
            start_time=start_time,
            end_time=end_time,
        )
        
        return AuditLogListResponse(
            items=[AuditLogResponse.from_domain(l) for l in logs],
            total=total,
            limit=limit,
            offset=offset,
        )
    
    except Exception as e:
        logger.error("Audit listing failed", error=str(e), exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to list audit logs",
        )


@router.get("/audit/{log_id}", response_model=AuditLogResponse)
async def get_audit_log(
    log_id: str,
    _ = Depends(require_audit_read),
    repository: AuditRepository = Depends(get_audit_repository),
) -> AuditLogResponse:
    """
    Get an audit log entry by ID.
    
    Requires AUDIT_READ permission.
    """
    log = repository.get_by_id(log_id)
    if not log:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Audit log not found: {log_id}",
        )
    
    return AuditLogResponse.from_domain(log)
