"""Incident API routes."""

from typing import Optional, List
from fastapi import APIRouter, Depends, Query, status, HTTPException
# Every route checks the caller's permission (these routes had no check at all).
from backend.app.api.dependencies.auth import require_permission
from backend.app.core.permissions import Permission
from backend.app.domain.users.models import User
from sqlalchemy.orm import Session

from backend.app.api.schemas.incident import (
    IncidentCreateRequest,
    IncidentResponse,
    IncidentListResponse,
    IncidentDetailResponse,
    IncidentStatusUpdateRequest,
    IncidentAssignRequest,
    IncidentAddEventRequest,
    IncidentResolveRequest,
    IncidentCloseRequest,
    IncidentFalsePositiveRequest,
)
from backend.app.database.session import get_db
from backend.app.database.repositories.incident_repository import IncidentRepository
from backend.app.database.repositories.security_event_repository import SecurityEventRepository
from backend.app.incidents.service import IncidentService
from backend.app.incidents.enums import IncidentStatus, IncidentSeverity, IncidentPriority
from backend.app.incidents.exceptions import (
    IncidentNotFoundError,
    InvalidStatusTransitionError,
)
from backend.app.core.logging import get_logger

logger = get_logger(__name__)
router = APIRouter()


def get_incident_service(db: Session = Depends(get_db)) -> IncidentService:
    """Dependency injection for IncidentService."""
    incident_repo = IncidentRepository(db)
    event_repo = SecurityEventRepository(db)
    return IncidentService(
        incident_repository=incident_repo,
        event_repository=event_repo,
    )


@router.post(
    "/incidents",
    response_model=IncidentResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_incident(
    *,
    _auth: User = Depends(require_permission(Permission.INCIDENT_CREATE)),
    request: IncidentCreateRequest,
    service: IncidentService = Depends(get_incident_service),
) -> IncidentResponse:
    """Create a manual incident."""
    try:
        incident = service.create_incident(
            title=request.title,
            description=request.description,
            severity=IncidentSeverity(request.severity),
            event_ids=request.event_ids,
            source_ip=request.source_ip,
            destination_ip=request.destination_ip,
        )
        return IncidentResponse.from_domain(incident)
    
    except Exception as e:
        logger.error("Incident creation failed", error=str(e), exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to create incident",
        )


@router.get(
    "/incidents",
    response_model=IncidentListResponse,
    status_code=status.HTTP_200_OK,
)
async def list_incidents(
    *,
    _auth: User = Depends(require_permission(Permission.INCIDENT_READ)),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    status: Optional[str] = Query(None, description="Filter by status"),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    priority: Optional[str] = Query(None, description="Filter by priority"),
    source_ip: Optional[str] = Query(None, description="Filter by source IP"),
    assigned_to: Optional[str] = Query(None, description="Filter by assigned analyst"),
    service: IncidentService = Depends(get_incident_service),
) -> IncidentListResponse:
    """List incidents with filtering and pagination."""
    try:
        # Parse filters
        status_filter = None
        if status:
            try:
                status_filter = IncidentStatus(status.upper())
            except ValueError:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid status: {status}",
                )
        
        severity_filter = None
        if severity:
            try:
                severity_filter = IncidentSeverity(severity.upper())
            except ValueError:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid severity: {severity}",
                )
        
        priority_filter = None
        if priority:
            try:
                priority_filter = IncidentPriority(priority.upper())
            except ValueError:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid priority: {priority}",
                )
        
        result = service.list_incidents(
            limit=limit,
            offset=offset,
            status=status_filter,
            severity=severity_filter,
            priority=priority_filter,
            source_ip=source_ip,
            assigned_to=assigned_to,
        )
        # list_incidents returns dict {"items": [...], "total": N, ...}
        incidents = result["items"]
        total = result["total"]
        
        items = [IncidentResponse.from_domain(i) for i in incidents]
        
        return IncidentListResponse(
            items=items,
            total=total,
            limit=limit,
            offset=offset,
        )
    
    except Exception as e:
        logger.error("Incident listing failed", error=str(e), exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to list incidents",
        )


@router.get(
    "/incidents/{incident_id}",
    response_model=IncidentDetailResponse,
    status_code=status.HTTP_200_OK,
)
async def get_incident(
    *,
    _auth: User = Depends(require_permission(Permission.INCIDENT_READ)),
    incident_id: str,
    service: IncidentService = Depends(get_incident_service),
) -> IncidentDetailResponse:
    """Get incident by ID with full details."""
    incident = service.get_incident(incident_id)
    
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident not found: {incident_id}",
        )
    
    events = service.get_incident_events(incident_id)
    
    return IncidentDetailResponse.from_domain(incident, events)


@router.get(
    "/incidents/{incident_id}/timeline",
    response_model=List[dict],
    status_code=status.HTTP_200_OK,
)
async def get_incident_timeline(
    *,
    _auth: User = Depends(require_permission(Permission.INCIDENT_READ)),
    incident_id: str,
    service: IncidentService = Depends(get_incident_service),
) -> List[dict]:
    """Get the timeline of an incident (creation, status changes, events added).

    The dashboard's incident page calls this; it was missing and returned 404.
    """
    incident = service.get_incident(incident_id)
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident not found: {incident_id}",
        )
    return [t.to_dict() for t in getattr(incident, "timeline", [])]


@router.get(
    "/incidents/{incident_id}/events",
    response_model=List[dict],
    status_code=status.HTTP_200_OK,
)
async def get_incident_events(
    *,
    _auth: User = Depends(require_permission(Permission.INCIDENT_READ)),
    incident_id: str,
    service: IncidentService = Depends(get_incident_service),
) -> List[dict]:
    """Get all events for an incident."""
    incident = service.get_incident(incident_id)
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident not found: {incident_id}",
        )
    
    events = service.get_incident_events(incident_id)
    return [e.to_dict() for e in events]


@router.post(
    "/incidents/{incident_id}/status",
    response_model=IncidentResponse,
    status_code=status.HTTP_200_OK,
)
async def update_incident_status(
    *,
    _auth: User = Depends(require_permission(Permission.INCIDENT_UPDATE)),
    incident_id: str,
    request: IncidentStatusUpdateRequest,
    service: IncidentService = Depends(get_incident_service),
) -> IncidentResponse:
    """Update incident status."""
    try:
        new_status = IncidentStatus(request.status)
        incident = service.update_status(
            incident_id=incident_id,
            new_status=new_status,
            reason=request.reason,
            actor=request.actor,
        )
        return IncidentResponse.from_domain(incident)
    
    except IncidentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident not found: {incident_id}",
        )
    except InvalidStatusTransitionError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )
    except Exception as e:
        logger.error("Status update failed", error=str(e), exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to update incident status",
        )


@router.post(
    "/incidents/{incident_id}/assign",
    response_model=IncidentResponse,
    status_code=status.HTTP_200_OK,
)
async def assign_incident(
    *,
    _auth: User = Depends(require_permission(Permission.INCIDENT_ASSIGN)),
    incident_id: str,
    request: IncidentAssignRequest,
    service: IncidentService = Depends(get_incident_service),
) -> IncidentResponse:
    """Assign incident to an analyst."""
    try:
        incident = service.assign_incident(
            incident_id=incident_id,
            assigned_to=request.assigned_to,
            actor=request.actor,
        )
        return IncidentResponse.from_domain(incident)
    
    except IncidentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident not found: {incident_id}",
        )
    except Exception as e:
        logger.error("Assignment failed", error=str(e), exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to assign incident",
        )


@router.post(
    "/incidents/{incident_id}/events",
    response_model=IncidentResponse,
    status_code=status.HTTP_200_OK,
)
async def add_event_to_incident(
    *,
    _auth: User = Depends(require_permission(Permission.INCIDENT_UPDATE)),
    incident_id: str,
    request: IncidentAddEventRequest,
    service: IncidentService = Depends(get_incident_service),
) -> IncidentResponse:
    """Add a security event to an incident."""
    try:
        incident = service.add_incident_event(
            incident_id=incident_id,
            event_id=request.event_id,
            actor=request.actor,
        )
        return IncidentResponse.from_domain(incident)
    
    except IncidentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident not found: {incident_id}",
        )
    except Exception as e:
        logger.error("Add event failed", error=str(e), exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to add event to incident",
        )


@router.post(
    "/incidents/{incident_id}/false-positive",
    response_model=IncidentResponse,
    status_code=status.HTTP_200_OK,
)
async def mark_false_positive(
    *,
    _auth: User = Depends(require_permission(Permission.INCIDENT_RESOLVE)),
    incident_id: str,
    request: IncidentFalsePositiveRequest,
    service: IncidentService = Depends(get_incident_service),
) -> IncidentResponse:
    """Mark incident as false positive."""
    try:
        incident = service.mark_false_positive(
            incident_id=incident_id,
            reason=request.reason,
            actor=request.actor,
        )
        return IncidentResponse.from_domain(incident)
    
    except IncidentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident not found: {incident_id}",
        )
    except InvalidStatusTransitionError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )
    except Exception as e:
        logger.error("False positive marking failed", error=str(e), exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to mark incident as false positive",
        )


@router.post(
    "/incidents/{incident_id}/resolve",
    response_model=IncidentResponse,
    status_code=status.HTTP_200_OK,
)
async def resolve_incident(
    *,
    _auth: User = Depends(require_permission(Permission.INCIDENT_RESOLVE)),
    incident_id: str,
    request: IncidentResolveRequest,
    service: IncidentService = Depends(get_incident_service),
) -> IncidentResponse:
    """Resolve an incident."""
    try:
        incident = service.resolve_incident(
            incident_id=incident_id,
            resolution=request.resolution,
            actor=request.actor,
        )
        return IncidentResponse.from_domain(incident)
    
    except IncidentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident not found: {incident_id}",
        )
    except InvalidStatusTransitionError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )
    except Exception as e:
        logger.error("Resolution failed", error=str(e), exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to resolve incident",
        )


@router.post(
    "/incidents/{incident_id}/close",
    response_model=IncidentResponse,
    status_code=status.HTTP_200_OK,
)
async def close_incident(
    *,
    _auth: User = Depends(require_permission(Permission.INCIDENT_RESOLVE)),
    incident_id: str,
    request: IncidentCloseRequest,
    service: IncidentService = Depends(get_incident_service),
) -> IncidentResponse:
    """Close an incident."""
    try:
        incident = service.close_incident(
            incident_id=incident_id,
            closure_reason=request.closure_reason,
            actor=request.actor,
        )
        return IncidentResponse.from_domain(incident)
    
    except IncidentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident not found: {incident_id}",
        )
    except InvalidStatusTransitionError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )
    except Exception as e:
        logger.error("Closure failed", error=str(e), exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to close incident",
        )
