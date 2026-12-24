"""Security event API routes."""

from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, Query, status, HTTPException
# Every route checks the caller's permission (these routes had no check at all).
from backend.app.api.dependencies.auth import require_permission
from backend.app.core.permissions import Permission
from backend.app.domain.users.models import User
from sqlalchemy.orm import Session

from backend.app.api.schemas.event import (
    EventCreateRequest,
    EventResponse,
    EventListResponse,
    EventQueryParams,
)
from backend.app.database.session import get_db
from backend.app.database.repositories import SecurityEventRepository
from backend.app.services import EventService
from backend.app.domain.events.enums import DetectionMethod
from backend.app.core.logging import get_logger

logger = get_logger(__name__)
router = APIRouter()


def get_event_service(db: Session = Depends(get_db)) -> EventService:
    """Dependency injection for EventService."""
    repository = SecurityEventRepository(db)
    return EventService(repository)


@router.post(
    "/events",
    response_model=EventResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_event(
    *,
    _auth: User = Depends(require_permission(Permission.EVENT_CREATE)),
    request: EventCreateRequest,
    service: EventService = Depends(get_event_service),
) -> EventResponse:
    """
    Create a new security event.
    
    This endpoint accepts detector output and normalizes it into a
    canonical SecurityEvent before persistence.
    
    Args:
        request: Event creation request
        
    Returns:
        EventResponse: The created security event
        
    Raises:
        HTTPException: If event creation fails
    """
    try:
        # Convert request to detector output format
        detector_output = request.model_dump(exclude={"detector_name", "detection_method"})
        detector_output.update({
            "description": request.description or f"{request.event_type} detected",
        })
        
        # Create event
        event = service.create_event(
            detector_name=request.detector_name,
            detection_method=DetectionMethod(request.detection_method),
            detector_output=detector_output,
        )
        
        return EventResponse.from_domain(event)
    
    except ValueError as e:
        logger.warning("Event creation validation failed", error=str(e))
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )
    except Exception as e:
        logger.error("Event creation failed", error=str(e), exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to create security event",
        )


@router.get(
    "/events",
    response_model=EventListResponse,
    status_code=status.HTTP_200_OK,
)
async def list_events(
    *,
    _auth: User = Depends(require_permission(Permission.EVENT_READ)),
    limit: int = Query(100, ge=1, le=1000, description="Number of events to return"),
    offset: int = Query(0, ge=0, description="Number of events to skip"),
    source_ip: Optional[str] = Query(None, description="Filter by source IP"),
    destination_ip: Optional[str] = Query(None, description="Filter by destination IP"),
    event_type: Optional[str] = Query(None, description="Filter by event type"),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    detector: Optional[str] = Query(None, description="Filter by detector"),
    detection_method: Optional[str] = Query(None, description="Filter by detection method"),
    start_time: Optional[datetime] = Query(None, description="Filter by start timestamp"),
    end_time: Optional[datetime] = Query(None, description="Filter by end timestamp"),
    correlation_id: Optional[str] = Query(None, description="Filter by correlation ID"),
    service: EventService = Depends(get_event_service),
) -> EventListResponse:
    """
    List security events with filtering and pagination.
    
    Returns events sorted by timestamp descending (newest first).
    """
    try:
        result = service.list_events(
            limit=limit,
            offset=offset,
            source_ip=source_ip,
            destination_ip=destination_ip,
            event_type=event_type,
            severity=severity,
            detector=detector,
            detection_method=detection_method,
            start_time=start_time,
            end_time=end_time,
            correlation_id=correlation_id,
        )
        
        events = [EventResponse.from_domain(e) for e in result["items"]]
        
        return EventListResponse(
            items=events,
            total=result["total"],
            limit=result["limit"],
            offset=result["offset"],
        )
    
    except Exception as e:
        logger.error("Event listing failed", error=str(e), exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to list security events",
        )


@router.get(
    "/events/{event_id}",
    response_model=EventResponse,
    status_code=status.HTTP_200_OK,
)
async def get_event(
    *,
    _auth: User = Depends(require_permission(Permission.EVENT_READ)),
    event_id: str,
    service: EventService = Depends(get_event_service),
) -> EventResponse:
    """
    Get a security event by ID.
    
    Args:
        event_id: Event identifier
        
    Returns:
        EventResponse: The requested security event
        
    Raises:
        HTTPException: If event not found
    """
    event = service.get_event(event_id)
    
    if not event:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Security event not found: {event_id}",
        )
    
    return EventResponse.from_domain(event)
