"""Event service for business logic and orchestration."""

from datetime import datetime
from typing import Optional, List, Dict, Any
from uuid import uuid4

from backend.app.domain.events import SecurityEvent, EventNormalizer
from backend.app.domain.events.enums import DetectionMethod
from backend.app.database.repositories import SecurityEventRepository
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class EventService:
    """Service for security event operations."""
    
    def __init__(self, repository: SecurityEventRepository):
        """Initialize service with repository."""
        self.repository = repository
    
    def create_event(
        self,
        detector_name: str,
        detection_method: DetectionMethod,
        detector_output: Dict[str, Any],
    ) -> SecurityEvent:
        """
        Create a new security event from detector output.
        
        Args:
            detector_name: Name of the detector
            detection_method: Detection method used
            detector_output: Raw detector output
            
        Returns:
            SecurityEvent: The created event
            
        Raises:
            ValidationError: If event data is invalid
        """
        # Normalize detector output
        event = EventNormalizer.normalize(
            detector_name=detector_name,
            detection_method=detection_method,
            detector_output=detector_output,
        )
        
        # Validate event (Pydantic handles this)
        # Additional domain validation can go here
        
        # Persist event
        created_event = self.repository.create(event)
        
        logger.info(
            "Security event created",
            event_id=created_event.event_id,
            event_type=created_event.event_type.value,
            detector=created_event.detector,
            severity=created_event.severity.value,
        )
        
        return created_event
    
    def create_event_from_domain(self, event: SecurityEvent) -> SecurityEvent:
        """
        Create and persist a security event directly from a domain model.
        
        Args:
            event: Domain SecurityEvent
            
        Returns:
            SecurityEvent: The created event
        """
        created_event = self.repository.create(event)
        
        logger.info(
            "Security event created from domain",
            event_id=created_event.event_id,
            event_type=created_event.event_type.value,
            detector=created_event.detector,
            severity=created_event.severity.value,
        )
        
        return created_event
    
    def get_event(self, event_id: str) -> Optional[SecurityEvent]:
        """
        Retrieve a security event by ID.
        
        Args:
            event_id: Event identifier
            
        Returns:
            Optional[SecurityEvent]: The event if found
        """
        return self.repository.get_by_id(event_id)
    
    def list_events(
        self,
        limit: int = 100,
        offset: int = 0,
        source_ip: Optional[str] = None,
        destination_ip: Optional[str] = None,
        event_type: Optional[str] = None,
        severity: Optional[str] = None,
        detector: Optional[str] = None,
        detection_method: Optional[str] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        correlation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        List events with filters and pagination.
        
        Returns:
            Dict with events and pagination metadata
        """
        events, total = self.repository.list_events(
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
        
        return {
            "items": events,
            "total": total,
            "limit": limit,
            "offset": offset,
        }
    
    def get_correlation_events(self, correlation_id: str) -> List[SecurityEvent]:
        """Get all events with a given correlation ID."""
        return self.repository.get_by_correlation_id(correlation_id)
    
    def get_recent_events(self, minutes: int = 60, limit: int = 100) -> List[SecurityEvent]:
        """Get recent events."""
        return self.repository.get_recent_events(minutes, limit)
    
    def get_statistics(
        self,
        start_time: datetime,
        end_time: datetime,
    ) -> Dict[str, Any]:
        """Get event statistics for a time range."""
        return self.repository.get_statistics_by_time(start_time, end_time)
