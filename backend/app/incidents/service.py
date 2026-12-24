"""Incident service for managing security incidents."""
from backend.app.domain.events import SecurityEvent
from typing import Optional, List, Dict, Any, Tuple
import time
from datetime import datetime, timezone

from backend.app.incidents.config import IncidentConfig
from backend.app.incidents.engine import IncidentEngine
from backend.app.incidents.enums import (
    IncidentStatus,
    IncidentSeverity,
    IncidentPriority,
)
from backend.app.database.repositories import (
    IncidentRepository,
    SecurityEventRepository,
)
from backend.app.services.research_logging_service import research_logger
from backend.app.correlation.models import CorrelationGroup
from backend.app.domain.events import SecurityEvent
from backend.app.incidents.models import Incident
from backend.app.incidents.exceptions import IncidentCreationError
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class IncidentService:
    """
    Incident service for managing security incidents.
    """
    
    def __init__(
        self,
        config: Optional[IncidentConfig] = None,
        incident_repository: Optional[IncidentRepository] = None,
        event_repository: Optional[SecurityEventRepository] = None,
    ):
        """
        Initialize incident service.
        
        Args:
            config: Incident configuration
            incident_repository: Incident repository
            event_repository: Event repository
        """
        self.config = config or IncidentConfig.from_env()
        self.incident_repository = incident_repository
        self.event_repository = event_repository
        self.engine = IncidentEngine(config)
        
        self._stats = {
            "groups_processed": 0,
            "incidents_created": 0,
            "incidents_updated": 0,
            "errors": 0,
        }
    
    def process_correlation_group(
        self,
        group: CorrelationGroup,
        events: List[SecurityEvent],
    ) -> Optional[Incident]:
        """
        Process a correlation group to create or update an incident.
        
        Args:
            group: Correlation group
            events: Events in the group
            
        Returns:
            Optional[Incident]: Created or updated incident
        """
        self._stats["groups_processed"] += 1
        start_time = time.time()
        
        try:
            # Check for existing incident
            existing = self.incident_repository.get_by_correlation_group_id(group.id)
            
            if existing:
                # Update existing incident
                # Only events the incident does not hold yet. (This called a
                # method that does not exist, so every update after the first
                # event batch crashed and incidents never grew.)
                new_events = [e for e in events if e.event_id not in existing.event_ids]
                updated = self.engine.update_incident(existing, group, new_events)
                if self.incident_repository:
                    self.incident_repository.update(updated)
                self._stats["incidents_updated"] += 1
                
                # Log research metrics
                latency_ms = (time.time() - start_time) * 1000
                research_logger.log_incident_stage(
                    group_id=str(group.id),
                    incident_id=str(updated.id),
                    incident_created=False,
                    latency_ms=latency_ms,
                )
                
                return updated
            
            # Check if we should create an incident
            if self.engine.should_create_incident(group):
                # Create new incident
                incident = self.engine.create_incident_from_group(group, events)
                if self.incident_repository:
                    self.incident_repository.save(incident)
                self._stats["incidents_created"] += 1
                
                # Log research metrics
                latency_ms = (time.time() - start_time) * 1000
                research_logger.log_incident_stage(
                    group_id=str(group.id),
                    incident_id=str(incident.id),
                    incident_created=True,
                    latency_ms=latency_ms,
                )
                
                return incident
            
            return None
            
        except Exception as e:
            self._stats["errors"] += 1
            logger.error(
                "Failed to process correlation group",
                group_id=group.id,
                error=str(e),
                exc_info=True,
            )
            raise IncidentCreationError(f"Failed to process correlation group: {e}")
    
    def create_incident(
        self,
        title: str,
        description: str,
        severity: IncidentSeverity,
        event_ids: Optional[List[str]] = None,
        source_ip: Optional[str] = None,
        destination_ip: Optional[str] = None,
    ) -> Incident:
        """
        Create a manual incident.
        
        Args:
            title: Incident title
            description: Incident description
            severity: Incident severity
            event_ids: Related event IDs
            source_ip: Source IP
            destination_ip: Destination IP
            
        Returns:
            Incident: Created incident
        """
        incident = Incident(
            title=title,
            description=description,
            severity=severity,
            priority=IncidentPriority.from_severity(severity),
            status=IncidentStatus.NEW,
            source_ip=source_ip,
            destination_ip=destination_ip,
            event_ids=event_ids or [],
        )
        
        # Add timeline entry
        incident.add_timeline_entry(
            event_type="INCIDENT_CREATED",
            description="Manual incident created",
            actor="system",
        )
        
        if self.incident_repository:
            self.incident_repository.save(incident)
        
        self._stats["incidents_created"] += 1
        
        logger.info(
            "Manual incident created",
            incident_id=incident.id,
            severity=severity.value,
        )
        
        return incident
    
    def get_incident(self, incident_id: str) -> Optional[Incident]:
        """Get incident by ID."""
        if self.incident_repository:
            return self.incident_repository.get_by_id(incident_id)
        return None
    
    def get_incident_events(self, incident_id: str) -> List[SecurityEvent]:
        """Get all events for an incident."""
        if self.incident_repository and self.event_repository:
            event_ids = self.incident_repository.get_event_ids(incident_id)
            if hasattr(self.event_repository, "get_by_ids"):
                return self.event_repository.get_by_ids(event_ids)
            events = []
            for event_id in event_ids:
                event = self.event_repository.get_by_id(event_id)
                if event:
                    events.append(event)
            return events
        return []
    
    def list_incidents(
        self,
        limit: int = 100,
        offset: int = 0,
        status=None,
        severity=None,
        priority=None,
        source_ip=None,
        assigned_to=None,
        start_time=None,
        end_time=None,
    ):
        """
        List incidents with filters.

        Returns dict ``{"items": [...], "total": N, "limit": L, "offset": O}``.
        """
        if self.incident_repository:
            return self.incident_repository.list_incidents(
                limit=limit,
                offset=offset,
                status=status,
                severity=severity,
                priority=priority,
                source_ip=source_ip,
                assigned_to=assigned_to,
                start_time=start_time,
                end_time=end_time,
            )
        return {"items": [], "total": 0, "limit": limit, "offset": offset}
    
    def update_status(
        self,
        incident_id: str,
        new_status: IncidentStatus,
        reason: str = "",
        actor: Optional[str] = None,
    ) -> Incident:
        """
        Update incident status.
        
        Raises:
            IncidentNotFoundError: If incident not found
            InvalidStatusTransitionError: If transition is invalid
        """
        incident = self.get_incident(incident_id)
        if not incident:
            raise IncidentNotFoundError(f"Incident {incident_id} not found")
        
        if not incident.change_status(new_status, reason, actor):
            raise InvalidStatusTransitionError(
                f"Invalid status transition from {incident.status.value} to {new_status.value}"
            )
        
        if self.incident_repository:
            self.incident_repository.save(incident)
        
        return incident
    
    def assign_incident(
        self,
        incident_id: str,
        assigned_to: str,
        actor: Optional[str] = None,
    ) -> Incident:
        """Assign incident to an analyst."""
        incident = self.get_incident(incident_id)
        if not incident:
            raise IncidentNotFoundError(f"Incident {incident_id} not found")
        
        incident.assigned_to = assigned_to
        incident.add_timeline_entry(
            event_type="ASSIGNED",
            description=f"Incident assigned to {assigned_to}",
            actor=actor or "system",
            metadata={"assigned_to": assigned_to},
        )
        
        if self.incident_repository:
            self.incident_repository.save(incident)
        
        return incident
    
    def add_incident_event(
        self,
        incident_id: str,
        event_id: str,
        actor: Optional[str] = None,
    ) -> Incident:
        """Add a security event to an incident."""
        incident = self.get_incident(incident_id)
        if not incident:
            raise IncidentNotFoundError(f"Incident {incident_id} not found")
        
        # Get event timestamp
        event_timestamp = datetime.now(timezone.utc)
        if self.event_repository:
            event = self.event_repository.get_by_id(event_id)
            if event:
                event_timestamp = event.event_timestamp
        
        incident.add_event(event_id, event_timestamp)
        incident.add_timeline_entry(
            event_type="EVENT_ATTACHED",
            description=f"Security event {event_id} attached",
            actor=actor or "system",
            event_id=event_id,
        )
        
        if self.incident_repository:
            self.incident_repository.save(incident)
        
        return incident
    
    def mark_false_positive(
        self,
        incident_id: str,
        reason: str,
        actor: Optional[str] = None,
    ) -> Incident:
        """Mark incident as false positive."""
        return self.update_status(
            incident_id,
            IncidentStatus.FALSE_POSITIVE,
            reason=reason,
            actor=actor,
        )
    
    def resolve_incident(
        self,
        incident_id: str,
        resolution: str,
        actor: Optional[str] = None,
    ) -> Incident:
        """Resolve an incident."""
        return self.update_status(
            incident_id,
            IncidentStatus.RESOLVED,
            reason=resolution,
            actor=actor,
        )
    
    def close_incident(
        self,
        incident_id: str,
        closure_reason: str,
        actor: Optional[str] = None,
    ) -> Incident:
        """Close an incident."""
        return self.update_status(
            incident_id,
            IncidentStatus.CLOSED,
            reason=closure_reason,
            actor=actor,
        )
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get service statistics."""
        engine_stats = self.engine.get_statistics() if self.engine else {}
        
        counts = {}
        if self.incident_repository:
            counts = self.incident_repository.get_status_counts()
        
        return {
            **self._stats,
            **engine_stats,
            "incident_counts": counts,
        }
