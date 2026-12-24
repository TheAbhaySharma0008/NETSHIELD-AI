"""Incident domain models."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
from uuid import uuid4

from backend.app.incidents.enums import (
    IncidentStatus,
    IncidentSeverity,
    IncidentPriority,
    IncidentType,
    IncidentTimelineEventType,
)


@dataclass
class IncidentEvidence:
    """Evidence supporting an incident."""
    
    evidence_type: str
    source: Optional[str] = None
    event_count: int = 0
    detectors: List[str] = field(default_factory=list)
    time_window_seconds: int = 0
    reason: str = ""
    correlation_group_id: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "evidence_type": self.evidence_type,
            "source": self.source,
            "event_count": self.event_count,
            "detectors": self.detectors,
            "time_window_seconds": self.time_window_seconds,
            "reason": self.reason,
            "correlation_group_id": self.correlation_group_id,
            "metadata": self.metadata,
        }


@dataclass
class IncidentTimelineEntry:
    """Entry in incident timeline."""
    
    id: str = field(default_factory=lambda: str(uuid4()))
    incident_id: str = ""
    event_type: IncidentTimelineEventType = IncidentTimelineEventType.INCIDENT_CREATED
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    description: str = ""
    actor: Optional[str] = None  # System or analyst
    metadata: Dict[str, Any] = field(default_factory=dict)
    event_id: Optional[str] = None  # Related security event
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "incident_id": self.incident_id,
            "event_type": getattr(self.event_type, "value", self.event_type),
            "timestamp": self.timestamp.isoformat(),
            "description": self.description,
            "actor": self.actor,
            "metadata": self.metadata,
            "event_id": self.event_id,
        }


@dataclass
class IncidentEvent:
    """Security event attached to an incident."""
    
    event_id: str
    attached_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    role: Optional[str] = None  # primary, supporting, etc.


@dataclass
class Incident:
    """Security incident domain model."""
    
    # Core identity
    id: str = field(default_factory=lambda: str(uuid4()))
    incident_id: str = field(default_factory=lambda: str(uuid4()))
    
    # Status and classification
    status: IncidentStatus = IncidentStatus.NEW
    severity: IncidentSeverity = IncidentSeverity.MEDIUM
    priority: IncidentPriority = IncidentPriority.MEDIUM
    incident_type: IncidentType = IncidentType.UNKNOWN
    
    # Descriptive
    title: str = ""
    description: str = ""
    
    # Source information
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    
    # Timeline
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    # Relationships
    correlation_group_id: Optional[str] = None
    event_ids: List[str] = field(default_factory=list)
    timeline: List[IncidentTimelineEntry] = field(default_factory=list)
    
    # Evidence
    evidence: List[IncidentEvidence] = field(default_factory=list)
    
    # Assignment
    assigned_to: Optional[str] = None
    
    # Additional data
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def __post_init__(self):
        """Validate incident."""
        if self.first_seen is None:
            self.first_seen = self.created_at
        if self.last_seen is None:
            self.last_seen = self.created_at
    
    def add_event(self, event_id: str, event_timestamp: datetime) -> None:
        """Add a security event to the incident."""
        if event_id not in self.event_ids:
            self.event_ids.append(event_id)
            
            # Update time range
            if self.first_seen is None or event_timestamp < self.first_seen:
                self.first_seen = event_timestamp
            if self.last_seen is None or event_timestamp > self.last_seen:
                self.last_seen = event_timestamp
            
            self.updated_at = datetime.now(timezone.utc)
    
    def add_timeline_entry(
        self,
        event_type: IncidentTimelineEventType,
        description: str,
        actor: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        event_id: Optional[str] = None,
    ) -> None:
        """Add a timeline entry."""
        entry = IncidentTimelineEntry(
            incident_id=self.id,
            event_type=event_type,
            description=description,
            actor=actor or "system",
            metadata=metadata or {},
            event_id=event_id,
        )
        self.timeline.append(entry)
        self.updated_at = datetime.now(timezone.utc)
    
    def add_evidence(self, evidence: IncidentEvidence) -> None:
        """Add evidence to the incident."""
        self.evidence.append(evidence)
        self.updated_at = datetime.now(timezone.utc)
    
    def change_status(
        self,
        new_status: IncidentStatus,
        reason: str = "",
        actor: Optional[str] = None,
    ) -> bool:
        """
        Change incident status with validation.
        
        Returns:
            bool: True if status changed
        """
        # Check if transition is valid
        if not self._is_valid_transition(self.status, new_status):
            return False
        
        old_status = self.status
        self.status = new_status
        
        # Add timeline entry
        event_type = self._get_status_event_type(new_status)
        self.add_timeline_entry(
            event_type=event_type,
            description=f"Status changed from {old_status.value} to {new_status.value}: {reason}" if reason else f"Status changed from {old_status.value} to {new_status.value}",
            actor=actor,
            metadata={
                "old_status": old_status.value,
                "new_status": new_status.value,
                "reason": reason,
            },
        )
        
        return True
    
    def _is_valid_transition(self, current: IncidentStatus, new: IncidentStatus) -> bool:
        """Check if status transition is valid."""
        # Same status is always valid (no-op)
        if current == new:
            return True
        
        # Terminal states cannot transition to non-terminal
        if IncidentStatus.is_terminal(current):
            return new == current  # Only no-op is allowed
        
        # All transitions are valid from non-terminal states
        return True
    
    def _get_status_event_type(self, status: IncidentStatus) -> IncidentTimelineEventType:
        """Get timeline event type for status."""
        mapping = {
            IncidentStatus.NEW: IncidentTimelineEventType.INCIDENT_CREATED,
            IncidentStatus.OPEN: IncidentTimelineEventType.INCIDENT_UPDATED,
            IncidentStatus.INVESTIGATING: IncidentTimelineEventType.INCIDENT_UPDATED,
            IncidentStatus.CONTAINED: IncidentTimelineEventType.CONTAINED,
            IncidentStatus.RESOLVED: IncidentTimelineEventType.RESOLVED,
            IncidentStatus.CLOSED: IncidentTimelineEventType.CLOSED,
            IncidentStatus.FALSE_POSITIVE: IncidentTimelineEventType.FALSE_POSITIVE,
        }
        return mapping.get(status, IncidentTimelineEventType.INCIDENT_UPDATED)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "incident_id": self.incident_id,
            "status": self.status.value,
            "severity": self.severity.value,
            "priority": self.priority.value,
            "incident_type": self.incident_type.value,
            "title": self.title,
            "description": self.description,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "correlation_group_id": self.correlation_group_id,
            "event_ids": self.event_ids,
            "timeline": [t.to_dict() for t in self.timeline],
            "evidence": [e.to_dict() for e in self.evidence],
            "assigned_to": self.assigned_to,
            "metadata": self.metadata,
        }
    
    def __getitem__(self, key: str):
        val = getattr(self, key)
        if hasattr(val, "value"):
            return val.value
        return val
