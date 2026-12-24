"""Incident database models."""

from datetime import datetime
from typing import Optional, List, Dict, Any
from sqlalchemy import (
    Column,
    String,
    DateTime,
    Integer,
    Float,
    JSON,
    ForeignKey,
    Index,
    Text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import relationship

from backend.app.database.models.base import BaseModel
from backend.app.incidents.enums import (
    IncidentStatus,
    IncidentSeverity,
    IncidentPriority,
    IncidentType,
)


class IncidentModel(BaseModel):
    """Database model for incidents."""
    
    __tablename__ = "incidents"
    
    # Core identity
    incident_id = Column(String(36), nullable=False, unique=True, index=True)
    
    # Status and classification
    status = Column(String(20), nullable=False, default=IncidentStatus.NEW.value)
    severity = Column(String(20), nullable=False, default=IncidentSeverity.MEDIUM.value)
    priority = Column(String(20), nullable=False, default=IncidentPriority.MEDIUM.value)
    incident_type = Column(String(50), nullable=False, default=IncidentType.UNKNOWN.value)
    
    # Descriptive
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    
    # Source information
    source_ip = Column(String(45), nullable=True, index=True)
    destination_ip = Column(String(45), nullable=True)
    
    # Timeline
    first_seen = Column(DateTime(timezone=True), nullable=True)
    last_seen = Column(DateTime(timezone=True), nullable=True)
    
    # Relationships
    correlation_group_id = Column(String(36), nullable=True, index=True)
    event_ids = Column(JSON().with_variant(JSONB, "postgresql"), nullable=True)
    
    # Evidence
    evidence = Column(JSON().with_variant(JSONB, "postgresql"), nullable=True)
    
    # Assignment
    assigned_to = Column(String(100), nullable=True, index=True)
    
    # Additional data
    metadata_json = Column(JSON().with_variant(JSONB, "postgresql"), nullable=True)
    
    # Relationships
    timeline_entries = relationship("IncidentTimelineModel", back_populates="incident")
    
    __table_args__ = (
        Index("ix_incidents_status_updated", "status", "updated_at"),
        Index("ix_incidents_severity_priority", "severity", "priority"),
        Index("ix_incidents_source_ip_status", "source_ip", "status"),
        Index("ix_incidents_assigned_status", "assigned_to", "status"),
        Index("ix_incidents_first_seen", "first_seen"),
        Index("ix_incidents_last_seen", "last_seen"),
    )
    
    def to_domain(self):
        """Convert to domain model."""
        from backend.app.incidents.models import Incident, IncidentEvidence, IncidentTimelineEntry
        from backend.app.incidents.enums import IncidentTimelineEventType
        
        incident = Incident(
            id=self.id,
            incident_id=self.incident_id,
            status=IncidentStatus(self.status),
            severity=IncidentSeverity(self.severity),
            priority=IncidentPriority(self.priority),
            incident_type=IncidentType(self.incident_type),
            title=self.title,
            description=self.description,
            source_ip=self.source_ip,
            destination_ip=self.destination_ip,
            # SQLite returns naive datetimes; events carry aware ones, and
            # comparing the two raised TypeError when an incident was updated.
            first_seen=_as_utc(self.first_seen),
            last_seen=_as_utc(self.last_seen),
            created_at=self.created_at,
            updated_at=self.updated_at,
            correlation_group_id=self.correlation_group_id,
            event_ids=self.event_ids or [],
            assigned_to=self.assigned_to,
            metadata=self.metadata_json or {},
        )
        
        # Convert evidence
        if self.evidence:
            for ev in self.evidence:
                evidence = IncidentEvidence(
                    evidence_type=ev.get("evidence_type", ""),
                    source=ev.get("source"),
                    event_count=ev.get("event_count", 0),
                    detectors=ev.get("detectors", []),
                    time_window_seconds=ev.get("time_window_seconds", 0),
                    reason=ev.get("reason", ""),
                    correlation_group_id=ev.get("correlation_group_id"),
                    metadata=ev.get("metadata", {}),
                )
                incident.evidence.append(evidence)

        # Load the stored timeline (it was never read back).
        for entry in sorted(self.timeline_entries or [], key=lambda t: _as_utc(t.timestamp) or _as_utc(self.created_at)):
            incident.timeline.append(entry.to_domain())

        return incident
    
    @classmethod
    def from_domain(cls, incident):
        """Create database model from domain."""
        return cls(
            id=incident.id,
            incident_id=incident.incident_id,
            status=incident.status.value,
            severity=incident.severity.value,
            priority=incident.priority.value,
            incident_type=incident.incident_type.value,
            title=incident.title,
            description=incident.description,
            source_ip=incident.source_ip,
            destination_ip=incident.destination_ip,
            first_seen=incident.first_seen,
            last_seen=incident.last_seen,
            created_at=incident.created_at,
            updated_at=incident.updated_at,
            correlation_group_id=incident.correlation_group_id,
            event_ids=incident.event_ids,
            evidence=[e.to_dict() for e in incident.evidence],
            assigned_to=incident.assigned_to,
            metadata_json=incident.metadata,
        )


class IncidentTimelineModel(BaseModel):
    """Database model for incident timeline entries."""
    
    __tablename__ = "incident_timeline"
    
    # Core fields
    incident_id = Column(String(36), ForeignKey("incidents.id"), nullable=False, index=True)
    entry_id = Column(String(36), nullable=False, unique=True, index=True)
    event_type = Column(String(50), nullable=False)
    timestamp = Column(DateTime(timezone=True), nullable=False)
    description = Column(Text, nullable=False)
    actor = Column(String(100), nullable=True)
    metadata_json = Column(JSON().with_variant(JSONB, "postgresql"), nullable=True)
    event_id = Column(String(36), nullable=True)
    
    # Relationships
    incident = relationship("IncidentModel", back_populates="timeline_entries")
    
    __table_args__ = (
        Index("ix_timeline_incident_timestamp", "incident_id", "timestamp"),
    )
    
    def to_domain(self):
        """Convert to domain model."""
        from backend.app.incidents.models import IncidentTimelineEntry
        from backend.app.incidents.enums import IncidentTimelineEventType
        
        return IncidentTimelineEntry(
            id=self.entry_id,
            incident_id=self.incident_id,
            event_type=IncidentTimelineEventType(self.event_type),
            timestamp=self.timestamp,
            description=self.description,
            actor=self.actor,
            metadata=self.metadata_json or {},
            event_id=self.event_id,
        )
    
    @classmethod
    def from_domain(cls, entry):
        """Create database model from domain."""
        return cls(
            id=f"{entry.incident_id}_{entry.id}",
            incident_id=entry.incident_id,
            entry_id=entry.id,
            event_type=getattr(entry.event_type, "value", entry.event_type),
            timestamp=entry.timestamp,
            description=entry.description,
            actor=entry.actor,
            metadata_json=entry.metadata,
            event_id=entry.event_id,
        )


def _as_utc(value):
    """Treat a naive datetime from the database as UTC."""
    from datetime import timezone
    if value is not None and getattr(value, "tzinfo", None) is None:
        return value.replace(tzinfo=timezone.utc)
    return value
