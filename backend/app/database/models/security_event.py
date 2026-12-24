"""SecurityEvent database model."""

from datetime import datetime
from typing import Optional, Dict, Any
from sqlalchemy import (
    Column,
    String,
    DateTime,
    Integer,
    Float,
    Index,
    JSON,
    Text,
)
from sqlalchemy.dialects.postgresql import JSONB

from backend.app.database.models.base import BaseModel, Base
from backend.app.config import get_settings


class SecurityEventModel(BaseModel):
    """SQLAlchemy model for SecurityEvent persistence."""
    
    __tablename__ = "security_events"
    
    # Core identity
    event_id = Column(String(36), nullable=False, unique=True, index=True)
    event_timestamp = Column(DateTime(timezone=True), nullable=False, index=True)
    
    # Network context
    event_type = Column(String(50), nullable=False, index=True)
    source_ip = Column(String(45), nullable=True, index=True)  # IPv6 max length
    destination_ip = Column(String(45), nullable=True, index=True)
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)
    protocol = Column(String(20), nullable=True)
    
    # Detection information
    detector = Column(String(100), nullable=False, index=True)
    detection_method = Column(String(50), nullable=False, index=True)
    
    # Classification
    severity = Column(String(20), nullable=False, index=True)
    confidence = Column(Float, nullable=False)
    attack_category = Column(String(50), nullable=True, index=True)
    attack_technique = Column(String(50), nullable=True)
    
    # Descriptive information
    description = Column(Text, nullable=False)
    
    # Structured data
    evidence = Column(JSON().with_variant(JSONB, "postgresql"), nullable=True)
    provenance = Column(JSON().with_variant(JSONB, "postgresql"), nullable=False)
    
    # Correlation support
    correlation_id = Column(String(36), nullable=True, index=True)
    
    # Raw metadata (for debugging)
    raw_metadata = Column(JSON().with_variant(JSONB, "postgresql"), nullable=True)
    
    # Indexes for efficient querying
    __table_args__ = (
        # Composite indexes for common query patterns
        Index("ix_security_events_source_ip_timestamp", "source_ip", "event_timestamp"),
        Index("ix_security_events_dest_ip_timestamp", "destination_ip", "event_timestamp"),
        Index("ix_security_events_type_severity", "event_type", "severity"),
        Index("ix_security_events_detector_method", "detector", "detection_method"),
    )
    
    def to_domain(self):
        """Convert database model to domain entity."""
        from backend.app.domain.events import SecurityEvent
        from backend.app.domain.events.enums import (
            EventType, Severity, DetectionMethod, Protocol, AttackCategory
        )
        from backend.app.domain.events.value_objects import (
            IPAddress, Port, Confidence, EventEvidence, EventProvenance
        )
        
        # Convert evidence
        evidence_data = self.evidence or {}
        evidence = EventEvidence(**evidence_data)
        
        # Convert provenance
        provenance_data = self.provenance or {}
        provenance = EventProvenance(**provenance_data)
        
        # Build domain event
        event = SecurityEvent(
            event_id=self.event_id,
            event_timestamp=self.event_timestamp,
            created_at=self.created_at,
            event_type=EventType(self.event_type),
            source_ip=IPAddress(self.source_ip) if self.source_ip else None,
            destination_ip=IPAddress(self.destination_ip) if self.destination_ip else None,
            source_port=Port(self.source_port) if self.source_port is not None else None,
            destination_port=Port(self.destination_port) if self.destination_port is not None else None,
            protocol=Protocol(self.protocol) if self.protocol else None,
            detector=self.detector,
            detection_method=DetectionMethod(self.detection_method),
            severity=Severity(self.severity),
            confidence=Confidence(self.confidence),
            attack_category=AttackCategory(self.attack_category) if self.attack_category else None,
            attack_technique=self.attack_technique,
            description=self.description,
            evidence=evidence,
            provenance=provenance,
            correlation_id=self.correlation_id,
            raw_metadata=self.raw_metadata,
        )
        return event
    
    @classmethod
    def from_domain(cls, domain_event: "SecurityEvent"):
        """Create database model from domain entity."""
        return cls(
            id=domain_event.event_id,
            event_id=domain_event.event_id,
            event_timestamp=domain_event.event_timestamp,
            event_type=domain_event.event_type.value,
            source_ip=str(domain_event.source_ip) if domain_event.source_ip else None,
            destination_ip=str(domain_event.destination_ip) if domain_event.destination_ip else None,
            source_port=int(domain_event.source_port) if domain_event.source_port is not None else None,
            destination_port=int(domain_event.destination_port) if domain_event.destination_port is not None else None,
            protocol=domain_event.protocol.value if domain_event.protocol else None,
            detector=domain_event.detector,
            detection_method=domain_event.detection_method.value,
            severity=domain_event.severity.value,
            confidence=float(domain_event.confidence),
            attack_category=domain_event.attack_category.value if domain_event.attack_category else None,
            attack_technique=domain_event.attack_technique,
            description=domain_event.description,
            evidence=domain_event.evidence.model_dump() if domain_event.evidence else None,
            provenance=domain_event.provenance.model_dump(),
            correlation_id=domain_event.correlation_id,
            raw_metadata=domain_event.raw_metadata,
        )
