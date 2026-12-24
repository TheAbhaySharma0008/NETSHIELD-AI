"""Security event API schemas."""

from datetime import datetime
from typing import Optional, Dict, Any, List
from pydantic import BaseModel, Field, field_validator, ConfigDict

from backend.app.domain.events.enums import (
    EventType,
    Severity,
    DetectionMethod,
    Protocol,
    AttackCategory,
)
from backend.app.domain.events.value_objects import Confidence


class EventEvidenceSchema(BaseModel):
    """Schema for event evidence."""
    
    model_config = ConfigDict(extra="allow")
    
    packet_count: Optional[int] = None
    connection_count: Optional[int] = None
    frequency: Optional[float] = None
    unique_ports: Optional[int] = None
    unique_ips: Optional[int] = None
    feature_vector: Optional[Dict[str, float]] = None
    model_prediction: Optional[Dict[str, Any]] = None
    rule_matches: Optional[List[str]] = None
    behavioral_indicators: Optional[List[str]] = None


class EventProvenanceSchema(BaseModel):
    """Schema for event provenance."""
    
    model_config = ConfigDict(extra="forbid")
    
    sensor_id: Optional[str] = None
    detector: str
    detection_method: str
    model_name: Optional[str] = None
    model_version: Optional[str] = None
    rule_id: Optional[str] = None
    rule_version: Optional[str] = None
    detector_version: Optional[str] = None


class EventCreateRequest(BaseModel):
    """Request schema for creating a security event."""
    
    model_config = ConfigDict(extra="allow")
    
    # Required fields
    event_type: EventType = Field(..., description="Type of security event")
    detector_name: str = Field(..., description="Detector that created the event")
    detection_method: DetectionMethod = Field(..., description="Detection method used")
    severity: Severity = Field(..., description="Event severity")
    confidence: float = Field(..., description="Detection confidence (0.0-1.0)")
    
    # Optional network context
    source_ip: Optional[str] = Field(None, description="Source IP address")
    destination_ip: Optional[str] = Field(None, description="Destination IP address")
    source_port: Optional[int] = Field(None, description="Source port", ge=0, le=65535)
    destination_port: Optional[int] = Field(None, description="Destination port", ge=0, le=65535)
    protocol: Optional[Protocol] = Field(None, description="Network protocol")
    
    # Optional classification
    attack_category: Optional[AttackCategory] = Field(None, description="Attack category")
    attack_technique: Optional[str] = Field(None, description="Attack technique ID")
    
    # Optional descriptive
    description: Optional[str] = Field(None, description="Event description")
    
    # Optional structured data
    evidence: Optional[EventEvidenceSchema] = Field(None, description="Structured evidence")
    correlation_id: Optional[str] = Field(None, description="Correlation identifier")
    raw_metadata: Optional[Dict[str, Any]] = Field(None, description="Raw metadata")
    
    # Optional provenance overrides
    sensor_id: Optional[str] = Field(None, description="Sensor identifier")
    model_name: Optional[str] = Field(None, description="ML model name")
    model_version: Optional[str] = Field(None, description="ML model version")
    rule_id: Optional[str] = Field(None, description="Rule ID")
    rule_version: Optional[str] = Field(None, description="Rule version")
    detector_version: Optional[str] = Field(None, description="Detector version")
    
    @field_validator("confidence")
    @classmethod
    def validate_confidence(cls, v: float) -> float:
        """Validate confidence range."""
        if not (0.0 <= v <= 1.0):
            raise ValueError(f"Confidence must be between 0.0 and 1.0, got {v}")
        return v


class EventResponse(BaseModel):
    """Response schema for a security event."""
    
    model_config = ConfigDict(extra="forbid")
    
    event_id: str
    event_timestamp: datetime
    created_at: datetime
    event_type: str
    source_ip: Optional[str]
    destination_ip: Optional[str]
    source_port: Optional[int]
    destination_port: Optional[int]
    protocol: Optional[str]
    detector: str
    detection_method: str
    severity: str
    confidence: float
    attack_category: Optional[str]
    attack_technique: Optional[str]
    description: str
    evidence: Optional[Dict[str, Any]]
    provenance: Dict[str, Any]
    correlation_id: Optional[str]
    raw_metadata: Optional[Dict[str, Any]]
    
    @classmethod
    def from_domain(cls, event):
        """Convert domain event to API response."""
        return cls(
            event_id=event.event_id,
            event_timestamp=event.event_timestamp,
            created_at=event.created_at,
            event_type=event.event_type.value,
            source_ip=str(event.source_ip) if event.source_ip else None,
            destination_ip=str(event.destination_ip) if event.destination_ip else None,
            source_port=event.source_port,
            destination_port=event.destination_port,
            protocol=event.protocol.value if event.protocol else None,
            detector=event.detector,
            detection_method=event.detection_method.value,
            severity=event.severity.value,
            confidence=event.confidence,
            attack_category=event.attack_category.value if event.attack_category else None,
            attack_technique=event.attack_technique,
            description=event.description,
            evidence=event.evidence.model_dump() if event.evidence else None,
            provenance=event.provenance.model_dump() if event.provenance else None,
            correlation_id=event.correlation_id,
            raw_metadata=event.raw_metadata,
        )


class EventListResponse(BaseModel):
    """Response schema for a list of events."""
    
    items: List[EventResponse]
    total: int
    limit: int
    offset: int


class EventQueryParams(BaseModel):
    """Query parameters for event listing."""
    
    limit: int = Field(100, ge=1, le=1000)
    offset: int = Field(0, ge=0)
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    event_type: Optional[str] = None
    severity: Optional[str] = None
    detector: Optional[str] = None
    detection_method: Optional[str] = None
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    correlation_id: Optional[str] = None
