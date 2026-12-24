"""SecurityEvent domain entity."""

from datetime import datetime, timezone
from typing import Optional, Dict, Any
from uuid import uuid4
from pydantic import BaseModel, Field, field_validator, ConfigDict

from backend.app.domain.events.enums import (
    EventType,
    Severity,
    DetectionMethod,
    Protocol,
    AttackCategory,
)
from backend.app.domain.events.value_objects import (
    IPAddress,
    Port,
    Confidence,
    EventEvidence,
    EventProvenance,
)


class SecurityEvent(BaseModel):
    """
    Canonical SecurityEvent domain entity.
    
    This is the central domain object for all security observations.
    All detectors must produce events in this format.
    """
    
    model_config = ConfigDict(extra="forbid")
    
    # Core identity
    event_id: str = Field(
        default_factory=lambda: str(uuid4()),
        description="Unique event identifier"
    )
    event_timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Time the event occurred"
    )
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Time the event was created"
    )
    
    # Network context
    event_type: EventType = Field(..., description="Type of security event")
    source_ip: Optional[IPAddress] = Field(None, description="Source IP address")
    destination_ip: Optional[IPAddress] = Field(None, description="Destination IP address")
    source_port: Optional[Port] = Field(None, description="Source port")
    destination_port: Optional[Port] = Field(None, description="Destination port")
    protocol: Optional[Protocol] = Field(None, description="Network protocol")
    
    # Detection information
    detector: str = Field(..., description="Detector that created the event")
    detection_method: DetectionMethod = Field(..., description="Detection method used")
    
    # Classification
    severity: Severity = Field(..., description="Event severity")
    confidence: Confidence = Field(..., description="Detection confidence (0.0-1.0)")
    attack_category: Optional[AttackCategory] = Field(
        None,
        description="MITRE ATT&CK inspired attack category"
    )
    attack_technique: Optional[str] = Field(
        None,
        description="MITRE ATT&CK technique ID"
    )
    
    # Descriptive information
    description: str = Field(..., description="Human-readable event description")
    
    # Structured data
    evidence: EventEvidence = Field(
        default_factory=EventEvidence,
        description="Structured evidence"
    )
    provenance: EventProvenance = Field(..., description="Event provenance")
    
    # Correlation support
    correlation_id: Optional[str] = Field(
        None,
        description="Correlation group identifier"
    )
    
    # Raw metadata (for debugging/audit, not for security decisions)
    raw_metadata: Optional[Dict[str, Any]] = Field(
        None,
        description="Raw detector metadata (for debugging)"
    )
    
    @field_validator("event_timestamp")
    @classmethod
    def validate_timestamp(cls, v: datetime) -> datetime:
        """Ensure timestamp is timezone-aware."""
        if v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        return v
    
    @field_validator("source_ip")
    @classmethod
    def validate_source_ip(cls, v: Optional[str]) -> Optional[str]:
        """Validate source IP format."""
        if v is not None:
            # Already validated by IPAddress type
            return v
        return v
    
    @field_validator("destination_ip")
    @classmethod
    def validate_destination_ip(cls, v: Optional[str]) -> Optional[str]:
        """Validate destination IP format."""
        if v is not None:
            # Already validated by IPAddress type
            return v
        return v
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for API responses."""
        return self.model_dump(mode="json")
    
    def __getitem__(self, key: str):
        val = getattr(self, key)
        if hasattr(val, "value"):
            return val.value
        return val
