"""Value objects for SecurityEvent."""

import ipaddress
from datetime import datetime
from typing import Optional, Dict, Any, Union
from pydantic import BaseModel, Field, field_validator, ConfigDict

from backend.app.core.security import validate_ip, validate_port


class IPAddress(str):
    """Value object for IP address validation."""
    
    @classmethod
    def __get_validators__(cls):
        yield cls.validate
    
    @classmethod
    def validate(cls, v: Union[str, bytes], *args, **kwargs) -> str:
        """Validate and normalize IP address."""
        if not validate_ip(v):
            raise ValueError(f"Invalid IP address: {v}")
        return str(ipaddress.ip_address(v))
    


class Port(int):
    """Value object for port validation."""
    
    @classmethod
    def __get_validators__(cls):
        yield cls.validate
    
    @classmethod
    def validate(cls, v: int, *args, **kwargs) -> int:
        """Validate port number."""
        if not validate_port(v):
            raise ValueError(f"Invalid port: {v}")
        return v
    


class Confidence(float):
    """Value object for confidence score validation."""
    
    @classmethod
    def __get_validators__(cls):
        yield cls.validate
    
    @classmethod
    def validate(cls, v: float, *args, **kwargs) -> float:
        """Validate confidence is between 0.0 and 1.0."""
        if not (0.0 <= v <= 1.0):
            raise ValueError(f"Confidence must be between 0.0 and 1.0, got {v}")
        return v
    


class EventEvidence(BaseModel):
    """Structured evidence for a security event."""
    
    model_config = ConfigDict(extra="allow")
    
    # Common evidence fields
    packet_count: Optional[int] = Field(None, description="Number of packets observed")
    connection_count: Optional[int] = Field(None, description="Number of connections")
    frequency: Optional[float] = Field(None, description="Event frequency per second")
    unique_ports: Optional[int] = Field(None, description="Number of unique ports targeted")
    unique_ips: Optional[int] = Field(None, description="Number of unique IPs")
    
    # ML-specific evidence
    feature_vector: Optional[Dict[str, float]] = Field(
        None, 
        description="ML feature vector snapshot"
    )
    model_prediction: Optional[Dict[str, Any]] = Field(
        None,
        description="Model prediction results"
    )
    
    # Rule-specific evidence
    rule_matches: Optional[list[str]] = Field(
        None,
        description="List of rule IDs that matched"
    )
    
    # Behavioral evidence
    behavioral_indicators: Optional[list[str]] = Field(
        None,
        description="Behavioral indicators observed"
    )
    
    # Additional evidence can be added via extra fields


class EventProvenance(BaseModel):
    """Provenance information for a security event."""
    
    model_config = ConfigDict(extra="forbid")
    
    sensor_id: Optional[str] = Field(None, description="Sensor/source identifier")
    detector: str = Field(..., description="Detector that created the event")
    detection_method: str = Field(..., description="Method used for detection")
    model_name: Optional[str] = Field(None, description="ML model name if applicable")
    model_version: Optional[str] = Field(None, description="ML model version")
    rule_id: Optional[str] = Field(None, description="Rule ID if rule-based")
    rule_version: Optional[str] = Field(None, description="Rule version")
    detector_version: Optional[str] = Field(None, description="Detector version")
    
    @field_validator("detection_method")
    @classmethod
    def validate_detection_method(cls, v: str) -> str:
        """Validate detection method."""
        from backend.app.domain.events.enums import DetectionMethod
        try:
            DetectionMethod(v)
            return v
        except ValueError:
            raise ValueError(f"Invalid detection method: {v}")
