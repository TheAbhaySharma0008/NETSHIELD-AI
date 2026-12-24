"""Base detector interface and detection result models."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List, TYPE_CHECKING
from enum import Enum

if TYPE_CHECKING:
    from backend.app.domain.events import SecurityEvent

from backend.app.domain.events.enums import (
    EventType,
    Severity,
    DetectionMethod,
    AttackCategory,
)


class DetectorType(str, Enum):
    """Classification of detector types."""
    
    RULE = "RULE"
    STATISTICAL = "STATISTICAL"
    BEHAVIORAL = "BEHAVIORAL"
    MACHINE_LEARNING = "MACHINE_LEARNING"
    HYBRID = "HYBRID"


@dataclass
class DetectionResult:
    """
    Result from a detector.
    
    This is the intermediate format before normalization to SecurityEvent.
    All fields are validated to ensure security boundaries.
    """
    
    # Core detection fields
    detected: bool
    detector_name: str
    detector_version: str
    event_type: EventType
    severity: Severity
    confidence: float
    description: str
    
    # Reason codes for explainability
    reason_codes: List[str] = field(default_factory=list)
    
    # Network context
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None
    
    # Classification
    attack_category: Optional[AttackCategory] = None
    attack_technique: Optional[str] = None
    
    # Evidence
    evidence: Dict[str, Any] = field(default_factory=dict)
    
    # Timestamp
    detection_time: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    # Correlation
    correlation_id: Optional[str] = None
    
    def __post_init__(self):
        """Validate result fields."""
        if self.detected:
            if not (0.0 <= self.confidence <= 1.0):
                raise ValueError(
                    f"Confidence must be between 0.0 and 1.0, got {self.confidence}"
                )
            if self.source_ip:
                from backend.app.core.security import validate_ip
                if not validate_ip(self.source_ip):
                    raise ValueError(f"Invalid source IP: {self.source_ip}")
            if self.destination_ip:
                from backend.app.core.security import validate_ip
                if not validate_ip(self.destination_ip):
                    raise ValueError(f"Invalid destination IP: {self.destination_ip}")
            if self.source_port is not None:
                from backend.app.core.security import validate_port
                if not validate_port(self.source_port):
                    raise ValueError(f"Invalid source port: {self.source_port}")
            if self.destination_port is not None:
                from backend.app.core.security import validate_port
                if not validate_port(self.destination_port):
                    raise ValueError(f"Invalid destination port: {self.destination_port}")
            if not self.description:
                raise ValueError("Description is required for detections")
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "detected": self.detected,
            "detector_name": self.detector_name,
            "detector_version": self.detector_version,
            "event_type": self.event_type.value,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "description": self.description,
            "reason_codes": self.reason_codes,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "protocol": self.protocol,
            "attack_category": self.attack_category.value if self.attack_category else None,
            "attack_technique": self.attack_technique,
            "evidence": self.evidence,
            "detection_time": self.detection_time.isoformat(),
            "correlation_id": self.correlation_id,
        }


class BaseDetector(ABC):
    """
    Abstract base class for all detectors.
    
    Detectors analyze network observations and produce DetectionResults.
    All detectors must implement detect() and provide metadata.
    """
    
    def __init__(
        self,
        name: str,
        version: str = "1.0",
        enabled: bool = True,
        detector_type: DetectorType = DetectorType.RULE,
        description: str = "",
    ):
        """
        Initialize detector.
        
        Args:
            name: Unique detector name
            version: Detector version
            enabled: Whether detector is active
            detector_type: Type of detector
            description: Human-readable description
        """
        self.name = name
        self.version = version
        self.enabled = enabled
        self.detector_type = detector_type
        self.description = description
        self._detection_method = DetectionMethod.RULE
    
    @abstractmethod
    def detect(self, observation: Any) -> List[DetectionResult]:
        """
        Run detection on an observation.
        
        Args:
            observation: NetworkObservation or other input
            
        Returns:
            List[DetectionResult]: Detected events (empty if none)
        """
        pass
    
    @abstractmethod
    def get_config_schema(self) -> Dict[str, Any]:
        """
        Get configuration schema for this detector.
        
        Returns:
            Dict[str, Any]: JSON schema for detector configuration
        """
        pass
    
    @abstractmethod
    def get_metadata(self) -> Dict[str, Any]:
        """
        Get detector metadata.
        
        Returns:
            Dict[str, Any]: Detector metadata
        """
        return {
            "name": self.name,
            "version": self.version,
            "enabled": self.enabled,
            "type": self.detector_type.value,
            "description": self.description,
        }
    
    def to_event(self, result: DetectionResult) -> Optional["SecurityEvent"]:
        """
        Convert detection result to SecurityEvent.
        
        Only converts if detection is True.
        """
        from backend.app.domain.events import EventNormalizer
        
        if not result.detected:
            return None
        
        # Prepare detector output for normalizer
        detector_output = {
            "event_type": result.event_type.value,
            "severity": result.severity.value,
            "confidence": result.confidence,
            "description": result.description,
            "source_ip": result.source_ip,
            "destination_ip": result.destination_ip,
            "source_port": result.source_port,
            "destination_port": result.destination_port,
            "protocol": result.protocol,
            "attack_category": result.attack_category.value if result.attack_category else None,
            "attack_technique": result.attack_technique,
            "evidence": result.evidence,
            "correlation_id": result.correlation_id,
            "rule_id": f"{self.name}_{self.version}",
            "rule_version": self.version,
            "detector_version": self.version,
            "detection_method": "RULE",
            "event_timestamp": result.detection_time,
        }
        
        # Normalize to SecurityEvent
        event = EventNormalizer.normalize(
            detector_name=self.name,
            detection_method=self._detection_method,
            detector_output=detector_output,
        )
        
        return event
    
    def __repr__(self) -> str:
        """String representation."""
        return f"<{self.__class__.__name__}(name={self.name}, version={self.version}, enabled={self.enabled})>"
