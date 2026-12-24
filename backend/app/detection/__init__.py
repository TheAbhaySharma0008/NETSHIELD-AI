"""Detection framework for NetShield AI."""

from backend.app.detection.base import BaseDetector, DetectionResult
from backend.app.detection.models import NetworkObservation, Protocol
from backend.app.detection.registry import DetectorRegistry
from backend.app.detection.engine import DetectionEngine
from backend.app.detection.config import DetectionConfig
from backend.app.detection.exceptions import (
    DetectionError,
    DetectorNotFoundError,
    DetectorRegistrationError,
    DetectorExecutionError,
    DetectorStateError,
)
from backend.app.detection.severity_policy import SeverityPolicy

__all__ = [
    "BaseDetector",
    "DetectionResult",
    "NetworkObservation",
    "Protocol",
    "DetectorRegistry",
    "DetectionEngine",
    "DetectionConfig",
    "DetectionError",
    "DetectorNotFoundError",
    "DetectorRegistrationError",
    "DetectorExecutionError",
    "DetectorStateError",
    "SeverityPolicy",
]
