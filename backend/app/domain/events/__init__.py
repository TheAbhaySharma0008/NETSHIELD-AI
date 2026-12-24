"""Security Event domain module."""

from backend.app.domain.events.enums import (
    EventType,
    Severity,
    DetectionMethod,
    Protocol,
    AttackCategory,
)
from backend.app.domain.events.value_objects import (
    EventEvidence,
    EventProvenance,
    IPAddress,
    Port,
    Confidence,
)
from backend.app.domain.events.entities import SecurityEvent
from backend.app.domain.events.normalizer import EventNormalizer

__all__ = [
    "EventType",
    "Severity",
    "DetectionMethod",
    "Protocol",
    "AttackCategory",
    "EventEvidence",
    "EventProvenance",
    "IPAddress",
    "Port",
    "Confidence",
    "SecurityEvent",
    "EventNormalizer",
]
