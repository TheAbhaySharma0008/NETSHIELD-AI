"""Realtime event types and models."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional, Dict, Any
from enum import Enum
from uuid import uuid4


class RealtimeEventType(str, Enum):
    """Types of realtime events."""
    
    SECURITY_EVENT_CREATED = "SECURITY_EVENT_CREATED"
    INCIDENT_CREATED = "INCIDENT_CREATED"
    INCIDENT_UPDATED = "INCIDENT_UPDATED"
    INCIDENT_STATUS_CHANGED = "INCIDENT_STATUS_CHANGED"
    RISK_ASSESSMENT_CREATED = "RISK_ASSESSMENT_CREATED"
    ALERT_CREATED = "ALERT_CREATED"
    ML_DETECTION = "ML_DETECTION"
    SYSTEM_STATUS = "SYSTEM_STATUS"
    HEARTBEAT = "HEARTBEAT"


@dataclass
class RealtimeEvent:
    """Base realtime event."""
    
    event_type: RealtimeEventType
    event_id: str = field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    data: Dict[str, Any] = field(default_factory=dict)
    
    def to_sse(self) -> tuple:
        """Convert to SSE format."""
        import json
        return (
            self.event_type.value,
            self.event_id,
            json.dumps({
                "event_type": self.event_type.value,
                "event_id": self.event_id,
                "timestamp": self.timestamp.isoformat(),
                "data": self.data,
            })
        )


@dataclass
class SecurityEventCreatedEvent(RealtimeEvent):
    """Event published when a security event is created."""
    
    def __init__(self, event_data: Dict[str, Any]):
        super().__init__(
            event_type=RealtimeEventType.SECURITY_EVENT_CREATED,
            data=event_data,
        )


@dataclass
class IncidentCreatedEvent(RealtimeEvent):
    """Event published when an incident is created."""
    
    def __init__(self, incident_data: Dict[str, Any]):
        super().__init__(
            event_type=RealtimeEventType.INCIDENT_CREATED,
            data=incident_data,
        )


@dataclass
class IncidentUpdatedEvent(RealtimeEvent):
    """Event published when an incident is updated."""
    
    def __init__(self, incident_data: Dict[str, Any]):
        super().__init__(
            event_type=RealtimeEventType.INCIDENT_UPDATED,
            data=incident_data,
        )


@dataclass
class IncidentStatusChangedEvent(RealtimeEvent):
    """Event published when an incident status changes."""
    
    def __init__(self, incident_id: str, old_status: str, new_status: str, data: Dict[str, Any]):
        super().__init__(
            event_type=RealtimeEventType.INCIDENT_STATUS_CHANGED,
            data={
                "incident_id": incident_id,
                "old_status": old_status,
                "new_status": new_status,
                **data,
            },
        )


@dataclass
class RiskAssessmentCreatedEvent(RealtimeEvent):
    """Event published when a risk assessment is created."""
    
    def __init__(self, assessment_data: Dict[str, Any]):
        super().__init__(
            event_type=RealtimeEventType.RISK_ASSESSMENT_CREATED,
            data=assessment_data,
        )


@dataclass
class AlertCreatedEvent(RealtimeEvent):
    """Event published when an alert is created."""
    
    def __init__(self, alert_data: Dict[str, Any]):
        super().__init__(
            event_type=RealtimeEventType.ALERT_CREATED,
            data=alert_data,
        )


@dataclass
class MLDetectionEvent(RealtimeEvent):
    """Event published when ML detects something."""
    
    def __init__(self, detection_data: Dict[str, Any]):
        super().__init__(
            event_type=RealtimeEventType.ML_DETECTION,
            data=detection_data,
        )


@dataclass
class SystemStatusEvent(RealtimeEvent):
    """Event published for system status updates."""
    
    def __init__(self, status_data: Dict[str, Any]):
        super().__init__(
            event_type=RealtimeEventType.SYSTEM_STATUS,
            data=status_data,
        )


@dataclass
class HeartbeatEvent(RealtimeEvent):
    """Heartbeat event for SSE connections."""
    
    def __init__(self):
        super().__init__(
            event_type=RealtimeEventType.HEARTBEAT,
            data={"timestamp": datetime.now(timezone.utc).isoformat()},
        )
