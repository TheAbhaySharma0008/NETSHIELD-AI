"""Incident enums."""

from enum import Enum


class IncidentStatus(str, Enum):
    """Status of an incident."""
    
    NEW = "NEW"
    OPEN = "OPEN"
    INVESTIGATING = "INVESTIGATING"
    CONTAINED = "CONTAINED"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    
    @classmethod
    def is_active(cls, status: "IncidentStatus") -> bool:
        """Check if status represents an active incident."""
        return status in [
            cls.NEW,
            cls.OPEN,
            cls.INVESTIGATING,
            cls.CONTAINED,
        ]
    
    @classmethod
    def is_terminal(cls, status: "IncidentStatus") -> bool:
        """Check if status represents a terminal state."""
        return status in [
            cls.RESOLVED,
            cls.CLOSED,
            cls.FALSE_POSITIVE,
        ]


class IncidentSeverity(str, Enum):
    """Severity of an incident."""
    
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    
    @classmethod
    def from_event_severity(cls, event_severity: str) -> "IncidentSeverity":
        """Convert event severity to incident severity."""
        mapping = {
            "LOW": cls.LOW,
            "MEDIUM": cls.MEDIUM,
            "HIGH": cls.HIGH,
            "CRITICAL": cls.CRITICAL,
        }
        return mapping.get(event_severity.upper(), cls.MEDIUM)


class IncidentPriority(str, Enum):
    """Priority of an incident (for analyst handling)."""
    
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    URGENT = "URGENT"
    
    @classmethod
    def from_severity(cls, severity: "IncidentSeverity") -> "IncidentPriority":
        """Map severity to priority."""
        mapping = {
            IncidentSeverity.LOW: cls.LOW,
            IncidentSeverity.MEDIUM: cls.MEDIUM,
            IncidentSeverity.HIGH: cls.HIGH,
            IncidentSeverity.CRITICAL: cls.URGENT,
        }
        return mapping.get(severity, cls.MEDIUM)


class IncidentType(str, Enum):
    """Type/category of incident."""
    
    PORT_SCAN_ACTIVITY = "PORT_SCAN_ACTIVITY"
    BRUTE_FORCE_ACTIVITY = "BRUTE_FORCE_ACTIVITY"
    MULTI_STAGE_ATTACK = "MULTI_STAGE_ATTACK"
    MULTI_DETECTOR_ACTIVITY = "MULTI_DETECTOR_ACTIVITY"
    ANOMALOUS_NETWORK_ACTIVITY = "ANOMALOUS_NETWORK_ACTIVITY"
    ML_DETECTED_THREAT = "ML_DETECTED_THREAT"
    DATA_EXFILTRATION = "DATA_EXFILTRATION"
    MALWARE_ACTIVITY = "MALWARE_ACTIVITY"
    UNAUTHORIZED_ACCESS = "UNAUTHORIZED_ACCESS"
    POLICY_VIOLATION = "POLICY_VIOLATION"
    UNKNOWN = "UNKNOWN"
    
    @classmethod
    def from_event_types(cls, event_types: list) -> "IncidentType":
        """Determine incident type from event types."""
        types = set(event_types)
        
        if "PORT_SCAN" in types:
            return cls.PORT_SCAN_ACTIVITY
        if "BRUTE_FORCE" in types or "AUTHENTICATION_FAILURE" in types:
            return cls.BRUTE_FORCE_ACTIVITY
        if "ML_DETECTION" in types or "ANOMALY" in types:
            return cls.ML_DETECTED_THREAT
        if "DATA_EXFILTRATION" in types:
            return cls.DATA_EXFILTRATION
        if "MALWARE" in types:
            return cls.MALWARE_ACTIVITY
        if "INTRUSION" in types:
            return cls.UNAUTHORIZED_ACCESS
        
        return cls.UNKNOWN


class IncidentTimelineEventType(str, Enum):
    """Types of timeline events."""
    
    INCIDENT_CREATED = "INCIDENT_CREATED"
    INCIDENT_UPDATED = "INCIDENT_UPDATED"
    EVENT_ATTACHED = "EVENT_ATTACHED"
    CORRELATION_DETECTED = "CORRELATION_DETECTED"
    STATUS_CHANGED = "STATUS_CHANGED"
    SEVERITY_CHANGED = "SEVERITY_CHANGED"
    PRIORITY_CHANGED = "PRIORITY_CHANGED"
    ASSIGNED = "ASSIGNED"
    NOTE_ADDED = "NOTE_ADDED"
    CONTAINED = "CONTAINED"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    REOPENED = "REOPENED"
