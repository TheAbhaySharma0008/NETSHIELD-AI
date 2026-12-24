"""Risk enums."""

from enum import Enum


class RiskLevel(str, Enum):
    """Risk level classification."""
    
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    
    @classmethod
    def from_score(cls, score: float, thresholds: dict) -> "RiskLevel":
        """Determine risk level from score."""
        if score >= thresholds.get("critical", 75):
            return cls.CRITICAL
        elif score >= thresholds.get("high", 50):
            return cls.HIGH
        elif score >= thresholds.get("medium", 25):
            return cls.MEDIUM
        else:
            return cls.LOW
    
    def get_score(self) -> float:
        """Get numeric score for risk level."""
        mapping = {
            RiskLevel.LOW: 12.5,
            RiskLevel.MEDIUM: 37.5,
            RiskLevel.HIGH: 62.5,
            RiskLevel.CRITICAL: 87.5,
        }
        return mapping.get(self, 0.0)


class ReasonCode(str, Enum):
    """Reason codes for risk assessment."""
    
    # Evidence-based reasons
    MULTIPLE_CORRELATED_EVENTS = "MULTIPLE_CORRELATED_EVENTS"
    MULTI_DETECTOR_ACTIVITY = "MULTI_DETECTOR_ACTIVITY"
    ATTACK_PROGRESSION = "ATTACK_PROGRESSION"
    HIGH_EVENT_FREQUENCY = "HIGH_EVENT_FREQUENCY"
    HIGH_SEVERITY_EVENT = "HIGH_SEVERITY_EVENT"
    HIGH_ML_CONFIDENCE = "HIGH_ML_CONFIDENCE"
    MULTIPLE_TARGETS = "MULTIPLE_TARGETS"
    PERSISTENT_ACTIVITY = "PERSISTENT_ACTIVITY"
    STRONG_CORRELATION = "STRONG_CORRELATION"
    REPEATED_SOURCE_ACTIVITY = "REPEATED_SOURCE_ACTIVITY"
    
    # Incident-based reasons
    INCIDENT_SEVERITY_CRITICAL = "INCIDENT_SEVERITY_CRITICAL"
    INCIDENT_SEVERITY_HIGH = "INCIDENT_SEVERITY_HIGH"
    INCIDENT_AGE = "INCIDENT_AGE"
    
    # Detection-based reasons
    MULTIPLE_EVENT_TYPES = "MULTIPLE_EVENT_TYPES"
    ML_DETECTION = "ML_DETECTION"
    RULE_DETECTION = "RULE_DETECTION"
    
    # Default
    UNKNOWN = "UNKNOWN"
    
    def get_explanation(self) -> str:
        """Get human-readable explanation for reason code."""
        explanations = {
            ReasonCode.MULTIPLE_CORRELATED_EVENTS: "Multiple security events are correlated together",
            ReasonCode.MULTI_DETECTOR_ACTIVITY: "Multiple independent detectors contributed evidence",
            ReasonCode.ATTACK_PROGRESSION: "Attack progression detected across multiple stages",
            ReasonCode.HIGH_EVENT_FREQUENCY: "High frequency of events from the same source",
            ReasonCode.HIGH_SEVERITY_EVENT: "High severity security event detected",
            ReasonCode.HIGH_ML_CONFIDENCE: "ML detection with high confidence",
            ReasonCode.MULTIPLE_TARGETS: "Multiple targets affected by the activity",
            ReasonCode.PERSISTENT_ACTIVITY: "Persistent malicious activity over time",
            ReasonCode.STRONG_CORRELATION: "Strong correlation between events",
            ReasonCode.REPEATED_SOURCE_ACTIVITY: "Repeated activity from the same source",
            ReasonCode.INCIDENT_SEVERITY_CRITICAL: "Critical severity incident",
            ReasonCode.INCIDENT_SEVERITY_HIGH: "High severity incident",
            ReasonCode.INCIDENT_AGE: "Incident has been open for extended period",
            ReasonCode.MULTIPLE_EVENT_TYPES: "Multiple event types detected",
            ReasonCode.ML_DETECTION: "ML-based detection contributed",
            ReasonCode.RULE_DETECTION: "Rule-based detection contributed",
            ReasonCode.UNKNOWN: "Unknown risk factor",
        }
        return explanations.get(self, "Risk factor detected")
