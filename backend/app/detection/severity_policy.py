"""Severity policy for detection results."""

from typing import Dict, Any
from enum import Enum

from backend.app.domain.events.enums import Severity


class SeverityPolicy:
    """
    Deterministic severity policy.
    
    Maps detection characteristics to severity levels.
    Ensures consistent, explainable severity assignment.
    """
    
    # Default policies by event type
    DEFAULT_POLICIES = {
        "PORT_SCAN": {
            "thresholds": {
                "high": 10,   # >= 10 unique ports -> HIGH
                "medium": 5,  # >= 5 unique ports -> MEDIUM
            },
            "default": Severity.LOW,
        },
        "BRUTE_FORCE": {
            "thresholds": {
                "critical": 20,  # >= 20 attempts -> CRITICAL
                "high": 10,      # >= 10 attempts -> HIGH
                "medium": 5,     # >= 5 attempts -> MEDIUM
            },
            "default": Severity.LOW,
        },
        "ANOMALY": {
            "thresholds": {
                "high": 0.9,    # confidence >= 0.9 -> HIGH
                "medium": 0.7,  # confidence >= 0.7 -> MEDIUM
            },
            "default": Severity.LOW,
        },
        "DEFAULT": {
            "thresholds": {
                "high": 0.9,
                "medium": 0.7,
            },
            "default": Severity.LOW,
        },
    }
    
    @classmethod
    def determine_severity(
        cls,
        event_type: str,
        confidence: float,
        evidence: Dict[str, Any],
    ) -> Severity:
        """
        Determine severity for a detection.
        
        Args:
            event_type: Type of event detected
            confidence: Detection confidence (0.0-1.0)
            evidence: Detection evidence
            
        Returns:
            Severity: Determined severity level
        """
        # Get policy for event type
        policy = cls.DEFAULT_POLICIES.get(event_type, cls.DEFAULT_POLICIES["DEFAULT"])
        thresholds = policy.get("thresholds", {})
        
        # Check thresholds based on event type
        if event_type == "PORT_SCAN":
            unique_ports = evidence.get("unique_ports", 0)
            if unique_ports >= thresholds.get("high", 10):
                return Severity.HIGH
            elif unique_ports >= thresholds.get("medium", 5):
                return Severity.MEDIUM
        
        elif event_type == "BRUTE_FORCE":
            attempts = evidence.get("attempt_count", 0)
            if attempts >= thresholds.get("critical", 20):
                return Severity.CRITICAL
            elif attempts >= thresholds.get("high", 10):
                return Severity.HIGH
            elif attempts >= thresholds.get("medium", 5):
                return Severity.MEDIUM
        
        elif event_type == "ANOMALY":
            if confidence >= thresholds.get("high", 0.9):
                return Severity.HIGH
            elif confidence >= thresholds.get("medium", 0.7):
                return Severity.MEDIUM
        
        # Default severity based on confidence
        if confidence >= 0.9:
            return Severity.HIGH
        elif confidence >= 0.7:
            return Severity.MEDIUM
        
        return policy.get("default", Severity.LOW)
    
    @classmethod
    def calculate_confidence(
        cls,
        event_type: str,
        evidence: Dict[str, Any],
        max_value: float = 1.0,
    ) -> float:
        """
        Calculate confidence for a detection.
        
        Args:
            event_type: Type of event detected
            evidence: Detection evidence
            max_value: Maximum confidence value (default 1.0)
            
        Returns:
            float: Confidence value (0.0-1.0)
        """
        if event_type == "PORT_SCAN":
            unique_ports = evidence.get("unique_ports", 0)
            # Confidence based on port count, capped at 1.0
            return min(1.0, unique_ports / 20.0)
        
        elif event_type == "BRUTE_FORCE":
            attempts = evidence.get("attempt_count", 0)
            return min(1.0, attempts / 30.0)
        
        # Default confidence
        return 0.5
