"""Incident configuration."""

from dataclasses import dataclass, field
from typing import Optional, Dict, Any


@dataclass
class IncidentConfig:
    """Configuration for incident engine."""
    
    # Global settings
    enabled: bool = True
    
    # Incident creation thresholds
    min_events_for_incident: int = 3
    min_correlation_score: float = 0.5
    min_detectors: int = 2
    
    # Feature flags
    require_high_severity: bool = False
    require_progression: bool = False
    require_multiple_detectors: bool = False
    
    # Deduplication
    deduplication_window_seconds: int = 3600
    
    # Limits
    max_incidents_per_source: int = 100
    max_events_per_incident: int = 1000
    
    @classmethod
    def from_env(cls) -> "IncidentConfig":
        """Create config from environment variables."""
        import os
        
        return cls(
            enabled=os.getenv("INCIDENT_ENABLED", "true").lower() == "true",
            min_events_for_incident=int(os.getenv("INCIDENT_MIN_EVENTS", "3")),
            min_correlation_score=float(os.getenv("INCIDENT_MIN_SCORE", "0.5")),
            min_detectors=int(os.getenv("INCIDENT_MIN_DETECTORS", "2")),
            require_high_severity=os.getenv("INCIDENT_REQUIRE_HIGH_SEVERITY", "false").lower() == "true",
            require_progression=os.getenv("INCIDENT_REQUIRE_PROGRESSION", "false").lower() == "true",
            require_multiple_detectors=os.getenv("INCIDENT_REQUIRE_MULTIPLE_DETECTORS", "false").lower() == "true",
            deduplication_window_seconds=int(os.getenv("INCIDENT_DEDUP_WINDOW", "3600")),
            max_incidents_per_source=int(os.getenv("INCIDENT_MAX_PER_SOURCE", "100")),
            max_events_per_incident=int(os.getenv("INCIDENT_MAX_EVENTS", "1000")),
        )
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "enabled": self.enabled,
            "min_events_for_incident": self.min_events_for_incident,
            "min_correlation_score": self.min_correlation_score,
            "min_detectors": self.min_detectors,
            "require_high_severity": self.require_high_severity,
            "require_progression": self.require_progression,
            "require_multiple_detectors": self.require_multiple_detectors,
            "deduplication_window_seconds": self.deduplication_window_seconds,
            "max_incidents_per_source": self.max_incidents_per_source,
            "max_events_per_incident": self.max_events_per_incident,
        }
