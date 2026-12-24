"""Correlation configuration."""

from dataclasses import dataclass, field
from typing import Optional, Dict, Any


@dataclass
class CorrelationConfig:
    """Correlation configuration."""
    
    # Global settings
    enabled: bool = True
    
    # Time windows (seconds)
    correlation_window_seconds: int = 300
    temporal_window_seconds: int = 60
    frequency_window_seconds: int = 300
    progression_window_seconds: int = 600
    max_lookback_seconds: int = 3600
    
    # Thresholds
    min_events: int = 2
    frequency_threshold: int = 5
    min_detectors: int = 2
    
    # Limits
    max_candidates: int = 1000
    max_open_groups: int = 100
    max_relationships_per_group: int = 50
    
    # Feature flags
    enable_same_source: bool = True
    enable_same_destination: bool = True
    enable_temporal: bool = True
    enable_frequency: bool = True
    enable_attack_progression: bool = True
    enable_multi_detector: bool = True
    enable_historical: bool = True
    
    @classmethod
    def from_env(cls) -> "CorrelationConfig":
        """Create config from environment variables."""
        import os
        
        return cls(
            enabled=os.getenv("CORRELATION_ENABLED", "true").lower() == "true",
            correlation_window_seconds=int(os.getenv("CORRELATION_WINDOW", "300")),
            temporal_window_seconds=int(os.getenv("TEMPORAL_WINDOW", "60")),
            frequency_window_seconds=int(os.getenv("FREQUENCY_WINDOW", "300")),
            progression_window_seconds=int(os.getenv("PROGRESSION_WINDOW", "600")),
            max_lookback_seconds=int(os.getenv("MAX_LOOKBACK", "3600")),
            min_events=int(os.getenv("MIN_EVENTS", "2")),
            frequency_threshold=int(os.getenv("FREQUENCY_THRESHOLD", "5")),
            min_detectors=int(os.getenv("MIN_DETECTORS", "2")),
            max_candidates=int(os.getenv("MAX_CANDIDATES", "1000")),
            max_open_groups=int(os.getenv("MAX_OPEN_GROUPS", "100")),
            enable_same_source=os.getenv("ENABLE_SAME_SOURCE", "true").lower() == "true",
            enable_same_destination=os.getenv("ENABLE_SAME_DESTINATION", "true").lower() == "true",
            enable_temporal=os.getenv("ENABLE_TEMPORAL", "true").lower() == "true",
            enable_frequency=os.getenv("ENABLE_FREQUENCY", "true").lower() == "true",
            enable_attack_progression=os.getenv("ENABLE_ATTACK_PROGRESSION", "true").lower() == "true",
            enable_multi_detector=os.getenv("ENABLE_MULTI_DETECTOR", "true").lower() == "true",
        )
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "enabled": self.enabled,
            "correlation_window_seconds": self.correlation_window_seconds,
            "temporal_window_seconds": self.temporal_window_seconds,
            "frequency_window_seconds": self.frequency_window_seconds,
            "progression_window_seconds": self.progression_window_seconds,
            "max_lookback_seconds": self.max_lookback_seconds,
            "min_events": self.min_events,
            "frequency_threshold": self.frequency_threshold,
            "min_detectors": self.min_detectors,
            "max_candidates": self.max_candidates,
            "max_open_groups": self.max_open_groups,
            "enable_same_source": self.enable_same_source,
            "enable_same_destination": self.enable_same_destination,
            "enable_temporal": self.enable_temporal,
            "enable_frequency": self.enable_frequency,
            "enable_attack_progression": self.enable_attack_progression,
            "enable_multi_detector": self.enable_multi_detector,
        }
