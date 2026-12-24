"""Detection configuration."""

from dataclasses import dataclass, field
from typing import Optional, Dict, Any


@dataclass
class DetectionConfig:
    """Configuration for detection framework."""
    
    # Global settings
    enabled: bool = True
    max_detectors: int = 50
    
    # Detector-specific defaults
    default_time_window_seconds: int = 30
    default_port_threshold: int = 3
    default_failed_attempt_threshold: int = 5
    
    # Performance limits
    max_sources_tracked: int = 10000
    max_observations_per_source: int = 1000
    max_observation_age_seconds: int = 3600
    
    # Per-detector overrides
    detector_overrides: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    
    def get_detector_config(self, detector_name: str) -> Dict[str, Any]:
        """
        Get configuration for a specific detector.
        
        Args:
            detector_name: Name of the detector
            
        Returns:
            Dict[str, Any]: Detector configuration
        """
        base_config = {
            "time_window_seconds": self.default_time_window_seconds,
            "port_threshold": self.default_port_threshold,
            "failed_attempt_threshold": self.default_failed_attempt_threshold,
            "max_sources_tracked": self.max_sources_tracked,
            "max_observations_per_source": self.max_observations_per_source,
            "max_observation_age_seconds": self.max_observation_age_seconds,
        }
        
        # Apply overrides
        if detector_name in self.detector_overrides:
            base_config.update(self.detector_overrides[detector_name])
        
        return base_config
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "enabled": self.enabled,
            "max_detectors": self.max_detectors,
            "default_time_window_seconds": self.default_time_window_seconds,
            "default_port_threshold": self.default_port_threshold,
            "default_failed_attempt_threshold": self.default_failed_attempt_threshold,
            "max_sources_tracked": self.max_sources_tracked,
            "max_observations_per_source": self.max_observations_per_source,
            "max_observation_age_seconds": self.max_observation_age_seconds,
        }
