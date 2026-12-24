"""Risk configuration."""

from dataclasses import dataclass, field
from typing import Optional, Dict, Any, List


@dataclass
class RiskConfig:
    """Configuration for risk engine."""
    
    # Global settings
    enabled: bool = True
    rule_version: str = "1.0"
    max_score: float = 100.0
    
    # Risk thresholds
    critical_threshold: float = 75.0
    high_threshold: float = 50.0
    medium_threshold: float = 25.0
    low_threshold: float = 0.0
    
    # Factor weights (sum should be 100)
    weight_event_count: float = 15.0
    weight_severity: float = 20.0
    weight_detector_count: float = 10.0
    weight_correlation: float = 15.0
    weight_attack_progression: float = 15.0
    weight_frequency: float = 10.0
    weight_ml_confidence: float = 10.0
    weight_persistence: float = 5.0
    
    # Confidence weights
    confidence_event_count_weight: float = 0.3
    confidence_detector_count_weight: float = 0.4
    confidence_correlation_weight: float = 0.3
    
    # Thresholds
    min_events_for_high_confidence: int = 5
    min_detectors_for_high_confidence: int = 3
    
    @classmethod
    def from_env(cls) -> "RiskConfig":
        """Create config from environment variables."""
        import os
        
        return cls(
            enabled=os.getenv("RISK_ENABLED", "true").lower() == "true",
            rule_version=os.getenv("RISK_RULE_VERSION", "1.0"),
            max_score=float(os.getenv("RISK_MAX_SCORE", "100.0")),
            critical_threshold=float(os.getenv("RISK_CRITICAL_THRESHOLD", "75.0")),
            high_threshold=float(os.getenv("RISK_HIGH_THRESHOLD", "50.0")),
            medium_threshold=float(os.getenv("RISK_MEDIUM_THRESHOLD", "25.0")),
            weight_event_count=float(os.getenv("RISK_WEIGHT_EVENT_COUNT", "15.0")),
            weight_severity=float(os.getenv("RISK_WEIGHT_SEVERITY", "20.0")),
            weight_detector_count=float(os.getenv("RISK_WEIGHT_DETECTOR_COUNT", "10.0")),
            weight_correlation=float(os.getenv("RISK_WEIGHT_CORRELATION", "15.0")),
            weight_attack_progression=float(os.getenv("RISK_WEIGHT_ATTACK_PROGRESSION", "15.0")),
            weight_frequency=float(os.getenv("RISK_WEIGHT_FREQUENCY", "10.0")),
            weight_ml_confidence=float(os.getenv("RISK_WEIGHT_ML_CONFIDENCE", "10.0")),
            weight_persistence=float(os.getenv("RISK_WEIGHT_PERSISTENCE", "5.0")),
            min_events_for_high_confidence=int(os.getenv("RISK_MIN_EVENTS_HIGH_CONF", "5")),
            min_detectors_for_high_confidence=int(os.getenv("RISK_MIN_DETECTORS_HIGH_CONF", "3")),
        )
    
    def get_weight_sum(self) -> float:
        """Get total weight sum."""
        return sum([
            self.weight_event_count,
            self.weight_severity,
            self.weight_detector_count,
            self.weight_correlation,
            self.weight_attack_progression,
            self.weight_frequency,
            self.weight_ml_confidence,
            self.weight_persistence,
        ])
    
    def get_thresholds(self) -> Dict[str, float]:
        """Get risk thresholds."""
        return {
            "low": self.low_threshold,
            "medium": self.medium_threshold,
            "high": self.high_threshold,
            "critical": self.critical_threshold,
        }
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "enabled": self.enabled,
            "rule_version": self.rule_version,
            "max_score": self.max_score,
            "thresholds": self.get_thresholds(),
            "weights": {
                "event_count": self.weight_event_count,
                "severity": self.weight_severity,
                "detector_count": self.weight_detector_count,
                "correlation": self.weight_correlation,
                "attack_progression": self.weight_attack_progression,
                "frequency": self.weight_frequency,
                "ml_confidence": self.weight_ml_confidence,
                "persistence": self.weight_persistence,
            },
        }
