"""ML data schemas."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List
from enum import Enum


class InferenceStatus(str, Enum):
    """Status of inference request."""
    
    SUCCESS = "success"
    FAILURE = "failure"
    INVALID_FEATURES = "invalid_features"
    MODEL_UNAVAILABLE = "model_unavailable"


@dataclass
class FeatureSchema:
    """ML feature schema definition."""
    
    # Feature names in order
    feature_names: List[str]
    
    # Feature types (optional validation)
    feature_types: Optional[Dict[str, str]] = None
    
    # Feature ranges (optional validation)
    feature_ranges: Optional[Dict[str, tuple]] = None
    
    # Schema version
    version: str = "1.0"
    
    def validate(self, features: Dict[str, Any]) -> List[str]:
        """
        Validate features against schema.
        
        Returns:
            List[str]: Validation errors (empty if valid)
        """
        errors = []
        
        # Check for missing features
        for name in self.feature_names:
            if name not in features:
                errors.append(f"Missing feature: {name}")
        
        # Check for unexpected features
        for name in features:
            if name not in self.feature_names:
                errors.append(f"Unexpected feature: {name}")
        
        # Check types and ranges if specified
        if self.feature_types:
            for name, expected_type in self.feature_types.items():
                if name in features:
                    value = features[name]
                    if not isinstance(value, (int, float)):
                        errors.append(f"Feature {name} expected numeric type, got {type(value).__name__}")
        
        if self.feature_ranges:
            for name, (min_val, max_val) in self.feature_ranges.items():
                if name in features:
                    value = features[name]
                    if not (min_val <= value <= max_val):
                        errors.append(f"Feature {name} out of range [{min_val}, {max_val}]: {value}")
        
        return errors
    
    def to_list(self, features: Dict[str, Any]) -> List[float]:
        """
        Convert features dict to list in schema order.
        
        Raises:
            FeatureSchemaError: If validation fails
        """
        errors = self.validate(features)
        if errors:
            raise FeatureSchemaError(f"Feature validation failed: {errors}")
        
        return [float(features.get(name, 0.0)) for name in self.feature_names]
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "feature_names": self.feature_names,
            "feature_types": self.feature_types,
            "feature_ranges": self.feature_ranges,
            "version": self.version,
        }


@dataclass
class PredictionResult:
    """ML prediction result."""
    
    # Core prediction
    prediction: str
    confidence: Optional[float] = None
    
    # Model metadata
    model_name: str = ""
    model_version: str = ""
    feature_schema_version: str = ""
    
    # Status
    status: InferenceStatus = InferenceStatus.SUCCESS
    error: Optional[str] = None
    
    # Timing
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    # Additional data
    raw_probabilities: Optional[Dict[str, float]] = None
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "prediction": self.prediction,
            "confidence": self.confidence,
            "model_name": self.model_name,
            "model_version": self.model_version,
            "feature_schema_version": self.feature_schema_version,
            "status": self.status.value,
            "error": self.error,
            "timestamp": self.timestamp.isoformat(),
            "probabilities": self.raw_probabilities,
        }


@dataclass
class InferenceRequest:
    """ML inference request."""
    
    features: Dict[str, Any]
    request_id: Optional[str] = None
    
    def validate(self, schema: FeatureSchema) -> List[str]:
        """Validate request against schema."""
        return schema.validate(self.features)


@dataclass
class InferenceResponse:
    """ML inference response."""
    
    results: List[PredictionResult]
    total_time_ms: float
    status: InferenceStatus
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "results": [r.to_dict() for r in self.results],
            "total_time_ms": self.total_time_ms,
            "status": self.status.value,
        }
