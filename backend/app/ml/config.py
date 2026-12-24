"""ML subsystem configuration."""

from dataclasses import dataclass, field
from typing import Optional, Dict, Any


@dataclass
class MLConfig:
    """Configuration for ML subsystem."""
    
    # Model artifacts
    model_path: Optional[str] = None
    encoder_path: Optional[str] = None
    feature_schema_path: Optional[str] = None
    
    # Model metadata
    model_name: str = "netshield-ml"
    model_version: str = "1.0.0"
    
    # Inference settings
    confidence_threshold: float = 0.5
    max_features: int = 100
    max_input_size: int = 1024 * 1024  # 1MB
    
    # Flow settings
    flow_timeout_seconds: int = 60
    max_active_flows: int = 10000
    max_packets_per_flow: int = 1000
    
    # Security
    allow_pickle: bool = False  # Default disabled for security
    artifact_checksum: Optional[str] = None
    
    # Performance
    batch_size: int = 100
    cache_predictions: bool = True
    
    @classmethod
    def from_env(cls) -> "MLConfig":
        """Create config from environment variables."""
        import os
        
        return cls(
            model_path=os.getenv("ML_MODEL_PATH"),
            encoder_path=os.getenv("ML_ENCODER_PATH"),
            feature_schema_path=os.getenv("ML_FEATURE_SCHEMA_PATH"),
            model_name=os.getenv("ML_MODEL_NAME", "netshield-ml"),
            model_version=os.getenv("ML_MODEL_VERSION", "1.0.0"),
            confidence_threshold=float(os.getenv("ML_CONFIDENCE_THRESHOLD", "0.5")),
            max_active_flows=int(os.getenv("ML_MAX_ACTIVE_FLOWS", "10000")),
            flow_timeout_seconds=int(os.getenv("ML_FLOW_TIMEOUT", "60")),
            allow_pickle=os.getenv("ML_ALLOW_PICKLE", "false").lower() == "true",
            artifact_checksum=os.getenv("ML_ARTIFACT_CHECKSUM"),
        )
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "model_name": self.model_name,
            "model_version": self.model_version,
            "confidence_threshold": self.confidence_threshold,
            "max_active_flows": self.max_active_flows,
            "flow_timeout_seconds": self.flow_timeout_seconds,
            "allow_pickle": self.allow_pickle,
            "batch_size": self.batch_size,
        }
