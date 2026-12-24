"""ML service for orchestration."""

from typing import Optional, Dict, Any, List
import threading

from backend.app.ml.config import MLConfig
from backend.app.ml.model_loader import ModelLoader
from backend.app.ml.inference import InferenceEngine
from backend.app.ml.feature_schema import FeatureSchemaValidator
from backend.app.ml.feature_extractor import FeatureExtractor
from backend.app.ml.schemas import (
    FeatureSchema,
    PredictionResult,
    InferenceRequest,
    InferenceResponse,
    InferenceStatus,
)
from backend.app.ml.exceptions import (
    ModelLoadError,
    FeatureSchemaError,
    InferenceError,
)
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class MLService:
    """
    ML service for feature extraction and inference.
    
    Orchestrates the ML pipeline from observation to prediction.
    """
    
    def __init__(self, config: Optional[MLConfig] = None):
        """
        Initialize ML service.
        
        Args:
            config: ML configuration
        """
        self.config = config or MLConfig.from_env()
        self._model = None
        self._encoder = None
        self._schema: Optional[FeatureSchema] = None
        self._inference_engine: Optional[InferenceEngine] = None
        self._feature_extractor: Optional[FeatureExtractor] = None
        self._initialized = False
        self._lock = threading.Lock()
    
    def initialize(self) -> bool:
        """
        Initialize ML service with artifacts.
        
        Returns:
            bool: True if initialization successful
            
        Raises:
            ModelLoadError: If model loading fails
        """
        with self._lock:
            if self._initialized:
                logger.info("ML service already initialized")
                return True
            
            if not self.config.model_path:
                logger.warning("Model path not configured, ML service disabled")
                return False
            
            try:
                # Load model artifacts
                loader = ModelLoader(allow_pickle=self.config.allow_pickle)
                
                self._model, self._encoder, self._schema = loader.load_all(
                    model_path=self.config.model_path,
                    encoder_path=self.config.encoder_path,
                    schema_path=self.config.feature_schema_path,
                )
                
                # Create inference engine
                self._inference_engine = InferenceEngine(
                    model=self._model,
                    encoder=self._encoder,
                    schema=self._schema,
                    model_name=self.config.model_name,
                    model_version=self.config.model_version,
                    confidence_threshold=self.config.confidence_threshold,
                )
                
                # Create feature extractor
                self._feature_extractor = FeatureExtractor(
                    schema=self._schema,
                    max_active_flows=self.config.max_active_flows,
                    flow_timeout_seconds=self.config.flow_timeout_seconds,
                )
                
                self._initialized = True
                logger.info(
                    "ML service initialized",
                    model=self.config.model_name,
                    version=self.config.model_version,
                    features=len(self._schema.feature_names),
                )
                return True
                
            except Exception as e:
                logger.error("ML service initialization failed", error=str(e), exc_info=True)
                raise ModelLoadError(f"Failed to initialize ML service: {e}")
    
    def is_ready(self) -> bool:
        """Check if ML service is ready."""
        return self._initialized and self._inference_engine is not None
    
    def predict_features(self, features: Dict[str, Any]) -> PredictionResult:
        """
        Predict from features.
        
        Args:
            features: Feature dictionary
            
        Returns:
            PredictionResult: Prediction result
        """
        if not self.is_ready():
            return PredictionResult(
                prediction="",
                confidence=None,
                model_name=self.config.model_name,
                model_version=self.config.model_version,
                status=InferenceStatus.MODEL_UNAVAILABLE,
                error="ML service not ready",
            )
        
        return self._inference_engine.predict(features)
    
    def predict_observation(self, observation: Any) -> Optional[PredictionResult]:
        """
        Predict from network observation.
        
        Args:
            observation: NetworkObservation
            
        Returns:
            Optional[PredictionResult]: Prediction result or None
        """
        if not self.is_ready():
            return None

        # The model was trained on CICFlowMeter flow records (78 features such
        # as "Flow Duration" and "Fwd Pkt Len Max"). Only an observation that
        # carries such a record can be classified. Single packets from live
        # capture do not have these features, so they are skipped here rather
        # than being fed to the model with made-up values.
        metadata = getattr(observation, "raw_metadata", None) or {}
        flow_features = metadata.get("flow_features")
        if not flow_features:
            return None

        return self._inference_engine.predict(dict(flow_features))
    
    def predict_flow(self, observation: Any) -> Optional[PredictionResult]:
        """
        Predict from observation with forced flow completion.
        
        Args:
            observation: NetworkObservation
            
        Returns:
            Optional[PredictionResult]: Prediction result or None
        """
        if not self.is_ready() or not self._feature_extractor:
            return None
        
        # Extract features (force completion)
        features = self._feature_extractor.extract_features_complete(observation)
        if not features:
            return None
        
        # Predict
        return self._inference_engine.predict(features)
    
    def get_schema(self) -> Optional[FeatureSchema]:
        """Get feature schema."""
        return self._schema
    
    def get_metadata(self) -> Dict[str, Any]:
        """Get ML service metadata."""
        if not self.is_ready():
            return {
                "initialized": False,
                "config": self.config.to_dict(),
            }
        
        return {
            "initialized": True,
            "model": self._inference_engine.get_metadata(),
            "config": self.config.to_dict(),
            "flow_count": self._feature_extractor.get_flow_count() if self._feature_extractor else 0,
        }
    
    def reset(self) -> None:
        """Reset ML service state."""
        with self._lock:
            if self._feature_extractor:
                self._feature_extractor.clear()
            logger.info("ML service reset")
