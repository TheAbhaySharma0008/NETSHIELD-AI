"""ML inference engine."""

from typing import Any, List, Dict, Optional
import time
import warnings

from backend.app.ml.schemas import (
    FeatureSchema,
    PredictionResult,
    InferenceStatus,
)
from backend.app.ml.exceptions import InferenceError
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class InferenceEngine:
    """
    ML inference engine.
    
    Executes predictions with validation and error handling.
    """
    
    def __init__(
        self,
        model: Any,
        encoder: Any,
        schema: FeatureSchema,
        model_name: str = "netshield-ml",
        model_version: str = "1.0.0",
        confidence_threshold: float = 0.5,
    ):
        """
        Initialize inference engine.
        
        Args:
            model: Loaded ML model
            encoder: Loaded encoder
            schema: Feature schema
            model_name: Model name
            model_version: Model version
            confidence_threshold: Minimum confidence for predictions
        """
        self.model = model
        self.encoder = encoder
        self.schema = schema
        self.model_name = model_name
        self.model_version = model_version
        self.confidence_threshold = confidence_threshold
        
        self._class_labels = self._extract_class_labels()
    
    def predict(self, features: Dict[str, Any]) -> PredictionResult:
        """
        Predict from features.
        
        Args:
            features: Feature dictionary
            
        Returns:
            PredictionResult: Prediction result
            
        Raises:
            InferenceError: If prediction fails
        """
        try:
            # Validate and convert features
            feature_list = self.schema.to_list(features)
            
            # Execute prediction
            start_time = time.time()
            
            if hasattr(self.model, 'predict_proba'):
                with warnings.catch_warnings():
                    # Models fitted on a DataFrame warn when given a plain list;
                    # the list is already in the schema's column order.
                    warnings.filterwarnings("ignore", message="X does not have valid feature names")
                    probabilities = self.model.predict_proba([feature_list])[0]
                prediction_idx = probabilities.argmax()
                confidence = probabilities[prediction_idx]
            else:
                prediction_idx = self.model.predict([feature_list])[0]
                confidence = None
            
            # Decode prediction
            if self.encoder:
                prediction = self.encoder.inverse_transform([prediction_idx])[0]
            else:
                prediction = str(prediction_idx)
            
            end_time = time.time()
            
            # Build result
            result = PredictionResult(
                prediction=prediction,
                confidence=confidence,
                model_name=self.model_name,
                model_version=self.model_version,
                feature_schema_version=self.schema.version,
                status=InferenceStatus.SUCCESS,
                timestamp=start_time,
            )
            
            # Add raw probabilities if available
            if hasattr(self, '_class_labels') and confidence is not None:
                result.raw_probabilities = {
                    label: prob
                    for label, prob in zip(self._class_labels, probabilities)
                }
            
            logger.debug(
                "Prediction executed",
                prediction=prediction,
                confidence=confidence,
                time_ms=(end_time - start_time) * 1000,
            )
            
            return result
            
        except Exception as e:
            logger.error("Prediction failed", error=str(e), exc_info=True)
            return PredictionResult(
                prediction="",
                confidence=None,
                model_name=self.model_name,
                model_version=self.model_version,
                status=InferenceStatus.FAILURE,
                error=str(e),
            )
    
    def predict_batch(self, features_list: List[Dict[str, Any]]) -> List[PredictionResult]:
        """
        Predict for a batch of features.
        
        Args:
            features_list: List of feature dictionaries
            
        Returns:
            List[PredictionResult]: Prediction results
        """
        results = []
        for features in features_list:
            results.append(self.predict(features))
        return results
    
    def _extract_class_labels(self) -> List[str]:
        """Extract class labels from encoder if available."""
        if self.encoder and hasattr(self.encoder, 'classes_'):
            return list(self.encoder.classes_)
        return []
    
    def get_metadata(self) -> Dict[str, Any]:
        """Get inference engine metadata."""
        return {
            "model_name": self.model_name,
            "model_version": self.model_version,
            "feature_schema_version": self.schema.version,
            "feature_count": len(self.schema.feature_names),
            "class_labels": self._class_labels,
        }
