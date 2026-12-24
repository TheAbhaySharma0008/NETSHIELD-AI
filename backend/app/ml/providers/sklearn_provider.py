"""Scikit-learn ML provider implementation."""

from typing import Any, Dict, Optional
import joblib
import pandas as pd

from backend.app.ml.exceptions import ModelLoadError, InferenceError
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class SklearnMLProvider:
    """
    Scikit-learn based ML provider.
    
    Provides a unified interface for sklearn models.
    """
    
    def __init__(
        self,
        model_path: str,
        encoder_path: Optional[str] = None,
        feature_names: Optional[list] = None,
    ):
        """
        Initialize sklearn provider.
        
        Args:
            model_path: Path to model file
            encoder_path: Path to encoder file
            feature_names: Expected feature names
        """
        self.model_path = model_path
        self.encoder_path = encoder_path
        self.feature_names = feature_names
        self._model = None
        self._encoder = None
        self._loaded = False
    
    def load(self) -> None:
        """Load model and encoder."""
        try:
            self._model = joblib.load(self.model_path)
            logger.info("Sklearn model loaded", path=self.model_path)
            
            if self.encoder_path:
                self._encoder = joblib.load(self.encoder_path)
                logger.info("Encoder loaded", path=self.encoder_path)
            
            self._loaded = True
            
        except Exception as e:
            raise ModelLoadError(f"Failed to load sklearn model: {e}")
    
    def predict(self, features: Dict[str, Any]) -> Dict[str, Any]:
        """
        Run prediction on features.
        
        Args:
            features: Feature dictionary
            
        Returns:
            Dict[str, Any]: Prediction results
        """
        if not self._loaded:
            raise InferenceError("Model not loaded")
        
        try:
            # Convert features to DataFrame with correct order
            if self.feature_names:
                df = pd.DataFrame([[
                    features.get(name, 0) for name in self.feature_names
                ]], columns=self.feature_names)
            else:
                df = pd.DataFrame([list(features.values())])
            
            # Predict
            if hasattr(self._model, 'predict_proba'):
                probabilities = self._model.predict_proba(df)[0]
                prediction_idx = probabilities.argmax()
                confidence = probabilities[prediction_idx]
            else:
                prediction_idx = self._model.predict(df)[0]
                confidence = None
            
            # Decode prediction
            if self._encoder:
                prediction = self._encoder.inverse_transform([prediction_idx])[0]
            else:
                prediction = str(prediction_idx)
            
            result = {
                "prediction": prediction,
                "confidence": confidence,
                "prediction_index": int(prediction_idx) if isinstance(prediction_idx, (int, float)) else None,
            }
            
            # Include probabilities if available
            if hasattr(self._model, 'predict_proba'):
                result["probabilities"] = {
                    f"class_{i}": float(p)
                    for i, p in enumerate(probabilities)
                }
            
            return result
            
        except Exception as e:
            raise InferenceError(f"Prediction failed: {e}")
    
    def is_loaded(self) -> bool:
        """Check if model is loaded."""
        return self._loaded
    
    def get_metadata(self) -> Dict[str, Any]:
        """Get provider metadata."""
        return {
            "provider": "sklearn",
            "model_path": self.model_path,
            "encoder_path": self.encoder_path,
            "loaded": self._loaded,
            "feature_count": len(self.feature_names) if self.feature_names else None,
        }
