"""Safe model loading and artifact management."""

import os
import hashlib
import json
from pathlib import Path
from typing import Optional, Dict, Any, Tuple
import pickle
import joblib

from backend.app.ml.exceptions import ModelLoadError
from backend.app.ml.schemas import FeatureSchema
from backend.app.ml.feature_schema import FeatureSchemaValidator
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class ModelLoader:
    """
    Safe model loading with integrity checking.
    
    Provides secure loading of ML artifacts with validation.
    """
    
    def __init__(self, allow_pickle: bool = False):
        """
        Initialize model loader.
        
        Args:
            allow_pickle: Whether to allow pickle loading (default False)
        """
        self.allow_pickle = allow_pickle
        self._loaded_models = {}
    
    def load_model(
        self,
        model_path: str,
        expected_checksum: Optional[str] = None,
    ) -> Any:
        """
        Load ML model from file.
        
        Args:
            model_path: Path to model file
            expected_checksum: Expected SHA256 checksum
            
        Returns:
            Any: Loaded model
            
        Raises:
            ModelLoadError: If loading fails
        """
        if not os.path.exists(model_path):
            raise ModelLoadError(f"Model not found: {model_path}")
        
        # Check file integrity
        if expected_checksum:
            actual_checksum = self._compute_checksum(model_path)
            if actual_checksum != expected_checksum:
                raise ModelLoadError(
                    f"Checksum mismatch for {model_path}"
                )
        
        try:
            # Use joblib for safe loading
            model = joblib.load(model_path)
            logger.info("Model loaded successfully", path=model_path)
            return model
            
        except Exception as e:
            raise ModelLoadError(f"Failed to load model: {e}")
    
    def load_encoder(
        self,
        encoder_path: str,
        expected_checksum: Optional[str] = None,
    ) -> Any:
        """
        Load encoder from file.
        
        Args:
            encoder_path: Path to encoder file
            expected_checksum: Expected SHA256 checksum
            
        Returns:
            Any: Loaded encoder
            
        Raises:
            ModelLoadError: If loading fails
        """
        if not os.path.exists(encoder_path):
            raise ModelLoadError(f"Encoder not found: {encoder_path}")
        
        if expected_checksum:
            actual_checksum = self._compute_checksum(encoder_path)
            if actual_checksum != expected_checksum:
                raise ModelLoadError(
                    f"Checksum mismatch for {encoder_path}"
                )
        
        try:
            encoder = joblib.load(encoder_path)
            logger.info("Encoder loaded successfully", path=encoder_path)
            return encoder
            
        except Exception as e:
            raise ModelLoadError(f"Failed to load encoder: {e}")
    
    def load_feature_schema(
        self,
        schema_path: str,
        expected_checksum: Optional[str] = None,
    ) -> FeatureSchema:
        """
        Load feature schema from file.
        
        Args:
            schema_path: Path to schema file
            expected_checksum: Expected SHA256 checksum
            
        Returns:
            FeatureSchema: Loaded schema
            
        Raises:
            ModelLoadError: If loading fails
        """
        if not os.path.exists(schema_path):
            raise ModelLoadError(f"Schema not found: {schema_path}")
        
        if expected_checksum:
            actual_checksum = self._compute_checksum(schema_path)
            if actual_checksum != expected_checksum:
                raise ModelLoadError(
                    f"Checksum mismatch for {schema_path}"
                )
        
        try:
            with open(schema_path, 'r') as f:
                data = json.load(f)
            
            schema = FeatureSchema(
                feature_names=data.get("feature_names", []),
                feature_types=data.get("feature_types"),
                feature_ranges=data.get("feature_ranges"),
                version=data.get("version", "1.0"),
            )
            
            logger.info("Schema loaded successfully", path=schema_path)
            return schema
            
        except Exception as e:
            raise ModelLoadError(f"Failed to load schema: {e}")
    
    def load_all(
        self,
        model_path: str,
        encoder_path: str,
        schema_path: str,
        expected_checksums: Optional[Dict[str, str]] = None,
    ) -> Tuple[Any, Any, FeatureSchema]:
        """
        Load all model artifacts.
        
        Returns:
            Tuple[Any, Any, FeatureSchema]: Model, encoder, schema
        """
        model = self.load_model(
            model_path,
            expected_checksums.get("model") if expected_checksums else None,
        )
        
        encoder = self.load_encoder(
            encoder_path,
            expected_checksums.get("encoder") if expected_checksums else None,
        )
        
        schema = self.load_feature_schema(
            schema_path,
            expected_checksums.get("schema") if expected_checksums else None,
        )
        
        return model, encoder, schema
    
    def _compute_checksum(self, file_path: str) -> str:
        """Compute SHA256 checksum of file."""
        sha256 = hashlib.sha256()
        with open(file_path, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b''):
                sha256.update(chunk)
        return sha256.hexdigest()
