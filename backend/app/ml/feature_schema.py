"""Feature schema validation and management."""

import json
import hashlib
from typing import Dict, Any, List, Optional
from pathlib import Path

from backend.app.ml.schemas import FeatureSchema
from backend.app.ml.exceptions import FeatureSchemaError
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class FeatureSchemaValidator:
    """
    Validates features against a schema.
    
    Ensures feature completeness, type correctness, and range validity.
    """
    
    def __init__(self, schema: Optional[FeatureSchema] = None):
        """
        Initialize validator.
        
        Args:
            schema: Feature schema to validate against
        """
        self.schema = schema
    
    def load_schema(self, schema_path: str) -> None:
        """
        Load schema from file.
        
        Args:
            schema_path: Path to schema JSON file
            
        Raises:
            FeatureSchemaError: If schema loading fails
        """
        try:
            with open(schema_path, 'r') as f:
                data = json.load(f)
            
            self.schema = FeatureSchema(
                feature_names=data.get("feature_names", []),
                feature_types=data.get("feature_types"),
                feature_ranges=data.get("feature_ranges"),
                version=data.get("version", "1.0"),
            )
            
            logger.info(
                "Feature schema loaded",
                feature_count=len(self.schema.feature_names),
                version=self.schema.version,
            )
            
        except Exception as e:
            raise FeatureSchemaError(f"Failed to load schema: {e}")
    
    def save_schema(self, schema_path: str) -> None:
        """
        Save schema to file.
        
        Args:
            schema_path: Path to save schema JSON
            
        Raises:
            FeatureSchemaError: If schema saving fails
        """
        if not self.schema:
            raise FeatureSchemaError("No schema to save")
        
        try:
            with open(schema_path, 'w') as f:
                json.dump(self.schema.to_dict(), f, indent=2)
            
            logger.info("Feature schema saved", path=schema_path)
            
        except Exception as e:
            raise FeatureSchemaError(f"Failed to save schema: {e}")
    
    def validate(self, features: Dict[str, Any]) -> List[str]:
        """
        Validate features against schema.
        
        Args:
            features: Features to validate
            
        Returns:
            List[str]: Validation errors
        """
        if not self.schema:
            return ["No schema loaded"]
        
        return self.schema.validate(features)
    
    def validate_and_convert(self, features: Dict[str, Any]) -> List[float]:
        """
        Validate and convert features to list.
        
        Args:
            features: Features to validate
            
        Returns:
            List[float]: Features in schema order
            
        Raises:
            FeatureSchemaError: If validation fails
        """
        if not self.schema:
            raise FeatureSchemaError("No schema loaded")
        
        return self.schema.to_list(features)
    
    def get_schema_hash(self) -> Optional[str]:
        """
        Get hash of schema for integrity checking.
        
        Returns:
            Optional[str]: SHA256 hash of schema
        """
        if not self.schema:
            return None
        
        schema_str = json.dumps(self.schema.to_dict(), sort_keys=True)
        return hashlib.sha256(schema_str.encode()).hexdigest()
    
    def is_compatible(self, other: 'FeatureSchemaValidator') -> bool:
        """
        Check if two validators have compatible schemas.
        
        Returns:
            bool: True if schemas are compatible
        """
        if not self.schema or not other.schema:
            return False
        
        return self.schema.feature_names == other.schema.feature_names
