"""ML subsystem exceptions."""


class MLError(Exception):
    """Base ML exception."""
    pass


class ModelLoadError(MLError):
    """Error loading model."""
    pass


class FeatureSchemaError(MLError):
    """Feature schema validation error."""
    pass


class InferenceError(MLError):
    """Error during inference."""
    pass


class ModelNotFoundError(MLError):
    """Model not found."""
    pass


class FeatureExtractionError(MLError):
    """Error extracting features."""
    pass
