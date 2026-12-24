"""Detection framework exceptions."""


class DetectionError(Exception):
    """Base detection exception."""
    pass


class DetectorRegistrationError(DetectionError):
    """Error registering a detector."""
    pass


class DetectorNotFoundError(DetectionError):
    """Detector not found."""
    pass


class DetectorExecutionError(DetectionError):
    """Error executing a detector."""
    pass


class DetectorStateError(DetectionError):
    """Error with detector state."""
    pass


class DetectorConfigurationError(DetectionError):
    """Error in detector configuration."""
    pass
