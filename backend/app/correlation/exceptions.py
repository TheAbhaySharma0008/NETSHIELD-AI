"""Correlation exceptions."""


class CorrelationError(Exception):
    """Base correlation exception."""
    pass


class CorrelationRuleError(CorrelationError):
    """Error in correlation rule."""
    pass


class CorrelationGroupNotFoundError(CorrelationError):
    """Correlation group not found."""
    pass


class CorrelationEngineError(CorrelationError):
    """Error in correlation engine."""
    pass
