"""Agent exceptions."""


class AgentError(Exception):
    """Base agent exception."""
    pass


class AgentNotFoundError(AgentError):
    """Agent not found."""
    pass


class ToolNotFoundError(AgentError):
    """Tool not found."""
    pass


class ToolPermissionError(AgentError):
    """Tool permission denied."""
    pass


class PolicyViolationError(AgentError):
    """Policy violation."""
    pass


class ExecutionTimeoutError(AgentError):
    """Execution timeout."""
    pass


class ProviderError(AgentError):
    """Provider error."""
    pass
