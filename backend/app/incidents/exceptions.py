"""Incident exceptions."""


class IncidentError(Exception):
    """Base incident exception."""
    pass


class IncidentNotFoundError(IncidentError):
    """Incident not found."""
    pass


class InvalidStatusTransitionError(IncidentError):
    """Invalid status transition."""
    pass


class IncidentCreationError(IncidentError):
    """Error creating incident."""
    pass


class IncidentUpdateError(IncidentError):
    """Error updating incident."""
    pass
