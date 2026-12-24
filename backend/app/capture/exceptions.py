"""Capture layer exceptions."""


class CaptureError(Exception):
    """Base capture exception."""
    pass


class CapturePermissionError(CaptureError):
    """Permission denied for capture."""
    pass


class CaptureInterfaceError(CaptureError):
    """Interface not found or invalid."""
    pass


class CaptureShutdownError(CaptureError):
    """Error during capture shutdown."""
    pass


class CaptureTimeoutError(CaptureError):
    """Capture timeout occurred."""
    pass


class PacketNormalizationError(CaptureError):
    """Error normalizing packet."""
    pass
