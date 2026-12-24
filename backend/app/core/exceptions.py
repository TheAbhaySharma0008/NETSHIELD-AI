"""Application exception hierarchy and handlers."""

from typing import Optional, Dict, Any
from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class NetShieldError(Exception):
    """Base exception for NetShield AI."""

    def __init__(
        self,
        message: str,
        code: Optional[str] = None,
        status_code: int = 500,
        details: Optional[Dict[str, Any]] = None,
    ):
        self.message = message
        self.code = code or "INTERNAL_ERROR"
        self.status_code = status_code
        self.details = details or {}
        super().__init__(message)


class ConfigurationError(NetShieldError):
    """Configuration-related errors."""

    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(
            message=message,
            code="CONFIGURATION_ERROR",
            status_code=500,
            details=details,
        )


class DatabaseError(NetShieldError):
    """Database-related errors."""

    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(
            message=message,
            code="DATABASE_ERROR",
            status_code=500,
            details=details,
        )


class ValidationError(NetShieldError):
    """Input validation errors."""

    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(
            message=message,
            code="VALIDATION_ERROR",
            status_code=400,
            details=details,
        )


class NotFoundError(NetShieldError):
    """Resource not found errors."""

    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(
            message=message,
            code="NOT_FOUND",
            status_code=404,
            details=details,
        )


class UnauthorizedError(NetShieldError):
    """Authentication/authorization errors."""

    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(
            message=message,
            code="UNAUTHORIZED",
            status_code=401,
            details=details,
        )


class ForbiddenError(NetShieldError):
    """Permission denied errors."""

    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(
            message=message,
            code="FORBIDDEN",
            status_code=403,
            details=details,
        )


def add_exception_handlers(app: FastAPI) -> None:
    """Add global exception handlers to FastAPI app."""
    
    @app.exception_handler(NetShieldError)
    async def netshield_exception_handler(request: Request, exc: NetShieldError):
        """Handle NetShield-specific exceptions."""
        logger.error(
            f"NetShield error: {exc.message}",
            code=exc.code,
            status_code=exc.status_code,
            details=exc.details,
        )
        
        # Don't expose internal details in production
        settings = get_settings()
        if settings.APP_ENV == "production":
            details = None
        else:
            details = exc.details
        
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": exc.code,
                "message": exc.message,
                "details": details,
            },
        )
    
    @app.exception_handler(Exception)
    async def generic_exception_handler(request: Request, exc: Exception):
        """Handle unhandled exceptions."""
        settings = get_settings()
        
        # Log full details internally
        logger.error(
            f"Unhandled exception: {str(exc)}",
            exc_info=True,
        )
        
        # Don't expose internal details in production
        if settings.APP_ENV == "production":
            return JSONResponse(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                content={
                    "error": "INTERNAL_ERROR",
                    "message": "An internal error occurred",
                    "details": None,
                },
            )
        else:
            return JSONResponse(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                content={
                    "error": "INTERNAL_ERROR",
                    "message": str(exc),
                    "details": {"type": type(exc).__name__},
                },
            )


# Import needed for exception handler
from backend.app.config import get_settings
