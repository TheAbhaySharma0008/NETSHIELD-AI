"""Rate limiting middleware."""

import time
import threading
from typing import Dict, Tuple
from fastapi import Request, HTTPException, status
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

from backend.app.config import get_settings
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Simple in-memory rate limiting middleware."""
    
    def __init__(self, app, rate_limit: int = 60, window_seconds: int = 60):
        super().__init__(app)
        self.rate_limit = rate_limit
        self.window_seconds = window_seconds
        self._requests: Dict[str, list] = {}
        self._lock = threading.Lock()
    
    async def dispatch(self, request: Request, call_next):
        # Only API calls count. Dashboard files (HTML, JS, CSS, icons) and the
        # live event stream used to eat the budget and lock the user out.
        path = request.url.path
        if (
            not path.startswith("/api/")
            or path == "/api/v1/health"
            or path.startswith("/api/v1/realtime/")
        ):
            return await call_next(request)
        
        # Get client IP or user ID if authenticated
        identifier = self._get_identifier(request)
        
        if identifier:
            if not self._check_rate_limit(identifier):
                logger.warning("Rate limit exceeded", identifier=identifier)
                # Return the 429 directly: an HTTPException raised inside
                # middleware reached the client as a 500 INTERNAL_ERROR.
                return JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={"detail": "Rate limit exceeded. Please try again later."},
                    headers={"Retry-After": str(self.window_seconds)},
                )
        
        return await call_next(request)
    
    def _get_identifier(self, request: Request) -> str:
        """Get identifier for rate limiting."""
        # Try to get user ID from auth
        auth_header = request.headers.get("Authorization")
        if auth_header and auth_header.startswith("Bearer "):
            # Could decode token but that's expensive
            # Use IP as fallback
            pass
        
        # Use client IP
        client_ip = request.client.host if request.client else "unknown"
        return f"ip:{client_ip}"
    
    def _check_rate_limit(self, identifier: str) -> bool:
        """Check if rate limit is exceeded."""
        with self._lock:
            now = time.time()
            cutoff = now - self.window_seconds
            
            # Clean old requests
            if identifier in self._requests:
                self._requests[identifier] = [
                    t for t in self._requests[identifier] if t > cutoff
                ]
            else:
                self._requests[identifier] = []
            
            if len(self._requests[identifier]) >= self.rate_limit:
                return False
            
            self._requests[identifier].append(now)
            return True
