"""Security utilities foundation."""

import secrets
import ipaddress
from typing import Union
from backend.app.config import get_settings


def verify_secret_key_secure() -> bool:
    """
    Verify that the secret key is secure for current environment.
    
    Returns:
        bool: True if secret key is secure
        
    Raises:
        ValueError: If secret key is insecure in production
    """
    settings = get_settings()
    
    if settings.APP_ENV == "production":
        if not settings.SECRET_KEY:
            raise ValueError("SECRET_KEY is required in production")
        if settings.SECRET_KEY == "CHANGE_ME_IN_PRODUCTION":
            raise ValueError("SECRET_KEY must be changed from default in production")
        if len(settings.SECRET_KEY.encode("utf-8")) < 32:
            raise ValueError(
                f"SECRET_KEY must be at least 32 bytes in production, "
                f"got {len(settings.SECRET_KEY)}"
            )
    
    return True


def generate_secure_id(length: int = 32) -> str:
    """
    Generate a cryptographically secure random ID.
    
    Args:
        length: Desired length in bytes (generates 2x length hex)
    
    Returns:
        str: Hex-encoded secure random ID
    """
    return secrets.token_hex(length)


def secure_compare(a: str, b: str) -> bool:
    """
    Constant-time string comparison to prevent timing attacks.
    
    Args:
        a: First string
        b: Second string
    
    Returns:
        bool: True if strings are equal
    """
    return secrets.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def validate_ip(ip: str) -> bool:
    """
    Validate an IP address using Python's ipaddress module.
    
    Supports IPv4 and IPv6 addresses.
    
    Args:
        ip: IP address string
        
    Returns:
        bool: True if valid IP address
    """
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def validate_ipv4(ip: str) -> bool:
    """
    Validate an IPv4 address.
    
    Args:
        ip: IPv4 address string
        
    Returns:
        bool: True if valid IPv4 address
    """
    try:
        ipaddress.IPv4Address(ip)
        return True
    except ValueError:
        return False


def validate_ipv6(ip: str) -> bool:
    """
    Validate an IPv6 address.
    
    Args:
        ip: IPv6 address string
        
    Returns:
        bool: True if valid IPv6 address
    """
    try:
        ipaddress.IPv6Address(ip)
        return True
    except ValueError:
        return False


def validate_port(port: int) -> bool:
    """
    Validate a port number.
    
    Args:
        port: Port number
        
    Returns:
        bool: True if port is in valid range (0-65535)
    """
    return 0 <= port <= 65535


def normalize_ip(ip: str) -> Union[str, None]:
    """
    Normalize an IP address string.
    
    Args:
        ip: IP address string
        
    Returns:
        str: Normalized IP address or None if invalid
    """
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        return None


# Backward-compatible names used by the application package.
def verify_secret_key_length() -> bool:
    return verify_secret_key_secure()

def generate_safe_id(length: int = 32) -> str:
    return generate_secure_id(length)

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Add conservative security headers to every HTTP response."""
    async def dispatch(self, request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if request.url.scheme == "https":
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response
