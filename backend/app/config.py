"""Application configuration using pydantic-settings."""

from functools import lru_cache
from typing import Optional, List, Union
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    # Application
    APP_NAME: str = Field(default="NETSHIELD_AI")
    APP_VERSION: str = Field(default="0.1.0")
    APP_ENV: str = Field(default="development")
    DEBUG: bool = Field(default=True)

    # Server
    HOST: str = Field(default="0.0.0.0")
    PORT: int = Field(default=8000)

    # Database
    DATABASE_URL: str = Field(
        default="sqlite:///./netshield_ai.db",
        description="Database connection URL"
    )
    DATABASE_ECHO: bool = Field(default=False)
    DATABASE_POOL_SIZE: int = Field(default=5)
    DATABASE_MAX_OVERFLOW: int = Field(default=10)

    # Logging
    LOG_LEVEL: str = Field(default="INFO")
    LOG_FORMAT: str = Field(default="json")

    # Security
    SECRET_KEY: str = Field(
        default="CHANGE_ME_IN_PRODUCTION",
        description="Secret key for cryptographic operations"
    )

    # CORS
    CORS_ALLOWED_ORIGINS: Optional[List[str]] = Field(
        default=None,
        description="Comma-separated list of allowed origins"
    )

    ALLOWED_HOSTS: List[str] = Field(default=["localhost", "127.0.0.1"])
    RATE_LIMIT_REQUESTS: int = Field(default=600)  # one dashboard page makes several API calls
    RATE_LIMIT_WINDOW: int = Field(default=60)

    # Capture
    CAPTURE_ENABLED: bool = Field(default=False)
    CAPTURE_INTERFACE: str = Field(default="")
    CAPTURE_PROMISCUOUS: bool = Field(default=True)
    CAPTURE_FILTER: Optional[str] = Field(default=None)
    CAPTURE_BATCH_SIZE: int = Field(default=100)

    # ===== AUTHENTICATION SETTINGS =====
    AUTH_ENABLED: bool = Field(default=True)
    AUTH_TOKEN_EXPIRE_MINUTES: int = Field(default=60)
    AUTH_REFRESH_TOKEN_EXPIRE_DAYS: int = Field(default=7)
    AUTH_ALGORITHM: str = Field(default="HS256")
    AUTH_ISSUER: str = Field(default="netshield-ai")
    AUTH_AUDIENCE: str = Field(default="netshield-ai-api")

    # Password security
    AUTH_MIN_PASSWORD_LENGTH: int = Field(default=8)
    AUTH_MAX_FAILED_LOGINS: int = Field(default=5)
    AUTH_LOCKOUT_MINUTES: int = Field(default=15)
    AUTH_PASSWORD_REUSE_HISTORY: int = Field(default=5)

    # Default admin user
    AUTH_DEFAULT_ADMIN_USERNAME: str = Field(default="admin")
    AUTH_DEFAULT_ADMIN_PASSWORD: str = Field(default="ChangeMe123!")
    AUTH_CREATE_DEFAULT_ADMIN: bool = Field(default=True)

    # Audit
    AUDIT_ENABLED: bool = Field(default=True)
    AUDIT_RETENTION_DAYS: int = Field(default=90)
    AUDIT_MAX_DETAILS_SIZE: int = Field(default=4096)

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        case_sensitive = True
        extra = "ignore"

    @field_validator("CORS_ALLOWED_ORIGINS", mode="before")
    @classmethod
    def parse_cors_origins(cls, v):
        if v is None or isinstance(v, list):
            return v
        if isinstance(v, str):
            s=v.strip()
            if not s:
                return []
            if s.startswith("["):
                import json
                return json.loads(s)
            return [item.strip() for item in s.split(",") if item.strip()]
        return v

    @field_validator("APP_ENV")
    @classmethod
    def validate_env(cls, v: str) -> str:
        """Validate environment name."""
        allowed = {"development", "testing", "staging", "production"}
        if v not in allowed:
            raise ValueError(f"APP_ENV must be one of {allowed}, got {v}")
        return v

    @field_validator("SECRET_KEY")
    @classmethod
    def validate_secret_key(cls, v: str, info) -> str:
        """Validate SECRET_KEY for production environments."""
        app_env = info.data.get("APP_ENV", "development")
        
        if app_env == "production":
            if not v or v == "CHANGE_ME_IN_PRODUCTION":
                raise ValueError(
                    "SECRET_KEY must be changed from default in production environment"
                )
            if len(v.encode("utf-8")) < 32:
                raise ValueError(
                    f"SECRET_KEY must be at least 32 bytes in production, got {len(v)}"
                )
        elif app_env in ("development", "testing"):
            if v == "CHANGE_ME_IN_PRODUCTION":
                import secrets
                v = secrets.token_hex(32)
        
        return v

    @field_validator("AUTH_TOKEN_EXPIRE_MINUTES")
    @classmethod
    def validate_token_expiry(cls, v: int) -> int:
        """Validate token expiry."""
        if v < 1:
            raise ValueError("AUTH_TOKEN_EXPIRE_MINUTES must be at least 1")
        return v


@lru_cache()
def get_settings() -> Settings:
    """Get cached settings instance."""
    return Settings()
