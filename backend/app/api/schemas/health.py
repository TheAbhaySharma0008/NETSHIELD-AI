"""Health check schemas."""

from pydantic import BaseModel, Field, field_validator


class HealthResponse(BaseModel):
    """Health check response."""
    
    status: str = Field(..., description="Service status")
    service: str = Field(..., description="Service name")
    version: str = Field(..., description="Service version")
    
    @field_validator("status")
    @classmethod
    def validate_status(cls, v: str) -> str:
        """Validate status value."""
        allowed = {"ok", "degraded", "unavailable"}
        if v not in allowed:
            raise ValueError(f"Status must be one of {allowed}")
        return v
    
    class Config:
        json_schema_extra = {
            "example": {
                "status": "ok",
                "service": "netshield-ai",
                "version": "0.1.0"
            }
        }
