"""User domain models."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional, List
from uuid import uuid4

from backend.app.core.permissions import Role


@dataclass
class User:
    """User domain model."""
    
    id: str = field(default_factory=lambda: str(uuid4()))
    username: str = ""
    email: str = ""
    password_hash: str = ""
    role: Role = Role.ANALYST
    is_active: bool = True
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_login_at: Optional[datetime] = None
    failed_login_count: int = 0
    locked_until: Optional[datetime] = None
    deleted_at: Optional[datetime] = None
    
    def __post_init__(self):
        """Validate user."""
        if self.username and len(self.username) < 3:
            raise ValueError("Username must be at least 3 characters")
        if self.email and "@" not in self.email:
            raise ValueError("Invalid email format")
        if self.failed_login_count < 0:
            raise ValueError("Failed login count cannot be negative")
    
    def is_locked(self) -> bool:
        """Check if user account is locked."""
        if not self.locked_until:
            return False
        return datetime.now(timezone.utc) < self.locked_until
    
    def is_deleted(self) -> bool:
        """Check if user is deleted."""
        return self.deleted_at is not None
    
    def can_authenticate(self) -> bool:
        """Check if user can attempt authentication."""
        return self.is_active and not self.is_deleted() and not self.is_locked()
    
    def to_dict(self) -> dict:
        """Convert to dictionary (safe for API)."""
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "role": self.role.value,
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "last_login_at": self.last_login_at.isoformat() if self.last_login_at else None,
            "is_locked": self.is_locked(),
        }
