"""User database model."""

from datetime import datetime
from typing import Optional
from sqlalchemy import Column, String, DateTime, Integer, Boolean, Index, Text
from sqlalchemy.dialects.postgresql import JSONB

from backend.app.database.models.base import BaseModel
from backend.app.core.permissions import Role


class UserModel(BaseModel):
    """Database model for users."""
    
    __tablename__ = "users"
    
    # Core identity
    username = Column(String(50), nullable=False, unique=True, index=True)
    email = Column(String(100), nullable=False, unique=True, index=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), nullable=False, default=Role.ANALYST.value)
    is_active = Column(Boolean, nullable=False, default=True)
    
    # Login tracking
    last_login_at = Column(DateTime(timezone=True), nullable=True)
    failed_login_count = Column(Integer, nullable=False, default=0)
    locked_until = Column(DateTime(timezone=True), nullable=True)
    
    # Soft delete
    deleted_at = Column(DateTime(timezone=True), nullable=True)
    
    __table_args__ = (
        Index("ix_users_role_active", "role", "is_active"),
        Index("ix_users_username_role", "username", "role"),
    )
    
    def to_domain(self):
        """Convert to domain model."""
        from backend.app.domain.users.models import User
        
        return User(
            id=self.id,
            username=self.username,
            email=self.email,
            password_hash=self.password_hash,
            role=Role(self.role),
            is_active=self.is_active,
            created_at=self.created_at,
            updated_at=self.updated_at,
            last_login_at=self.last_login_at,
            failed_login_count=self.failed_login_count,
            locked_until=self.locked_until,
            deleted_at=self.deleted_at,
        )
    
    @classmethod
    def from_domain(cls, user):
        """Create database model from domain."""
        return cls(
            id=user.id,
            username=user.username,
            email=user.email,
            password_hash=user.password_hash,
            role=user.role.value,
            is_active=user.is_active,
            created_at=user.created_at,
            updated_at=user.updated_at,
            last_login_at=user.last_login_at,
            failed_login_count=user.failed_login_count,
            locked_until=user.locked_until,
            deleted_at=user.deleted_at,
        )
