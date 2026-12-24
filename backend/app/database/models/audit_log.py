"""Audit log database model."""

from datetime import datetime
from typing import Optional
from sqlalchemy import Column, String, DateTime, Integer, Boolean, Index, Text, JSON
from sqlalchemy.dialects.postgresql import JSONB

from backend.app.database.models.base import BaseModel
from backend.app.domain.audit.models import ActorType, AuditOutcome


class AuditLogModel(BaseModel):
    """Database model for audit logs."""
    
    __tablename__ = "audit_logs"
    
    # Core fields
    timestamp = Column(DateTime(timezone=True), nullable=False, index=True)
    actor_user_id = Column(String(36), nullable=True, index=True)
    actor_type = Column(String(20), nullable=False, default=ActorType.SYSTEM.value)
    actor_username = Column(String(50), nullable=True)
    action = Column(String(255), nullable=False, index=True)
    resource_type = Column(String(100), nullable=False, index=True)
    resource_id = Column(String(36), nullable=True, index=True)
    outcome = Column(String(20), nullable=False, default=AuditOutcome.SUCCESS.value)
    source_ip = Column(String(45), nullable=True)
    request_id = Column(String(36), nullable=True, index=True)
    details = Column(JSON().with_variant(JSONB, "postgresql"), nullable=True)
    
    __table_args__ = (
        Index("ix_audit_logs_actor_action", "actor_user_id", "action"),
        Index("ix_audit_logs_resource_outcome", "resource_type", "outcome"),
        Index("ix_audit_logs_timestamp_actor", "timestamp", "actor_user_id"),
    )
    
    def to_domain(self):
        """Convert to domain model."""
        from backend.app.domain.audit.models import AuditLog, ActorType, AuditOutcome
        
        return AuditLog(
            id=self.id,
            timestamp=self.timestamp,
            actor_user_id=self.actor_user_id,
            actor_type=ActorType(self.actor_type),
            actor_username=self.actor_username,
            action=self.action,
            resource_type=self.resource_type,
            resource_id=self.resource_id,
            outcome=AuditOutcome(self.outcome),
            source_ip=self.source_ip,
            request_id=self.request_id,
            details=self.details or {},
            created_at=self.created_at,
        )
    
    @classmethod
    def from_domain(cls, log):
        """Create database model from domain."""
        return cls(
            id=log.id,
            timestamp=log.timestamp,
            actor_user_id=log.actor_user_id,
            actor_type=log.actor_type.value,
            actor_username=log.actor_username,
            action=log.action,
            resource_type=log.resource_type,
            resource_id=log.resource_id,
            outcome=log.outcome.value,
            source_ip=log.source_ip,
            request_id=log.request_id,
            details=log.details,
            created_at=log.created_at,
        )
