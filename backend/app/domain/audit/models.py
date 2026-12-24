"""Audit domain models."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional, Dict, Any
from enum import Enum
from uuid import uuid4


class ActorType(str, Enum):
    """Type of actor performing an action."""
    
    USER = "USER"
    SERVICE = "SERVICE"
    SYSTEM = "SYSTEM"
    AGENT = "AGENT"


class AuditOutcome(str, Enum):
    """Outcome of an audited action."""
    
    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"
    DENIED = "DENIED"


@dataclass
class AuditLog:
    """Audit log entry domain model."""
    
    id: str = field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    actor_user_id: Optional[str] = None
    actor_type: ActorType = ActorType.SYSTEM
    actor_username: Optional[str] = None
    action: str = ""
    resource_type: str = ""
    resource_id: Optional[str] = None
    outcome: AuditOutcome = AuditOutcome.SUCCESS
    source_ip: Optional[str] = None
    request_id: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    def __post_init__(self):
        """Validate audit log."""
        if len(self.action) > 255:
            raise ValueError("Action too long")
        if len(self.resource_type) > 100:
            raise ValueError("Resource type too long")
    
    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat(),
            "actor_user_id": self.actor_user_id,
            "actor_type": self.actor_type.value,
            "actor_username": self.actor_username,
            "action": self.action,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "outcome": self.outcome.value,
            "source_ip": self.source_ip,
            "request_id": self.request_id,
            "details": self.details,
            "created_at": self.created_at.isoformat(),
        }
