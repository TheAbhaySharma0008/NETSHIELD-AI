"""Response recommendation database model."""

from datetime import datetime, timezone
from sqlalchemy import Column, String, Float, Boolean, DateTime, Text, JSON, Uuid
import uuid

from backend.app.database.models.base import Base


class ResponseRecommendation(Base):
    """Response recommendation for incident response."""
    
    __tablename__ = "response_recommendations"
    
    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    incident_id = Column(Uuid(as_uuid=True), nullable=True, index=True)
    execution_id = Column(Uuid(as_uuid=True), nullable=True, index=True)
    
    # Recommendation details
    action = Column(String(100), nullable=False)
    reason = Column(Text, nullable=False)
    severity = Column(String(20), nullable=False)
    confidence = Column(Float, nullable=False)
    
    # Approval status
    requires_human_approval = Column(Boolean, nullable=False, default=False)
    policy_status = Column(String(20), nullable=False)  # ALLOW, DENY, REQUIRES_APPROVAL
    approval_status = Column(String(20), nullable=False, default="PENDING")  # PENDING, APPROVED, REJECTED
    
    # Metadata
    recommendation_metadata = Column("metadata", JSON, nullable=True)
    
    # Timestamps
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    reviewed_at = Column(DateTime(timezone=True), nullable=True)
    reviewed_by = Column(String(255), nullable=True)
    review_notes = Column(Text, nullable=True)
    
    def __init__(self, **kwargs):
        """Initialize response recommendation model."""
        if "metadata" in kwargs:
            kwargs["recommendation_metadata"] = kwargs.pop("metadata")
        for key in ("id", "incident_id", "execution_id"):
            val = kwargs.get(key)
            if isinstance(val, str):
                try:
                    kwargs[key] = uuid.UUID(val)
                except (ValueError, AttributeError):
                    pass
        super().__init__(**kwargs)

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "id": str(self.id),
            "incident_id": str(self.incident_id) if self.incident_id else None,
            "execution_id": str(self.execution_id) if self.execution_id else None,
            "action": self.action,
            "reason": self.reason,
            "severity": self.severity,
            "confidence": self.confidence,
            "requires_human_approval": self.requires_human_approval,
            "policy_status": self.policy_status,
            "approval_status": self.approval_status,
            "metadata": self.recommendation_metadata,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "reviewed_at": self.reviewed_at.isoformat() if self.reviewed_at else None,
            "reviewed_by": self.reviewed_by,
            "review_notes": self.review_notes,
        }
