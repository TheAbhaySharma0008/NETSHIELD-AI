"""Correlation database models."""

from datetime import datetime
from typing import Optional, List, Dict, Any
from sqlalchemy import (
    Column,
    String,
    DateTime,
    Integer,
    Float,
    JSON,
    ForeignKey,
    Index,
    Text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import relationship

from backend.app.database.models.base import BaseModel
from backend.app.correlation.enums import CorrelationStatus, RelationshipType


class CorrelationGroupModel(BaseModel):
    """Database model for correlation groups."""
    
    __tablename__ = "correlation_groups"
    
    # Core fields
    group_id = Column(String(36), nullable=False, unique=True, index=True)
    status = Column(String(20), nullable=False, default=CorrelationStatus.OPEN.value)
    
    # Summary
    event_count = Column(Integer, nullable=False, default=0)
    first_event_time = Column(DateTime(timezone=True), nullable=True)
    last_event_time = Column(DateTime(timezone=True), nullable=True)
    primary_source_ip = Column(String(45), nullable=True, index=True)
    primary_destination_ip = Column(String(45), nullable=True, index=True)
    
    # Correlation metadata
    correlation_types = Column(JSON().with_variant(JSONB, "postgresql"), nullable=True)
    correlation_score = Column(Float, nullable=False, default=0.0)
    reason_codes = Column(JSON().with_variant(JSONB, "postgresql"), nullable=True)
    
    # Attack progression
    attack_stages = Column(JSON().with_variant(JSONB, "postgresql"), nullable=True)
    highest_stage = Column(String(50), nullable=True)
    
    # Additional data
    metadata_json = Column(JSON().with_variant(JSONB, "postgresql"), nullable=True)
    
    # Relationships
    relationships = relationship("CorrelationRelationshipModel", back_populates="group")
    event_memberships = relationship("CorrelationEventMembershipModel", back_populates="group")
    
    __table_args__ = (
        Index("ix_correlation_groups_status_updated", "status", "updated_at"),
        Index("ix_correlation_groups_source_ip_status", "primary_source_ip", "status"),
        Index("ix_correlation_groups_dest_ip_status", "primary_destination_ip", "status"),
    )
    
    def to_domain(self, include_relationships: bool = True):
        """Convert to domain model."""
        from backend.app.correlation.models import CorrelationGroup
        from backend.app.correlation.enums import CorrelationStatus, CorrelationType, AttackStage
        
        group = CorrelationGroup(
            id=self.group_id,
            created_at=self.created_at,
            updated_at=self.updated_at,
            status=CorrelationStatus(self.status),
            event_count=self.event_count,
            # SQLite returns naive datetimes; events carry UTC-aware ones, and
            # comparing the two raised TypeError, so correlation silently failed.
            first_event_time=_as_utc(self.first_event_time),
            last_event_time=_as_utc(self.last_event_time),
            primary_source_ip=self.primary_source_ip,
            primary_destination_ip=self.primary_destination_ip,
            correlation_score=self.correlation_score,
            reason_codes=self.reason_codes or [],
            metadata=self.metadata_json or {},
        )
        
        # Convert lists
        if self.correlation_types:
            group.correlation_types = [CorrelationType(t) for t in self.correlation_types]
        if self.attack_stages:
            group.attack_stages = [AttackStage(s) for s in self.attack_stages]
        if self.highest_stage:
            group.highest_stage = AttackStage(self.highest_stage)

        # Members come from the membership table only. (A relationship can point
        # at an event in another group, so it must not make that event a member.)
        event_ids = []
        for m in sorted(self.event_memberships or [], key=lambda m: _as_utc(m.added_at) or _as_utc(self.created_at)):
            if m.event_id not in event_ids:
                event_ids.append(m.event_id)
        group.event_ids = event_ids
        # Older groups recorded their size but not every membership; keep the
        # larger of the two so the count shown is not understated.
        group.event_count = max(self.event_count or 0, len(event_ids))
        # Relationships are many; load them only when a caller needs them
        # (the detail and relationships pages), not on every correlation pass.
        if include_relationships:
            group.relationships = [r.to_domain() for r in (self.relationships or [])]

        return group
    
    @classmethod
    def from_domain(cls, group):
        """Create database model from domain."""
        return cls(
            id=group.id,
            group_id=group.id,
            status=group.status.value,
            event_count=group.event_count,
            first_event_time=group.first_event_time,
            last_event_time=group.last_event_time,
            primary_source_ip=group.primary_source_ip,
            primary_destination_ip=group.primary_destination_ip,
            correlation_types=[t.value for t in group.correlation_types],
            correlation_score=group.correlation_score,
            reason_codes=group.reason_codes,
            attack_stages=[s.value for s in group.attack_stages],
            highest_stage=group.highest_stage.value if group.highest_stage else None,
            metadata_json=group.metadata,
            created_at=group.created_at,
            updated_at=group.updated_at,
        )


class CorrelationRelationshipModel(BaseModel):
    """Database model for correlation relationships."""
    
    __tablename__ = "correlation_relationships"
    
    # Core fields
    relationship_id = Column(String(36), nullable=False, unique=True, index=True)
    group_id = Column(String(36), ForeignKey("correlation_groups.id"), nullable=False, index=True)
    source_event_id = Column(String(36), nullable=False, index=True)
    target_event_id = Column(String(36), nullable=False, index=True)
    relationship_type = Column(String(50), nullable=False, index=True)
    
    # Description
    reason = Column(Text, nullable=False)
    rule_version = Column(String(20), nullable=False, default="1.0")
    evidence = Column(JSON().with_variant(JSONB, "postgresql"), nullable=True)
    correlation_score = Column(Float, nullable=False, default=0.0)
    
    # Relationships
    group = relationship("CorrelationGroupModel", back_populates="relationships")
    
    __table_args__ = (
        Index("ix_relationships_event_pair", "source_event_id", "target_event_id"),
        Index("ix_relationships_type_score", "relationship_type", "correlation_score"),
    )
    
    def to_domain(self):
        """Convert to domain model."""
        from backend.app.correlation.models import CorrelationRelationship
        from backend.app.correlation.enums import RelationshipType
        
        return CorrelationRelationship(
            id=self.relationship_id,
            source_event_id=self.source_event_id,
            target_event_id=self.target_event_id,
            relationship_type=RelationshipType(self.relationship_type),
            reason=self.reason,
            rule_version=self.rule_version,
            evidence=self.evidence or {},
            created_at=self.created_at,
            correlation_score=self.correlation_score,
        )
    
    @classmethod
    def from_domain(cls, group_id: str, relationship):
        """Create database model from domain."""
        return cls(
            id=relationship.id,
            relationship_id=relationship.id,
            group_id=group_id,
            source_event_id=relationship.source_event_id,
            target_event_id=relationship.target_event_id,
            relationship_type=relationship.relationship_type.value,
            reason=relationship.reason,
            rule_version=relationship.rule_version,
            evidence=relationship.evidence,
            correlation_score=relationship.correlation_score,
            created_at=relationship.created_at,
        )


class CorrelationEventMembershipModel(BaseModel):
    """Database model for event membership in correlation groups."""
    
    __tablename__ = "correlation_event_memberships"
    
    # Core fields
    group_id = Column(String(36), ForeignKey("correlation_groups.id"), nullable=False, index=True)
    event_id = Column(String(36), nullable=False, index=True)
    added_at = Column(DateTime(timezone=True), nullable=False)
    role = Column(String(50), nullable=True)
    
    # Relationships
    group = relationship("CorrelationGroupModel", back_populates="event_memberships")
    
    __table_args__ = (
        Index("ix_memberships_group_event", "group_id", "event_id", unique=True),
        Index("ix_memberships_event_added", "event_id", "added_at"),
    )
    
    def to_domain(self):
        """Convert to domain model."""
        from backend.app.correlation.models import CorrelationEventMembership
        
        return CorrelationEventMembership(
            event_id=self.event_id,
            added_at=self.added_at,
            role=self.role,
        )
    
    @classmethod
    def from_domain(cls, group_id: str, membership):
        """Create database model from domain."""
        return cls(
            id=f"{group_id}_{membership.event_id}",
            group_id=group_id,
            event_id=membership.event_id,
            added_at=membership.added_at,
            role=membership.role,
        )


def _as_utc(value):
    """Return *value* as a timezone-aware UTC datetime (None stays None)."""
    from datetime import timezone
    if value is None or value.tzinfo is not None:
        return value
    return value.replace(tzinfo=timezone.utc)
