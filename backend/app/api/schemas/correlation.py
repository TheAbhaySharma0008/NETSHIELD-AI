"""Correlation API schemas."""

from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field

from backend.app.correlation.enums import CorrelationStatus, CorrelationType, RelationshipType, AttackStage


class CorrelationRelationshipResponse(BaseModel):
    """Response schema for correlation relationship."""
    
    id: str
    source_event_id: str
    target_event_id: str
    relationship_type: str
    reason: str
    rule_version: str
    evidence: Dict[str, Any]
    created_at: datetime
    correlation_score: float
    
    @classmethod
    def from_domain(cls, relationship):
        """Convert domain to response."""
        return cls(
            id=relationship.id,
            source_event_id=relationship.source_event_id,
            target_event_id=relationship.target_event_id,
            relationship_type=relationship.relationship_type.value,
            reason=relationship.reason,
            rule_version=relationship.rule_version,
            evidence=relationship.evidence,
            created_at=relationship.created_at,
            correlation_score=relationship.correlation_score,
        )


class CorrelationGroupResponse(BaseModel):
    """Response schema for correlation group."""
    
    id: str
    created_at: datetime
    updated_at: datetime
    status: str
    event_count: int
    primary_source_ip: Optional[str]
    primary_destination_ip: Optional[str]
    correlation_types: List[str]
    correlation_score: float
    reason_codes: List[str]
    attack_stages: List[str]
    highest_stage: Optional[str]
    
    @classmethod
    def from_domain(cls, group):
        """Convert domain to response."""
        return cls(
            id=group.id,
            created_at=group.created_at,
            updated_at=group.updated_at,
            status=group.status.value,
            event_count=group.event_count,
            primary_source_ip=group.primary_source_ip,
            primary_destination_ip=group.primary_destination_ip,
            correlation_types=[t.value for t in group.correlation_types],
            correlation_score=group.correlation_score,
            reason_codes=group.reason_codes,
            attack_stages=[s.value for s in group.attack_stages],
            highest_stage=group.highest_stage.value if group.highest_stage else None,
        )


class CorrelationGroupDetailResponse(CorrelationGroupResponse):
    """Detailed response schema for correlation group with events."""
    
    event_ids: List[str]
    relationships: List[CorrelationRelationshipResponse]
    first_event_time: Optional[datetime]
    last_event_time: Optional[datetime]
    metadata: Dict[str, Any]
    
    @classmethod
    def from_domain(cls, group, events=None):
        """Convert domain to response."""
        # Build the base fields with the parent class itself; super().from_domain
        # would instantiate this detail class and fail on its required fields.
        base = CorrelationGroupResponse.from_domain(group)
        
        return cls(
            **base.model_dump(),
            event_ids=group.event_ids,
            relationships=[CorrelationRelationshipResponse.from_domain(r) for r in group.relationships],
            first_event_time=group.first_event_time,
            last_event_time=group.last_event_time,
            metadata=group.metadata,
        )


class CorrelationGroupListResponse(BaseModel):
    """Response schema for list of correlation groups."""
    
    items: List[CorrelationGroupResponse]
    total: int
    limit: int
    offset: int
