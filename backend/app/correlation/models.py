"""Correlation domain models."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
from uuid import uuid4

from backend.app.correlation.enums import (
    CorrelationStatus,
    CorrelationType,
    RelationshipType,
    AttackStage,
)


@dataclass
class CorrelationRelationship:
    """Relationship between two security events."""
    
    id: str = field(default_factory=lambda: str(uuid4()))
    source_event_id: str = ""
    target_event_id: str = ""
    relationship_type: RelationshipType = RelationshipType.SAME_SOURCE
    reason: str = ""
    rule_version: str = "1.0"
    evidence: Dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    correlation_score: float = 0.0
    
    def __post_init__(self):
        """Validate relationship."""
        if self.source_event_id == self.target_event_id:
            raise ValueError("Cannot relate an event to itself")
        if self.correlation_score < 0.0 or self.correlation_score > 1.0:
            raise ValueError("Correlation score must be between 0.0 and 1.0")
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "source_event_id": self.source_event_id,
            "target_event_id": self.target_event_id,
            "relationship_type": self.relationship_type.value,
            "reason": self.reason,
            "rule_version": self.rule_version,
            "evidence": self.evidence,
            "created_at": self.created_at.isoformat(),
            "correlation_score": self.correlation_score,
        }


@dataclass
class CorrelationEventMembership:
    """Membership of an event in a correlation group."""
    
    event_id: str
    added_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    relationship_ids: List[str] = field(default_factory=list)
    role: Optional[str] = None


@dataclass
class CorrelationGroup:
    """Group of correlated security events."""
    
    id: str = field(default_factory=lambda: str(uuid4()))
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    status: CorrelationStatus = CorrelationStatus.OPEN
    
    # Core attributes
    event_ids: List[str] = field(default_factory=list)
    relationships: List[CorrelationRelationship] = field(default_factory=list)
    
    # Summary
    event_count: int = 0
    first_event_time: Optional[datetime] = None
    last_event_time: Optional[datetime] = None
    primary_source_ip: Optional[str] = None
    primary_destination_ip: Optional[str] = None
    
    # Correlation metadata
    correlation_types: List[CorrelationType] = field(default_factory=list)
    correlation_score: float = 0.0
    reason_codes: List[str] = field(default_factory=list)
    
    # Attack progression
    attack_stages: List[AttackStage] = field(default_factory=list)
    highest_stage: Optional[AttackStage] = None
    
    # Additional data
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def __post_init__(self):
        """Validate group."""
        if self.correlation_score < 0.0 or self.correlation_score > 1.0:
            raise ValueError("Correlation score must be between 0.0 and 1.0")
        if self.event_count != len(self.event_ids):
            self.event_count = len(self.event_ids)
    
    def add_event(
        self,
        event_id: str,
        event_timestamp: datetime,
        source_ip: Optional[str],
        destination_ip: Optional[str],
    ) -> None:
        """Add event to group."""
        if event_id in self.event_ids:
            return
        
        self.event_ids.append(event_id)
        self.event_count = len(self.event_ids)
        
        # Update time range
        if self.first_event_time is None or event_timestamp < self.first_event_time:
            self.first_event_time = event_timestamp
        if self.last_event_time is None or event_timestamp > self.last_event_time:
            self.last_event_time = event_timestamp
        
        # Update primary IPs
        if source_ip and not self.primary_source_ip:
            self.primary_source_ip = source_ip
        if destination_ip and not self.primary_destination_ip:
            self.primary_destination_ip = destination_ip
        
        self.updated_at = datetime.now(timezone.utc)
    
    def add_relationship(self, relationship: CorrelationRelationship) -> None:
        """Add relationship to group."""
        if relationship.id in [r.id for r in self.relationships]:
            return
        
        self.relationships.append(relationship)
        
        # Update correlation types
        rel_type = relationship.relationship_type
        mapped_type = self._map_relationship_to_correlation_type(rel_type)
        if mapped_type not in self.correlation_types:
            self.correlation_types.append(mapped_type)
        
        # Update correlation score (simple average)
        self.relationships = self.relationships
        total_score = sum(r.correlation_score for r in self.relationships)
        self.correlation_score = total_score / len(self.relationships) if self.relationships else 0.0
        
        self.updated_at = datetime.now(timezone.utc)
    
    def _map_relationship_to_correlation_type(
        self,
        rel_type: RelationshipType,
    ) -> CorrelationType:
        """Map relationship type to correlation type."""
        mapping = {
            RelationshipType.SAME_SOURCE: CorrelationType.SAME_SOURCE,
            RelationshipType.SAME_DESTINATION: CorrelationType.SAME_DESTINATION,
            RelationshipType.SAME_SOURCE_DESTINATION: CorrelationType.SAME_SOURCE_DESTINATION,
            RelationshipType.TEMPORAL_SEQUENCE: CorrelationType.TEMPORAL,
            RelationshipType.ATTACK_PROGRESSION: CorrelationType.ATTACK_PROGRESSION,
            RelationshipType.FREQUENCY_BASED: CorrelationType.FREQUENCY,
            RelationshipType.DETECTOR_AGREEMENT: CorrelationType.MULTI_DETECTOR,
            RelationshipType.HISTORICAL_REPEAT: CorrelationType.HISTORICAL,
        }
        return mapping.get(rel_type, CorrelationType.TEMPORAL)
    
    def add_attack_stage(self, stage: AttackStage) -> None:
        """Add attack stage to group."""
        if stage not in self.attack_stages:
            self.attack_stages.append(stage)
        
        # Update highest stage based on severity order
        stage_order = [
            AttackStage.UNKNOWN,
            AttackStage.RECONNAISSANCE,
            AttackStage.SCANNING,
            AttackStage.INITIAL_ACCESS,
            AttackStage.CREDENTIAL_ATTACK,
            AttackStage.EXPLOITATION,
            AttackStage.LATERAL_MOVEMENT,
            AttackStage.COMMAND_AND_CONTROL,
            AttackStage.EXFILTRATION,
            AttackStage.IMPACT,
        ]
        
        current_index = stage_order.index(self.highest_stage) if self.highest_stage in stage_order else -1
        new_index = stage_order.index(stage) if stage in stage_order else -1
        
        if new_index > current_index:
            self.highest_stage = stage
        
        self.updated_at = datetime.now(timezone.utc)
    
    def close(self) -> None:
        """Close the correlation group."""
        self.status = CorrelationStatus.CLOSED
        self.updated_at = datetime.now(timezone.utc)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "status": self.status.value,
            "event_count": self.event_count,
            "event_ids": self.event_ids,
            "relationships": [r.to_dict() for r in self.relationships],
            "first_event_time": self.first_event_time.isoformat() if self.first_event_time else None,
            "last_event_time": self.last_event_time.isoformat() if self.last_event_time else None,
            "primary_source_ip": self.primary_source_ip,
            "primary_destination_ip": self.primary_destination_ip,
            "correlation_types": [t.value for t in self.correlation_types],
            "correlation_score": self.correlation_score,
            "reason_codes": self.reason_codes,
            "attack_stages": [s.value for s in self.attack_stages],
            "highest_stage": self.highest_stage.value if self.highest_stage else None,
            "metadata": self.metadata,
        }
    
    def __getitem__(self, key: str):
        val = getattr(self, key)
        if hasattr(val, "value"):
            return val.value
        return val
