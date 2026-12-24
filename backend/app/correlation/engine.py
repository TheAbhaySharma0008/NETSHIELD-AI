"""Correlation engine."""

from typing import List, Optional, Dict, Any, Set
from datetime import datetime, timedelta, timezone

from backend.app.domain.events import SecurityEvent
from backend.app.correlation.models import CorrelationGroup, CorrelationRelationship
from backend.app.correlation.rules import CorrelationRule
from backend.app.correlation.enums import RelationshipType, CorrelationStatus, get_attack_stage
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class CorrelationEngine:
    """
    Correlation engine for security events.
    
    Applies correlation rules to find relationships between events.
    """
    
    def __init__(self, rules: Optional[List[CorrelationRule]] = None):
        """
        Initialize correlation engine.
        
        Args:
            rules: List of correlation rules to apply
        """
        self.rules = rules or []
        self._stats = {
            "events_processed": 0,
            "relationships_created": 0,
            "groups_created": 0,
            "groups_updated": 0,
            "errors": 0,
        }
    
    def add_rule(self, rule: CorrelationRule) -> None:
        """Add a correlation rule."""
        self.rules.append(rule)
        # Sort by priority (lower = higher priority)
        self.rules.sort(key=lambda r: r.priority)
    
    def correlate(
        self,
        event: SecurityEvent,
        candidates: List[SecurityEvent],
        existing_groups: Optional[List[CorrelationGroup]] = None,
    ) -> List[CorrelationRelationship]:
        """
        Correlate a new event with candidates.
        
        Args:
            event: New event to correlate
            candidates: Candidate events to check
            existing_groups: Existing open correlation groups
            
        Returns:
            List[CorrelationRelationship]: Found relationships
        """
        self._stats["events_processed"] += 1
        
        all_relationships = []
        enabled_rules = [r for r in self.rules if r.enabled]
        
        for rule in enabled_rules:
            try:
                relationships = rule.evaluate(event, candidates)
                if relationships:
                    logger.debug(
                        "Rule produced relationships",
                        rule=rule.name,
                        count=len(relationships),
                        event_id=event.event_id,
                    )
                    all_relationships.extend(relationships)
            except Exception as e:
                self._stats["errors"] += 1
                logger.error(
                    "Rule evaluation failed",
                    rule=rule.name,
                    error=str(e),
                    exc_info=True,
                )
                continue
        
        # De-duplicate relationships
        unique_relationships = self._deduplicate_relationships(all_relationships)
        self._stats["relationships_created"] += len(unique_relationships)
        
        # Update existing groups if provided
        if existing_groups:
            self._update_existing_groups(event, unique_relationships, existing_groups)
        
        return unique_relationships
    
    def create_group(
        self,
        event: SecurityEvent,
        relationships: List[CorrelationRelationship],
    ) -> CorrelationGroup:
        """
        Create a new correlation group from relationships.
        
        Args:
            event: Primary event
            relationships: Relationships found
            
        Returns:
            CorrelationGroup: New correlation group
        """
        group = CorrelationGroup()
        group.add_event(
            event_id=event.event_id,
            event_timestamp=event.event_timestamp,
            source_ip=event.source_ip,
            destination_ip=event.destination_ip,
        )
        
        for rel in relationships:
            group.add_relationship(rel)
            # Add the related event only when the link implies a shared IP
            # (same source, same destination, or the same-source frequency
            # rule). A time-only or progression link records the relationship
            # but must not make another attacker's event a member.
            if rel.relationship_type not in _IP_LINKED:
                continue
            if rel.source_event_id not in group.event_ids:
                group.add_event(
                    event_id=rel.source_event_id,
                    event_timestamp=rel.created_at,
                    source_ip=None,  # We don't have full event info here
                    destination_ip=None,
                )
        
        # Add attack stage
        stage = get_attack_stage(event.event_type.value, event.detector)
        if stage:
            group.add_attack_stage(stage)
        
        # Add reason codes
        group.reason_codes = self._generate_reason_codes(relationships)
        
        self._stats["groups_created"] += 1
        
        return group
    
    def update_group(
        self,
        group: CorrelationGroup,
        event: SecurityEvent,
        relationships: List[CorrelationRelationship],
    ) -> CorrelationGroup:
        """
        Update an existing correlation group.
        
        Args:
            group: Existing group to update
            event: New event to add
            relationships: New relationships
            
        Returns:
            CorrelationGroup: Updated group
        """
        # Check if event already in group
        if event.event_id in group.event_ids:
            return group
        
        # Add event to group
        group.add_event(
            event_id=event.event_id,
            event_timestamp=event.event_timestamp,
            source_ip=event.source_ip,
            destination_ip=event.destination_ip,
        )
        
        # Add new relationships
        for rel in relationships:
            group.add_relationship(rel)
        
        # Update attack stage
        stage = get_attack_stage(event.event_type.value, event.detector)
        if stage:
            group.add_attack_stage(stage)
        
        # Update reason codes
        new_codes = self._generate_reason_codes(relationships)
        for code in new_codes:
            if code not in group.reason_codes:
                group.reason_codes.append(code)
        
        # A group that has just absorbed an event stays open so later related
        # events can still join it (previously it was left as UPDATING, which
        # the open-group query skips, so every update froze the group).
        group.status = CorrelationStatus.OPEN
        
        self._stats["groups_updated"] += 1
        
        return group
    
    def _deduplicate_relationships(
        self,
        relationships: List[CorrelationRelationship],
    ) -> List[CorrelationRelationship]:
        """Remove duplicate relationships."""
        seen = set()
        unique = []
        
        for rel in relationships:
            key = (rel.source_event_id, rel.target_event_id, rel.relationship_type.value)
            if key not in seen:
                seen.add(key)
                unique.append(rel)
        
        return unique
    
    def _update_existing_groups(
        self,
        event: SecurityEvent,
        relationships: List[CorrelationRelationship],
        existing_groups: List[CorrelationGroup],
    ) -> None:
        """Update existing groups with new relationships."""
        # Find groups that contain related events
        related_event_ids = set()
        for rel in relationships:
            related_event_ids.add(rel.source_event_id)
            related_event_ids.add(rel.target_event_id)
        
        for group in existing_groups:
            if group.status != CorrelationStatus.OPEN:
                continue

            # Same rule as CorrelationService._find_existing_group: an event joins
            # a group only if it shares a source or destination IP with it. A
            # time-only relationship must not pull another attacker's events in.
            shares_ip = (
                (event.source_ip and event.source_ip == group.primary_source_ip)
                or (event.destination_ip and event.destination_ip == group.primary_destination_ip)
            )
            if not shares_ip:
                continue
            
            # Check if group contains any related event
            intersection = set(group.event_ids) & related_event_ids
            if intersection:
                # Filter relationships that are relevant to this group
                relevant_rels = [
                    rel for rel in relationships
                    if rel.source_event_id in group.event_ids
                    or rel.target_event_id in group.event_ids
                ]
                if relevant_rels:
                    self.update_group(group, event, relevant_rels)
    
    def _generate_reason_codes(
        self,
        relationships: List[CorrelationRelationship],
    ) -> List[str]:
        """Generate reason codes from relationships."""
        codes = []
        rel_types = {}
        
        for rel in relationships:
            rel_type = rel.relationship_type.value
            rel_types[rel_type] = rel_types.get(rel_type, 0) + 1
        
        for rel_type, count in rel_types.items():
            if count >= 2:
                codes.append(f"MULTIPLE_{rel_type}")
            else:
                codes.append(rel_type)
        
        if len(relationships) >= 5:
            codes.append("HIGH_RELATIONSHIP_COUNT")
        
        return codes
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get engine statistics."""
        return {
            **self._stats,
            "enabled_rules": len([r for r in self.rules if r.enabled]),
            "total_rules": len(self.rules),
        }


# Relationship types that imply the two events share a source or destination IP.
_IP_LINKED = {
    RelationshipType.SAME_SOURCE,
    RelationshipType.SAME_DESTINATION,
    RelationshipType.SAME_SOURCE_DESTINATION,
    RelationshipType.FREQUENCY_BASED,
}
