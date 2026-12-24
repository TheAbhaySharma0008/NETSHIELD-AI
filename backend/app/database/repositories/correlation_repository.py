"""Correlation repository."""

from typing import Optional, List, Tuple
from sqlalchemy.orm import Session
from sqlalchemy import and_, or_, desc, func

from backend.app.database.models.correlation import (
    CorrelationGroupModel,
    CorrelationRelationshipModel,
    CorrelationEventMembershipModel,
)
from backend.app.correlation.models import CorrelationGroup, CorrelationRelationship
from backend.app.correlation.enums import CorrelationStatus
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class CorrelationRepository:
    """Repository for correlation persistence."""
    
    def __init__(self, session: Session):
        """Initialize repository with database session."""
        self.session = session
    
    def save_group(self, group: CorrelationGroup) -> CorrelationGroup:
        """
        Save correlation group.
        
        Args:
            group: Correlation group to save
            
        Returns:
            CorrelationGroup: Saved group
        """
        # Check if group exists
        model = self.session.query(CorrelationGroupModel).filter(
            CorrelationGroupModel.group_id == group.id
        ).first()
        
        if model:
            # Update existing
            model.status = group.status.value
            model.event_count = group.event_count
            model.first_event_time = group.first_event_time
            model.last_event_time = group.last_event_time
            model.primary_source_ip = group.primary_source_ip
            model.primary_destination_ip = group.primary_destination_ip
            model.correlation_types = [t.value for t in group.correlation_types]
            model.correlation_score = group.correlation_score
            model.reason_codes = group.reason_codes
            model.attack_stages = [s.value for s in group.attack_stages]
            model.highest_stage = group.highest_stage.value if group.highest_stage else None
            model.metadata = group.metadata
            model.updated_at = group.updated_at
        else:
            # Create new
            model = CorrelationGroupModel.from_domain(group)
            self.session.add(model)
        
        self.session.flush()
        
        # Save relationships
        self._save_relationships(group.id, group.relationships)
        
        self.session.commit()
        return group
    
    def _save_relationships(self, group_id: str, relationships: List[CorrelationRelationship]) -> None:
        """Save relationships for a group, adding only ones not stored yet.

        (Deleting and re-adding them wiped a group's history on every update,
        because groups loaded from the database carried no relationships.)
        """
        existing = {
            rid for (rid,) in self.session.query(CorrelationRelationshipModel.relationship_id).filter(
                CorrelationRelationshipModel.group_id == group_id
            )
        }
        for rel in relationships:
            if rel.id in existing:
                continue
            existing.add(rel.id)
            self.session.add(CorrelationRelationshipModel.from_domain(group_id, rel))
    
    def get_group(self, group_id: str) -> Optional[CorrelationGroup]:
        """
        Get correlation group by ID.
        
        Args:
            group_id: Group identifier
            
        Returns:
            Optional[CorrelationGroup]: Group if found
        """
        model = self.session.query(CorrelationGroupModel).filter(
            CorrelationGroupModel.group_id == group_id
        ).first()
        
        if model:
            return model.to_domain()
        return None
    
    def get_open_groups(self, limit: int = 100) -> List[CorrelationGroup]:
        """
        Get open correlation groups.
        
        Args:
            limit: Maximum number of groups to return
            
        Returns:
            List[CorrelationGroup]: Open groups
        """
        models = self.session.query(CorrelationGroupModel).filter(
            CorrelationGroupModel.status.in_(
                [CorrelationStatus.OPEN.value, CorrelationStatus.UPDATING.value]
            )
        ).order_by(
            desc(CorrelationGroupModel.updated_at)
        ).limit(limit).all()
        
        # Matching needs members and IPs, not the stored relationships.
        return [m.to_domain(include_relationships=False) for m in models]
    
    def add_event_to_group(self, group_id: str, event_id: str) -> None:
        """
        Add event to correlation group.
        
        Args:
            group_id: Group identifier
            event_id: Event identifier
        """
        # Check if membership exists
        existing = self.session.query(CorrelationEventMembershipModel).filter(
            and_(
                CorrelationEventMembershipModel.group_id == group_id,
                CorrelationEventMembershipModel.event_id == event_id,
            )
        ).first()
        
        if existing:
            return
        
        membership = CorrelationEventMembershipModel(
            id=f"{group_id}_{event_id}",
            group_id=group_id,
            event_id=event_id,
            added_at=datetime.now(timezone.utc),
        )
        self.session.add(membership)
        self.session.commit()
    
    def get_group_event_ids(self, group_id: str) -> List[str]:
        """
        Get all event IDs in a correlation group.
        
        Args:
            group_id: Group identifier
            
        Returns:
            List[str]: Event IDs
        """
        memberships = self.session.query(CorrelationEventMembershipModel).filter(
            CorrelationEventMembershipModel.group_id == group_id
        ).order_by(
            CorrelationEventMembershipModel.added_at
        ).all()
        
        return [m.event_id for m in memberships]
    
    def list_groups(
        self,
        limit: int = 100,
        offset: int = 0,
        status: Optional[CorrelationStatus] = None,
        source_ip: Optional[str] = None,
    ) -> Tuple[List[CorrelationGroup], int]:
        """
        List correlation groups with filters.
        
        Args:
            limit: Maximum number of groups to return
            offset: Number of groups to skip
            status: Filter by status
            source_ip: Filter by source IP
            
        Returns:
            Tuple[List[CorrelationGroup], int]: Groups and total count
        """
        query = self.session.query(CorrelationGroupModel)
        
        filters = []
        if status:
            filters.append(CorrelationGroupModel.status == status.value)
        if source_ip:
            filters.append(CorrelationGroupModel.primary_source_ip == source_ip)
        
        if filters:
            query = query.filter(and_(*filters))
        
        total = query.count()
        
        models = query.order_by(
            desc(CorrelationGroupModel.updated_at)
        ).limit(limit).offset(offset).all()
        
        return [m.to_domain() for m in models], total
    
    def get_group_counts(self) -> dict:
        """
        Get statistics on correlation groups.
        
        Returns:
            dict: Group statistics
        """
        counts = {
            "total": 0,
            "open": 0,
            "closed": 0,
        }
        
        for status in CorrelationStatus:
            count = self.session.query(CorrelationGroupModel).filter(
                CorrelationGroupModel.status == status.value
            ).count()
            counts[status.value.lower()] = count
            counts["total"] += count
        
        return counts
    
    def close_expired_groups(self, max_age_seconds: int) -> int:
        """
        Close groups that have been open too long.
        
        Args:
            max_age_seconds: Maximum age in seconds
            
        Returns:
            int: Number of groups closed
        """
        from datetime import datetime, timedelta, timezone
        
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=max_age_seconds)
        
        models = self.session.query(CorrelationGroupModel).filter(
            and_(
                CorrelationGroupModel.status == CorrelationStatus.OPEN.value,
                CorrelationGroupModel.updated_at < cutoff,
            )
        ).all()
        
        count = len(models)
        for model in models:
            model.status = CorrelationStatus.CLOSED.value
        
        if count > 0:
            self.session.commit()
        
        return count
    
    def find_group_by_event(self, event_id: str) -> Optional[CorrelationGroup]:
        """
        Find correlation group containing an event.
        
        Args:
            event_id: Event identifier
            
        Returns:
            Optional[CorrelationGroup]: Group if found
        """
        membership = self.session.query(CorrelationEventMembershipModel).filter(
            CorrelationEventMembershipModel.event_id == event_id
        ).first()
        
        if membership:
            return self.get_group(membership.group_id)
        return None

    def list_open_groups(self, limit: int = 100) -> List[CorrelationGroup]:
        """Get open correlation groups."""
        return self.get_open_groups(limit=limit)

    def get_group_events(self, group_id: str):
        """Get all domain SecurityEvent objects in a correlation group."""
        event_ids = self.get_group_event_ids(group_id)
        from backend.app.database.repositories.security_event_repository import SecurityEventRepository
        repo = SecurityEventRepository(self.session)
        events = []
        for eid in event_ids:
            ev = repo.get_by_id(eid)
            if ev:
                events.append(ev)
        return events


# Import needed for default_factory
from datetime import datetime, timezone
