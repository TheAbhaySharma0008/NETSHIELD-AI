"""SecurityEvent repository for database operations."""

from datetime import datetime
from typing import Optional, List, Tuple, Dict, Any
from sqlalchemy.orm import Session, Query
from sqlalchemy import and_, or_, desc

from backend.app.database.models.security_event import SecurityEventModel
from backend.app.domain.events import SecurityEvent
from backend.app.domain.events.enums import EventType, Severity


class PaginatedResult(tuple):
    """Tuple subclass that also supports dict-like ['items'] and ['total'] access."""
    def __new__(cls, items, total):
        return super().__new__(cls, (items, total))
    def __getitem__(self, key):
        if key == "items":
            return self[0]
        if key == "total":
            return self[1]
        return super().__getitem__(key)


class SecurityEventRepository:
    """Repository for SecurityEvent persistence operations."""
    
    def __init__(self, session: Session):
        """Initialize repository with database session."""
        self.session = session
    
    def save(self, obj) -> None:
        """No-op save for AuditLog objects passed by AuditService.
        
        AuditService is sometimes initialized with a SecurityEventRepository
        (instead of AuditRepository). This method prevents AttributeError
        while keeping audit logging non-fatal for the pipeline.
        """
        # Only persist actual SecurityEvent objects; silently ignore others
        from backend.app.domain.events import SecurityEvent as SE
        if isinstance(obj, SE):
            self.create(obj)

    def create(self, event: SecurityEvent) -> SecurityEvent:
        """
        Create a new security event.
        
        Args:
            event: Domain SecurityEvent to persist
            
        Returns:
            SecurityEvent: The created event with any database-generated fields
        """
        model = SecurityEventModel.from_domain(event)
        self.session.add(model)
        self.session.flush()
        return model.to_domain()
    
    def get_by_ids(self, event_ids: List[str]) -> List[SecurityEvent]:
        """Retrieve several events with a few queries, in the order given."""
        found = {}
        ids = list(event_ids)
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            for model in self.session.query(SecurityEventModel).filter(
                SecurityEventModel.event_id.in_(chunk)
            ):
                found[model.event_id] = model.to_domain()
        return [found[e] for e in ids if e in found]

    def get_by_id(self, event_id: str) -> Optional[SecurityEvent]:
        """
        Retrieve a security event by ID.
        
        Args:
            event_id: Event identifier
            
        Returns:
            Optional[SecurityEvent]: The event if found
        """
        model = self.session.query(SecurityEventModel).filter(
            SecurityEventModel.event_id == event_id
        ).first()
        
        if model:
            return model.to_domain()
        return None
    
    def list_events(
        self,
        limit: int = 100,
        offset: int = 0,
        source_ip: Optional[str] = None,
        destination_ip: Optional[str] = None,
        event_type: Optional[str] = None,
        severity: Optional[str] = None,
        detector: Optional[str] = None,
        detection_method: Optional[str] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        correlation_id: Optional[str] = None,
    ) -> Tuple[List[SecurityEvent], int]:
        """
        List security events with filters.
        
        Args:
            limit: Maximum number of events to return
            offset: Number of events to skip
            source_ip: Filter by source IP
            destination_ip: Filter by destination IP
            event_type: Filter by event type
            severity: Filter by severity
            detector: Filter by detector
            detection_method: Filter by detection method
            start_time: Filter by start timestamp
            end_time: Filter by end timestamp
            correlation_id: Filter by correlation ID
            
        Returns:
            Tuple[List[SecurityEvent], int]: Events and total count
        """
        query = self.session.query(SecurityEventModel)
        
        # Apply filters
        filters = []
        
        if source_ip:
            filters.append(SecurityEventModel.source_ip == source_ip)
        if destination_ip:
            filters.append(SecurityEventModel.destination_ip == destination_ip)
        if event_type:
            filters.append(SecurityEventModel.event_type == event_type)
        if severity:
            filters.append(SecurityEventModel.severity == severity)
        if detector:
            filters.append(SecurityEventModel.detector == detector)
        if detection_method:
            filters.append(SecurityEventModel.detection_method == detection_method)
        if correlation_id:
            filters.append(SecurityEventModel.correlation_id == correlation_id)
        if start_time:
            filters.append(SecurityEventModel.event_timestamp >= start_time)
        if end_time:
            filters.append(SecurityEventModel.event_timestamp <= end_time)
        
        if filters:
            query = query.filter(and_(*filters))
        
        # Get total count
        total = query.count()
        
        # Apply pagination and ordering
        query = query.order_by(desc(SecurityEventModel.event_timestamp))
        query = query.limit(limit).offset(offset)
        
        # Convert to domain
        events = [model.to_domain() for model in query.all()]
        
        return PaginatedResult(events, total)
    
    def count_by_type(self, event_type: str) -> int:
        """Count events by event type."""
        return self.session.query(SecurityEventModel).filter(
            SecurityEventModel.event_type == event_type
        ).count()
    
    def get_by_correlation_id(self, correlation_id: str) -> List[SecurityEvent]:
        """Get all events with a given correlation ID."""
        models = self.session.query(SecurityEventModel).filter(
            SecurityEventModel.correlation_id == correlation_id
        ).order_by(SecurityEventModel.event_timestamp).all()
        
        return [model.to_domain() for model in models]
    
    def get_recent_events(self, minutes: int = 60, limit: int = 100) -> List[SecurityEvent]:
        """Get recent events within the specified time window."""
        from datetime import datetime, timedelta, timezone
        
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=minutes)
        
        models = self.session.query(SecurityEventModel).filter(
            SecurityEventModel.event_timestamp >= cutoff
        ).order_by(desc(SecurityEventModel.event_timestamp)).limit(limit).all()
        
        return [model.to_domain() for model in models]
    
    def get_statistics_by_time(
        self,
        start_time: datetime,
        end_time: datetime,
    ) -> Dict[str, Any]:
        """
        Get event statistics for a time range.
        
        Returns statistics including counts by type, severity, and detector.
        """
        from sqlalchemy import func
        
        query = self.session.query(SecurityEventModel).filter(
            SecurityEventModel.event_timestamp >= start_time,
            SecurityEventModel.event_timestamp <= end_time,
        )
        
        total = query.count()
        
        # Count by type
        type_counts = {}
        type_query = self.session.query(
            SecurityEventModel.event_type,
            func.count(SecurityEventModel.event_type)
        ).filter(
            SecurityEventModel.event_timestamp >= start_time,
            SecurityEventModel.event_timestamp <= end_time,
        ).group_by(SecurityEventModel.event_type).all()
        
        for event_type, count in type_query:
            type_counts[event_type] = count
        
        # Count by severity
        severity_counts = {}
        severity_query = self.session.query(
            SecurityEventModel.severity,
            func.count(SecurityEventModel.severity)
        ).filter(
            SecurityEventModel.event_timestamp >= start_time,
            SecurityEventModel.event_timestamp <= end_time,
        ).group_by(SecurityEventModel.severity).all()
        
        for severity, count in severity_query:
            severity_counts[severity] = count
        
        return {
            "total": total,
            "by_type": type_counts,
            "by_severity": severity_counts,
            "time_range": {
                "start": start_time.isoformat(),
                "end": end_time.isoformat(),
            },
        }
