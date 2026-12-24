"""Correlation service for event correlation."""
from datetime import timedelta, datetime, timezone
import time
from typing import Optional, List, Dict, Any

from backend.app.domain.events import SecurityEvent
from backend.app.correlation.config import CorrelationConfig
from backend.app.correlation.engine import CorrelationEngine
from backend.app.correlation.enums import CorrelationStatus
from backend.app.correlation.models import CorrelationGroup
from backend.app.correlation.rules import (
    SameSourceRule,
    SameDestinationRule,
    TemporalProximityRule,
    FrequencyRule,
    AttackProgressionRule,
    MultiDetectorRule,
)
from backend.app.database.repositories import SecurityEventRepository, CorrelationRepository
from backend.app.services.research_logging_service import research_logger
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class CorrelationService:
    """
    Correlation service for security events.
    
    Orchestrates correlation of new events with existing events and groups.
    """
    
    def __init__(
        self,
        config: Optional[CorrelationConfig] = None,
        event_repository: Optional[SecurityEventRepository] = None,
        correlation_repository: Optional[CorrelationRepository] = None,
    ):
        """
        Initialize correlation service.
        
        Args:
            config: Correlation configuration
            event_repository: Event repository for queries
            correlation_repository: Correlation repository for persistence
        """
        self.config = config or CorrelationConfig.from_env()
        self.event_repository = event_repository
        self.correlation_repository = correlation_repository
        
        # Initialize engine with rules
        self.engine = self._create_engine()
        
        self._stats = {
            "events_processed": 0,
            "groups_created": 0,
            "groups_updated": 0,
            "errors": 0,
        }
    
    def _create_engine(self) -> CorrelationEngine:
        """Create correlation engine with configured rules."""
        engine = CorrelationEngine()
        
        # Add rules based on configuration
        if self.config.enable_same_source:
            engine.add_rule(SameSourceRule(
                time_window_seconds=self.config.correlation_window_seconds,
                min_events=self.config.min_events,
            ))
        
        if self.config.enable_same_destination:
            engine.add_rule(SameDestinationRule(
                time_window_seconds=self.config.correlation_window_seconds,
                min_events=self.config.min_events,
            ))
        
        if self.config.enable_temporal:
            engine.add_rule(TemporalProximityRule(
                time_window_seconds=self.config.temporal_window_seconds,
                min_events=self.config.min_events,
            ))
        
        if self.config.enable_frequency:
            engine.add_rule(FrequencyRule(
                time_window_seconds=self.config.frequency_window_seconds,
                frequency_threshold=self.config.frequency_threshold,
            ))
        
        if self.config.enable_attack_progression:
            engine.add_rule(AttackProgressionRule(
                time_window_seconds=self.config.progression_window_seconds,
            ))
        
        if self.config.enable_multi_detector:
            engine.add_rule(MultiDetectorRule(
                time_window_seconds=self.config.correlation_window_seconds,
                min_detectors=self.config.min_detectors,
            ))
        
        return engine
    
    def process_event(self, event: SecurityEvent) -> Optional[CorrelationGroup]:
        """
        Process a security event for correlation.
        
        Args:
            event: Security event to process
            
        Returns:
            Optional[CorrelationGroup]: Correlation group if created/updated
        """
        self._stats["events_processed"] += 1
        start_time = time.time()
        
        try:
            # Find candidate events
            candidates = self._find_candidates(event)
            
            # Get existing open groups
            existing_groups = self._get_open_groups()
            
            # Correlate
            relationships = self.engine.correlate(
                event=event,
                candidates=candidates,
                existing_groups=existing_groups,
            )
            
            if not relationships:
                return None
            
            # Check if event belongs to an existing group
            existing_group = self._find_existing_group(event, existing_groups)
            
            if existing_group:
                # Update existing group
                updated_group = self.engine.update_group(
                    group=existing_group,
                    event=event,
                    relationships=relationships,
                )
                self._persist_group(updated_group)
                self._stats["groups_updated"] += 1
                
                # Record event membership
                self._add_event_to_group(event, updated_group)
                
                # Log research metrics
                latency_ms = (time.time() - start_time) * 1000
                research_logger.log_correlation_stage(
                    event_id=event.event_id,
                    group_id=str(updated_group.id),
                    events_in_group=updated_group.event_count,
                    latency_ms=latency_ms,
                )
                
                logger.info(
                    "Correlation group updated",
                    group_id=updated_group.id,
                    event_id=event.event_id,
                    event_count=updated_group.event_count,
                )
                
                return updated_group
            else:
                # Create new group
                new_group = self.engine.create_group(event, relationships)
                self._persist_group(new_group)
                self._stats["groups_created"] += 1
                
                # Record event membership
                self._add_event_to_group(event, new_group)
                
                logger.info(
                    "Correlation group created",
                    group_id=new_group.id,
                    event_id=event.event_id,
                    event_count=new_group.event_count,
                )
                
                return new_group
                
        except Exception as e:
            self._stats["errors"] += 1
            logger.error(
                "Correlation failed",
                event_id=event.event_id,
                error=str(e),
                exc_info=True,
            )
            return None
    
    def _find_candidates(self, event: SecurityEvent) -> List[SecurityEvent]:
        """Find candidate events for correlation."""
        if not self.event_repository:
            return []
        
        cutoff_time = event.event_timestamp - timedelta(
            seconds=self.config.max_lookback_seconds
        )
        
        # Use repository to find events
        # Limit to configured maximum candidates
        events, _ = self.event_repository.list_events(
            limit=self.config.max_candidates,
            offset=0,
            start_time=cutoff_time,
            end_time=event.event_timestamp,
        )
        
        return events
    
    def _get_open_groups(self) -> List[CorrelationGroup]:
        """Get open correlation groups."""
        if not self.correlation_repository:
            return []
        
        return self.correlation_repository.get_open_groups(
            limit=self.config.max_open_groups,
        )
    
    def _find_existing_group(
        self,
        event: SecurityEvent,
        groups: List[CorrelationGroup],
    ) -> Optional[CorrelationGroup]:
        """
        Find existing group that should contain the event.

        First checks if the event is already in a group (duplicate check).
        Then checks if the event is related to any open group via correlation rules.
        """
        # Check if event already in any group (duplicate prevention)
        for group in groups:
            if event.event_id in group.event_ids:
                return group

        # Check if event is related to any open group via correlation rules
        # Join the most related group (highest event count or most recent)
        best_group = None
        best_score = 0

        for group in groups:
            if group.status != CorrelationStatus.OPEN:
                continue

            # Check source/destination IP relationships
            ip_match = False
            if event.source_ip and group.primary_source_ip == event.source_ip:
                ip_match = True
            if event.destination_ip and group.primary_destination_ip == event.destination_ip:
                ip_match = True

            # Must have at least one IP match
            if not ip_match:
                continue

            # Check temporal proximity (event should be within correlation window)
            # Time match is REQUIRED for grouping
            time_match = False
            if group.last_event_time:
                time_diff = abs((event.event_timestamp - group.last_event_time).total_seconds())
                if time_diff <= self.config.correlation_window_seconds:
                    time_match = True

            # Must be within time window
            if not time_match:
                continue

            # Score calculation: IP match + time match + event count bonus
            score = 2  # Base score for IP match + time match
            # Prefer groups with more events (more established correlations)
            score += min(group.event_count / 10, 1)  # Bonus for larger groups

            if score > best_score:
                best_score = score
                best_group = group

        return best_group
    
    def _persist_group(self, group: CorrelationGroup) -> None:
        """Persist correlation group."""
        if self.correlation_repository:
            self.correlation_repository.save_group(group)
    
    def _add_event_to_group(self, event: SecurityEvent, group: CorrelationGroup) -> None:
        """Record event membership in group."""
        if self.correlation_repository:
            self.correlation_repository.add_event_to_group(
                group_id=group.id,
                event_id=event.event_id,
            )
    
    def get_group(self, group_id: str) -> Optional[CorrelationGroup]:
        """Get correlation group by ID."""
        if self.correlation_repository:
            return self.correlation_repository.get_group(group_id)
        return None
    
    def get_group_events(self, group_id: str) -> List[SecurityEvent]:
        """Get all events in a correlation group."""
        if self.correlation_repository and self.event_repository:
            event_ids = self.correlation_repository.get_group_event_ids(group_id)
            if hasattr(self.event_repository, "get_by_ids"):
                return self.event_repository.get_by_ids(event_ids)
            events = []
            for event_id in event_ids:
                event = self.event_repository.get_by_id(event_id)
                if event:
                    events.append(event)
            return events
        return []
    
    def list_groups(
        self,
        limit: int = 100,
        offset: int = 0,
        status: Optional[CorrelationStatus] = None,
        source_ip: Optional[str] = None,
    ) -> tuple[List[CorrelationGroup], int]:
        """List correlation groups."""
        if self.correlation_repository:
            return self.correlation_repository.list_groups(
                limit=limit,
                offset=offset,
                status=status,
                source_ip=source_ip,
            )
        return [], 0
    
    def close_group(self, group_id: str) -> Optional[CorrelationGroup]:
        """Close a correlation group."""
        if self.correlation_repository:
            group = self.correlation_repository.get_group(group_id)
            if group:
                group.close()
                self.correlation_repository.save_group(group)
                logger.info("Correlation group closed", group_id=group_id)
                return group
        return None
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get service statistics."""
        engine_stats = self.engine.get_statistics() if self.engine else {}
        
        group_counts = {}
        if self.correlation_repository:
            group_counts = self.correlation_repository.get_group_counts()
        
        return {
            **self._stats,
            **engine_stats,
            "groups": group_counts,
        }
