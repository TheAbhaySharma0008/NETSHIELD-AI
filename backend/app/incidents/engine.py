"""Incident creation engine."""

from typing import Optional, List, Dict, Any
from datetime import datetime, timezone

from backend.app.correlation.models import CorrelationGroup
from backend.app.domain.events import SecurityEvent
from backend.app.incidents.models import Incident, IncidentEvidence
from backend.app.incidents.enums import (
    IncidentStatus,
    IncidentSeverity,
    IncidentPriority,
    IncidentType,
    IncidentTimelineEventType,
)
from backend.app.incidents.config import IncidentConfig
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class IncidentEngine:
    """
    Incident creation engine.
    
    Transforms correlation groups into incidents based on deterministic rules.
    """
    
    def __init__(self, config: Optional[IncidentConfig] = None):
        """
        Initialize incident engine.
        
        Args:
            config: Incident configuration
        """
        self.config = config or IncidentConfig.from_env()
        self._stats = {
            "incidents_created": 0,
            "incidents_updated": 0,
            "events_processed": 0,
            "errors": 0,
        }
    
    def should_create_incident(self, group: CorrelationGroup) -> bool:
        """
        Determine if a correlation group should become an incident.
        
        Args:
            group: Correlation group to evaluate
            
        Returns:
            bool: True if incident should be created
        """
        if not self.config.enabled:
            return False
        
        # Check if group has enough events
        if group.event_count < self.config.min_events_for_incident:
            return False
        
        # Check if group has at least one high-severity event
        if self.config.require_high_severity:
            # This would need event severity data - we use correlation score as proxy
            if group.correlation_score < self.config.min_correlation_score:
                return False
        
        # Check if group spans multiple attack stages
        if self.config.require_progression:
            if len(group.attack_stages) < 2:
                return False
        
        # Check if group has multiple detector types
        if self.config.require_multiple_detectors:
            unique_detectors = set()
            for rel in group.relationships:
                if rel.evidence:
                    detectors = rel.evidence.get("detectors", [])
                    unique_detectors.update(detectors)
            if len(unique_detectors) < self.config.min_detectors:
                return False
        
        # Default: create incident if enough evidence
        return True
    
    def create_incident_from_group(
        self,
        group: CorrelationGroup,
        events: List[SecurityEvent],
    ) -> Incident:
        """
        Create an incident from a correlation group.
        
        Args:
            group: Correlation group
            events: Security events in the group
            
        Returns:
            Incident: Created incident
        """
        # Determine incident type
        event_types = [e.event_type.value for e in events]
        incident_type = IncidentType.from_event_types(event_types)
        
        # Determine severity
        severity = self._determine_severity(group, events)
        
        # Determine priority
        priority = IncidentPriority.from_severity(severity)
        
        # Build title and description
        title = self._build_title(group, incident_type)
        description = self._build_description(group, events)
        
        # Create incident
        incident = Incident(
            status=IncidentStatus.NEW,
            severity=severity,
            priority=priority,
            incident_type=incident_type,
            title=title,
            description=description,
            source_ip=group.primary_source_ip,
            destination_ip=group.primary_destination_ip,
            first_seen=group.first_event_time,
            last_seen=group.last_event_time,
            correlation_group_id=group.id,
            event_ids=group.event_ids,
        )
        
        # Record the attack stages (MITRE tactics) seen in the events, so the
        # agent can tell what kind of attack this is
        self._record_attack_stages(incident, group, events)

        # Add evidence
        evidence = self._build_evidence(group, events)
        incident.add_evidence(evidence)
        
        # Add timeline entry
        incident.add_timeline_entry(
            event_type=IncidentTimelineEventType.INCIDENT_CREATED,
            description=f"Incident created from correlation group {group.id} with {group.event_count} events",
            actor="system",
            metadata={
                "correlation_group_id": group.id,
                "event_count": group.event_count,
                "correlation_score": group.correlation_score,
            },
        )
        
        # Add event attachments to timeline
        for event in events[:10]:  # Limit to avoid oversized timeline
            incident.add_timeline_entry(
                event_type=IncidentTimelineEventType.EVENT_ATTACHED,
                description=f"Security event {event.event_id} attached",
                event_id=event.event_id,
                metadata={
                    "event_type": event.event_type.value,
                    "severity": event.severity.value,
                },
            )
        
        self._stats["incidents_created"] += 1
        
        logger.info(
            "Incident created",
            incident_id=incident.id,
            type=incident_type.value,
            severity=severity.value,
            event_count=group.event_count,
        )
        
        return incident
    
    def update_incident(
        self,
        incident: Incident,
        group: CorrelationGroup,
        new_events: List[SecurityEvent],
    ) -> Incident:
        """
        Update an existing incident with new correlated events.
        
        Args:
            incident: Existing incident
            group: Updated correlation group
            new_events: New events to add
            
        Returns:
            Incident: Updated incident
        """
        # Add new events
        for event in new_events:
            incident.add_event(event.event_id, event.event_timestamp)
            incident.add_timeline_entry(
                event_type=IncidentTimelineEventType.EVENT_ATTACHED,
                description=f"Security event {event.event_id} attached",
                event_id=event.event_id,
                metadata={
                    "event_type": event.event_type.value,
                    "severity": event.severity.value,
                },
            )
        
        self._record_attack_stages(incident, group, new_events)

        # Update severity if needed
        new_severity = self._determine_severity(group, [])  # Will use group data
        if new_severity.value != incident.severity.value:
            old_severity = incident.severity
            incident.severity = new_severity
            # Keep priority in step with severity (it was only set at creation)
            incident.priority = IncidentPriority.from_severity(new_severity)
            incident.add_timeline_entry(
                event_type=IncidentTimelineEventType.SEVERITY_CHANGED,
                description=f"Severity changed from {old_severity.value} to {new_severity.value}",
                metadata={
                    "old_severity": old_severity.value,
                    "new_severity": new_severity.value,
                },
            )
        
        # Update last_seen
        if group.last_event_time and group.last_event_time > incident.last_seen:
            incident.last_seen = group.last_event_time
        
        # Update incident type if needed
        event_types = [incident.incident_type.value]  # Keep existing
        # Only update if type is UNKNOWN
        if incident.incident_type == IncidentType.UNKNOWN:
            all_event_types = []
            # We don't have all events, use group data
            all_event_types.append(incident.incident_type.value)
            if all_event_types:
                new_type = IncidentType.from_event_types(all_event_types)
                if new_type != IncidentType.UNKNOWN:
                    incident.incident_type = new_type
        
        # Add new evidence
        evidence = self._build_evidence(group, new_events)
        incident.add_evidence(evidence)
        
        self._stats["incidents_updated"] += 1
        
        logger.info(
            "Incident updated",
            incident_id=incident.id,
            event_count=len(incident.event_ids),
            severity=incident.severity.value,
        )
        
        return incident
    
    def _record_attack_stages(
        self,
        incident: Incident,
        group: CorrelationGroup,
        events: List[SecurityEvent],
    ) -> None:
        """Keep the incident's attack stages in metadata["attack_stages"].

        Uses the events' MITRE ATT&CK tactic (attack_category, e.g.
        RECONNAISSANCE, CREDENTIAL_ACCESS) and the correlation group's stages.
        """
        stages = set(incident.metadata.get("attack_stages", []))
        for event in events:
            category = getattr(event, "attack_category", None)
            if category:
                stages.add(getattr(category, "value", str(category)))
        for stage in getattr(group, "attack_stages", []) or []:
            value = getattr(stage, "value", str(stage))
            # The correlation engine calls credential attacks CREDENTIAL_ATTACK
            stages.add("CREDENTIAL_ACCESS" if value == "CREDENTIAL_ATTACK" else value)
        stages.discard("UNKNOWN")
        incident.metadata["attack_stages"] = sorted(stages)
        # The risk engine's correlation-strength factor reads this value; it was
        # never written before, so that factor always contributed 0.
        score = getattr(group, "correlation_score", None)
        if score is not None:
            incident.metadata["correlation_score"] = round(float(score), 4)

    def _determine_severity(
        self,
        group: CorrelationGroup,
        events: List[SecurityEvent],
    ) -> IncidentSeverity:
        """Determine incident severity."""
        severities = []
        
        # Use event severities if available
        for event in events:
            severity_map = {
                "LOW": 1,
                "MEDIUM": 2,
                "HIGH": 3,
                "CRITICAL": 4,
            }
            severities.append(severity_map.get(event.severity.value, 2))
        
        if severities:
            # Use the highest severity found
            max_severity = max(severities)
            if max_severity >= 4:
                return IncidentSeverity.CRITICAL
            elif max_severity >= 3:
                return IncidentSeverity.HIGH
            elif max_severity >= 2:
                return IncidentSeverity.MEDIUM
            else:
                return IncidentSeverity.LOW
        
        # Fallback: use correlation score
        if group.correlation_score >= 0.9:
            return IncidentSeverity.CRITICAL
        elif group.correlation_score >= 0.7:
            return IncidentSeverity.HIGH
        elif group.correlation_score >= 0.4:
            return IncidentSeverity.MEDIUM
        else:
            return IncidentSeverity.LOW
    
    def _build_title(self, group: CorrelationGroup, incident_type: IncidentType) -> str:
        """Build incident title."""
        source = group.primary_source_ip or "Unknown Source"
        
        type_titles = {
            IncidentType.PORT_SCAN_ACTIVITY: f"Port Scan Activity from {source}",
            IncidentType.BRUTE_FORCE_ACTIVITY: f"Brute Force Activity from {source}",
            IncidentType.MULTI_STAGE_ATTACK: f"Multi-Stage Attack from {source}",
            IncidentType.MULTI_DETECTOR_ACTIVITY: f"Multi-Detector Activity from {source}",
            IncidentType.ANOMALOUS_NETWORK_ACTIVITY: f"Anomalous Network Activity from {source}",
            IncidentType.ML_DETECTED_THREAT: f"ML-Detected Threat from {source}",
            IncidentType.DATA_EXFILTRATION: f"Potential Data Exfiltration from {source}",
            IncidentType.MALWARE_ACTIVITY: f"Potential Malware Activity from {source}",
            IncidentType.UNAUTHORIZED_ACCESS: f"Unauthorized Access from {source}",
            IncidentType.UNKNOWN: f"Suspicious Activity from {source}",
        }
        
        return type_titles.get(incident_type, f"Suspicious Activity from {source}")
    
    def _build_description(self, group: CorrelationGroup, events: List[SecurityEvent]) -> str:
        """Build incident description."""
        event_types = []
        detectors = set()
        
        for event in events:
            event_types.append(event.event_type.value)
            detectors.add(event.detector)
        
        unique_event_types = set(event_types)
        
        description = (
            f"This incident was created from a correlation group containing {group.event_count} "
            f"security events from {len(unique_event_types)} event types detected by {len(detectors)} detectors."
        )
        
        if group.attack_stages:
            stages = [s.value for s in group.attack_stages]
            description += f" Attack stages detected: {', '.join(stages)}."
        
        if group.correlation_score > 0:
            description += f" Correlation score: {group.correlation_score:.2f}."
        
        return description
    
    def _build_evidence(
        self,
        group: CorrelationGroup,
        events: List[SecurityEvent],
    ) -> IncidentEvidence:
        """Build incident evidence."""
        detectors = set()
        event_types = set()
        
        for event in events:
            detectors.add(event.detector)
            event_types.add(event.event_type.value)
        
        # Calculate time window
        time_window = 0
        if group.first_event_time and group.last_event_time:
            time_window = int((group.last_event_time - group.first_event_time).total_seconds())
        
        return IncidentEvidence(
            evidence_type="CORRELATION",
            source=group.primary_source_ip,
            event_count=group.event_count,
            detectors=list(detectors),
            time_window_seconds=time_window,
            reason=f"Correlation group {group.id} with {group.event_count} events triggered incident creation",
            correlation_group_id=group.id,
            metadata={
                "correlation_score": group.correlation_score,
                "correlation_types": [t.value for t in group.correlation_types],
                "event_types": list(event_types),
            },
        )
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get engine statistics."""
        return {
            **self._stats,
            "config": self.config.to_dict(),
        }
