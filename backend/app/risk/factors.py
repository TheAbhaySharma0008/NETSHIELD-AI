"""Risk factors for risk assessment."""

from typing import Optional, List, Dict, Any, Tuple
from datetime import datetime, timedelta, timezone

from backend.app.risk.enums import ReasonCode, RiskLevel
from backend.app.risk.models import RiskFactor
from backend.app.risk.config import RiskConfig
from backend.app.incidents.models import Incident
from backend.app.domain.events import SecurityEvent


class RiskFactorCalculator:
    """
    Calculates risk factors from incident evidence.
    
    Each factor evaluates a specific aspect of the incident
    and returns a contribution to the overall risk score.
    """
    
    def __init__(self, config: RiskConfig):
        """Initialize with configuration."""
        self.config = config
    
    def calculate_event_count_factor(
        self,
        incident: Incident,
        events: List[SecurityEvent],
    ) -> Optional[RiskFactor]:
        """
        Evaluate number of events.
        
        More events = higher risk.
        """
        if not events:
            return None
        
        event_count = len(events)
        
        # Scale: 0-10 events -> 0-100% contribution
        contribution = min(100.0, (event_count / 10.0) * 100.0)
        score = (contribution / 100.0) * self.config.weight_event_count
        
        return RiskFactor(
            reason_code=ReasonCode.MULTIPLE_CORRELATED_EVENTS,
            weight=self.config.weight_event_count,
            contribution=score,
            explanation=f"{event_count} security events contribute to this incident",
            observed_value=event_count,
            threshold=2,
            metadata={"event_count": event_count},
        )
    
    def calculate_severity_factor(
        self,
        incident: Incident,
        events: List[SecurityEvent],
    ) -> Optional[RiskFactor]:
        """
        Evaluate severity of events.
        
        Higher severity = higher risk.
        """
        if not events:
            return None
        
        # Find highest severity
        severity_map = {
            "LOW": 1,
            "MEDIUM": 2,
            "HIGH": 3,
            "CRITICAL": 4,
        }
        
        max_severity = 0
        for event in events:
            sev_value = severity_map.get(event.severity.value, 0)
            if sev_value > max_severity:
                max_severity = sev_value
        
        if max_severity == 0:
            return None
        
        # Map severity to contribution
        contribution_map = {
            1: 25.0,   # LOW
            2: 50.0,   # MEDIUM
            3: 85.0,   # HIGH
            4: 100.0,  # CRITICAL
        }
        contribution = contribution_map.get(max_severity, 50.0)
        score = (contribution / 100.0) * self.config.weight_severity
        
        reason_code = (
            ReasonCode.INCIDENT_SEVERITY_CRITICAL
            if max_severity == 4
            else ReasonCode.INCIDENT_SEVERITY_HIGH
            if max_severity == 3
            else ReasonCode.HIGH_SEVERITY_EVENT
        )
        
        return RiskFactor(
            reason_code=reason_code,
            weight=self.config.weight_severity,
            contribution=score,
            explanation=f"High severity event detected",
            observed_value=max_severity,
            threshold=2,
            metadata={"max_severity": max_severity},
        )
    
    def calculate_detector_count_factor(
        self,
        incident: Incident,
        events: List[SecurityEvent],
    ) -> Optional[RiskFactor]:
        """
        Evaluate number of detectors involved.
        
        More detectors = higher confidence and risk.
        """
        if not events:
            return None
        
        detectors = set()
        for event in events:
            detectors.add(event.detector)
        
        detector_count = len(detectors)
        
        if detector_count < 2:
            return None
        
        # Scale: 2 detectors = 50%, 3+ = 100%
        contribution = min(100.0, ((detector_count - 1) / 4.0) * 100.0)
        score = (contribution / 100.0) * self.config.weight_detector_count
        
        return RiskFactor(
            reason_code=ReasonCode.MULTI_DETECTOR_ACTIVITY,
            weight=self.config.weight_detector_count,
            contribution=score,
            explanation=f"{detector_count} independent detectors contributed evidence",
            observed_value=detector_count,
            threshold=2,
            metadata={"detector_count": detector_count, "detectors": list(detectors)},
        )
    
    def calculate_correlation_factor(
        self,
        incident: Incident,
        events: List[SecurityEvent],
    ) -> Optional[RiskFactor]:
        """
        Evaluate correlation strength.
        
        Stronger correlation = higher risk.
        """
        # Use incident's correlation_score if available from metadata
        correlation_score = incident.metadata.get("correlation_score", 0.0)
        
        if correlation_score < 0.3:
            return None
        
        # Scale: 0.3-1.0 -> 30-100%
        contribution = 30.0 + (correlation_score - 0.3) * 100.0
        contribution = min(100.0, contribution)
        score = (contribution / 100.0) * self.config.weight_correlation
        
        return RiskFactor(
            reason_code=ReasonCode.STRONG_CORRELATION,
            weight=self.config.weight_correlation,
            contribution=score,
            explanation=f"Strong correlation between events (score: {correlation_score:.2f})",
            observed_value=correlation_score,
            threshold=0.3,
            metadata={"correlation_score": correlation_score},
        )
    
    def calculate_attack_progression_factor(
        self,
        incident: Incident,
        events: List[SecurityEvent],
    ) -> Optional[RiskFactor]:
        """
        Evaluate attack progression.
        
        Multiple attack stages = higher risk.
        """
        # Get attack stages from incident metadata
        attack_stages = incident.metadata.get("attack_stages", [])
        
        if not attack_stages or len(attack_stages) < 2:
            return None
        
        stage_count = len(attack_stages)
        
        # Scale: 2 stages = 50%, 3+ = 100%
        contribution = min(100.0, 50.0 + (stage_count - 2) * 25.0)
        score = (contribution / 100.0) * self.config.weight_attack_progression
        
        return RiskFactor(
            reason_code=ReasonCode.ATTACK_PROGRESSION,
            weight=self.config.weight_attack_progression,
            contribution=score,
            explanation=f"Attack progression across {stage_count} stages: {', '.join(attack_stages)}",
            observed_value=stage_count,
            threshold=2,
            metadata={"attack_stages": attack_stages},
        )
    
    def calculate_frequency_factor(
        self,
        incident: Incident,
        events: List[SecurityEvent],
    ) -> Optional[RiskFactor]:
        """
        Evaluate event frequency.
        
        High frequency = higher risk.
        """
        if not events or len(events) < 2:
            return None
        
        # Calculate events per second
        if incident.first_seen and incident.last_seen:
            duration = (incident.last_seen - incident.first_seen).total_seconds()
            if duration > 0:
                frequency = len(events) / duration
                
                # Scale: 0.1 events/sec (high) to 1.0 events/sec (critical)
                if frequency >= 1.0:
                    contribution = 100.0
                elif frequency >= 0.5:
                    contribution = 80.0
                elif frequency >= 0.1:
                    contribution = 60.0
                else:
                    return None
                
                score = (contribution / 100.0) * self.config.weight_frequency
                
                return RiskFactor(
                    reason_code=ReasonCode.HIGH_EVENT_FREQUENCY,
                    weight=self.config.weight_frequency,
                    contribution=score,
                    explanation=f"High event frequency: {frequency:.2f} events/second",
                    observed_value=frequency,
                    threshold=0.1,
                    metadata={"frequency": frequency, "duration": duration},
                )
        
        return None
    
    def calculate_persistence_factor(
        self,
        incident: Incident,
        events: List[SecurityEvent],
    ) -> Optional[RiskFactor]:
        """
        Evaluate persistence.
        
        Longer duration = higher risk.
        """
        if not incident.first_seen or not incident.last_seen:
            return None
        
        duration = (incident.last_seen - incident.first_seen).total_seconds()
        
        # Only consider if incident has been open for > 1 hour
        if duration < 3600:
            return None
        
        # Scale: 1 hour = 20%, 24 hours = 100%
        hours = duration / 3600.0
        contribution = min(100.0, 20.0 + hours * 3.3)
        score = (contribution / 100.0) * self.config.weight_persistence
        
        return RiskFactor(
            reason_code=ReasonCode.PERSISTENT_ACTIVITY,
            weight=self.config.weight_persistence,
            contribution=score,
            explanation=f"Persistent activity for {hours:.1f} hours",
            observed_value=hours,
            threshold=1.0,
            metadata={"duration_hours": hours},
        )
    
    def calculate_ml_confidence_factor(
        self,
        incident: Incident,
        events: List[SecurityEvent],
    ) -> Optional[RiskFactor]:
        """
        Evaluate ML confidence.
        
        High ML confidence = higher risk.
        """
        if not events:
            return None
        
        # Find ML events with high confidence
        max_ml_confidence = 0.0
        has_ml = False
        
        for event in events:
            if event.detection_method and "MACHINE_LEARNING" in event.detection_method.value:
                has_ml = True
                if event.confidence > max_ml_confidence:
                    max_ml_confidence = event.confidence
        
        if not has_ml or max_ml_confidence < 0.7:
            return None
        
        # Scale: 0.7-1.0 -> 50-100%
        contribution = 50.0 + (max_ml_confidence - 0.7) * 166.67
        contribution = min(100.0, contribution)
        score = (contribution / 100.0) * self.config.weight_ml_confidence
        
        return RiskFactor(
            reason_code=ReasonCode.HIGH_ML_CONFIDENCE,
            weight=self.config.weight_ml_confidence,
            contribution=score,
            explanation=f"ML detection with confidence {max_ml_confidence:.2f}",
            observed_value=max_ml_confidence,
            threshold=0.7,
            metadata={"ml_confidence": max_ml_confidence},
        )
    
    def calculate_multi_target_factor(
        self,
        incident: Incident,
        events: List[SecurityEvent],
    ) -> Optional[RiskFactor]:
        """
        Evaluate multiple targets.
        
        Multiple targets = higher risk.
        """
        if not events:
            return None
        
        # Count unique destination IPs
        destinations = set()
        for event in events:
            if event.destination_ip:
                destinations.add(event.destination_ip)
        
        if len(destinations) < 2:
            return None
        
        target_count = len(destinations)
        
        # Scale: 2 targets = 50%, 5+ = 100%
        contribution = min(100.0, 50.0 + (target_count - 2) * 16.67)
        score = (contribution / 100.0) * 5.0  # Small weight
        
        return RiskFactor(
            reason_code=ReasonCode.MULTIPLE_TARGETS,
            weight=5.0,
            contribution=score,
            explanation=f"Activity targets {target_count} destinations",
            observed_value=target_count,
            threshold=2,
            metadata={"target_count": target_count},
        )
