"""Risk engine for calculating risk assessments."""

from typing import Optional, List, Dict, Any
import math

from backend.app.risk.enums import RiskLevel, ReasonCode
from backend.app.risk.models import RiskAssessment, RiskFactor
from backend.app.risk.config import RiskConfig
from backend.app.risk.factors import RiskFactorCalculator
from backend.app.incidents.models import Incident
from backend.app.domain.events import SecurityEvent
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class RiskEngine:
    """
    Deterministic risk engine.
    
    Calculates risk assessments based on incident evidence.
    """
    
    def __init__(self, config: Optional[RiskConfig] = None):
        """
        Initialize risk engine.
        
        Args:
            config: Risk configuration
        """
        self.config = config or RiskConfig.from_env()
        self.calculator = RiskFactorCalculator(self.config)
        self._stats = {
            "assessments_calculated": 0,
            "errors": 0,
        }
    
    def assess(
        self,
        incident: Incident,
        events: List[SecurityEvent],
    ) -> RiskAssessment:
        """
        Calculate risk assessment for an incident.
        
        Args:
            incident: Incident to assess
            events: Security events in the incident
            
        Returns:
            RiskAssessment: Risk assessment
        """
        try:
            # Calculate factors
            factors = self._calculate_factors(incident, events)
            
            # Calculate risk score
            risk_score = self._calculate_risk_score(incident, factors)
            
            # Calculate confidence
            confidence = self._calculate_confidence(incident, events, factors)
            
            # Determine risk level
            risk_level = RiskLevel.from_score(risk_score, self.config.get_thresholds())
            
            # Extract reason codes
            reason_codes = [f.reason_code for f in factors if f.contribution > 0]
            
            # Build evidence summary
            evidence_summary = self._build_evidence_summary(incident, events)
            
            # Create assessment
            assessment = RiskAssessment(
                incident_id=incident.id,
                risk_score=risk_score,
                risk_level=risk_level,
                confidence=confidence,
                reason_codes=reason_codes,
                factors=factors,
                rule_version=self.config.rule_version,
                evidence_summary=evidence_summary,
            )
            
            self._stats["assessments_calculated"] += 1
            
            logger.info(
                "Risk assessment calculated",
                incident_id=incident.id,
                risk_score=risk_score,
                risk_level=risk_level.value,
                confidence=confidence,
                factor_count=len(factors),
            )
            
            return assessment
            
        except Exception as e:
            self._stats["errors"] += 1
            logger.error(
                "Risk assessment failed",
                incident_id=incident.id,
                error=str(e),
                exc_info=True,
            )
            # Return default assessment
            return RiskAssessment(
                incident_id=incident.id,
                risk_score=0.0,
                risk_level=RiskLevel.LOW,
                confidence=0.0,
                reason_codes=[ReasonCode.UNKNOWN],
                factors=[],
                rule_version=self.config.rule_version,
            )
    
    def _calculate_factors(
        self,
        incident: Incident,
        events: List[SecurityEvent],
    ) -> List[RiskFactor]:
        """Calculate all risk factors."""
        factors = []
        
        # Event count
        factor = self.calculator.calculate_event_count_factor(incident, events)
        if factor:
            factors.append(factor)
        
        # Severity
        factor = self.calculator.calculate_severity_factor(incident, events)
        if factor:
            factors.append(factor)
        
        # Detector count
        factor = self.calculator.calculate_detector_count_factor(incident, events)
        if factor:
            factors.append(factor)
        
        # Correlation
        factor = self.calculator.calculate_correlation_factor(incident, events)
        if factor:
            factors.append(factor)
        
        # Attack progression
        factor = self.calculator.calculate_attack_progression_factor(incident, events)
        if factor:
            factors.append(factor)
        
        # Frequency
        factor = self.calculator.calculate_frequency_factor(incident, events)
        if factor:
            factors.append(factor)
        
        # Persistence
        factor = self.calculator.calculate_persistence_factor(incident, events)
        if factor:
            factors.append(factor)
        
        # ML confidence
        factor = self.calculator.calculate_ml_confidence_factor(incident, events)
        if factor:
            factors.append(factor)
        
        # Multiple targets
        factor = self.calculator.calculate_multi_target_factor(incident, events)
        if factor:
            factors.append(factor)
        
        return factors
    
    def _calculate_risk_score(
        self,
        incident: Incident,
        factors: List[RiskFactor],
    ) -> float:
        """Calculate final risk score from factors."""
        if not factors:
            return 0.0
        
        # Sum contributions
        total_score = sum(f.contribution for f in factors)
        
        # Cap at max score
        max_score = self.config.max_score
        risk_score = min(max_score, total_score)
        
        # Ensure minimum score
        risk_score = max(0.0, risk_score)
        
        return risk_score
    
    def _calculate_confidence(
        self,
        incident: Incident,
        events: List[SecurityEvent],
        factors: List[RiskFactor],
    ) -> float:
        """Calculate confidence in the risk assessment."""
        if not events:
            return 0.0
        
        # Factor 1: Number of events
        event_count = len(events)
        if event_count >= self.config.min_events_for_high_confidence:
            event_confidence = 1.0
        elif event_count >= 3:
            event_confidence = 0.7
        elif event_count >= 2:
            event_confidence = 0.5
        else:
            event_confidence = 0.3
        
        # Factor 2: Number of detectors
        detectors = set()
        for event in events:
            detectors.add(event.detector)
        detector_count = len(detectors)
        if detector_count >= self.config.min_detectors_for_high_confidence:
            detector_confidence = 1.0
        elif detector_count >= 2:
            detector_confidence = 0.7
        else:
            detector_confidence = 0.4
        
        # Factor 3: Number of factors contributing
        factor_count = len([f for f in factors if f.contribution > 0])
        if factor_count >= 5:
            factor_confidence = 1.0
        elif factor_count >= 3:
            factor_confidence = 0.8
        elif factor_count >= 1:
            factor_confidence = 0.5
        else:
            factor_confidence = 0.2
        
        # Weighted average
        confidence = (
            event_confidence * self.config.confidence_event_count_weight +
            detector_confidence * self.config.confidence_detector_count_weight +
            factor_confidence * self.config.confidence_correlation_weight
        )
        
        return round(confidence, 3)
    
    def _build_evidence_summary(
        self,
        incident: Incident,
        events: List[SecurityEvent],
    ) -> Dict[str, Any]:
        """Build evidence summary for assessment."""
        event_types = set()
        detectors = set()
        severities = set()
        
        for event in events:
            event_types.add(event.event_type.value)
            detectors.add(event.detector)
            severities.add(event.severity.value)
        
        return {
            "event_count": len(events),
            "event_types": list(event_types),
            "detectors": list(detectors),
            "severities": list(severities),
            "first_seen": incident.first_seen.isoformat() if incident.first_seen else None,
            "last_seen": incident.last_seen.isoformat() if incident.last_seen else None,
            "correlation_group_id": incident.correlation_group_id,
            "attack_stages": incident.metadata.get("attack_stages", []),
        }
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get engine statistics."""
        return {
            **self._stats,
            "config": self.config.to_dict(),
        }
