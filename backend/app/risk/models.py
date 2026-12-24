"""Risk domain models."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
from uuid import uuid4

from backend.app.risk.enums import RiskLevel, ReasonCode


@dataclass
class RiskFactor:
    """Contributing factor to risk assessment."""
    
    reason_code: ReasonCode
    weight: float
    contribution: float
    explanation: str
    observed_value: Optional[Any] = None
    threshold: Optional[Any] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "reason_code": self.reason_code.value,
            "weight": self.weight,
            "contribution": self.contribution,
            "explanation": self.explanation,
            "observed_value": self.observed_value,
            "threshold": self.threshold,
            "metadata": self.metadata,
        }


@dataclass
class RiskAssessment:
    """Risk assessment for an incident."""
    
    # Core identity
    id: str = field(default_factory=lambda: str(uuid4()))
    assessment_id: str = field(default_factory=lambda: str(uuid4()))
    incident_id: str = ""
    
    # Risk values
    risk_score: float = 0.0
    risk_level: RiskLevel = RiskLevel.LOW
    confidence: float = 0.0
    
    # Supporting data
    reason_codes: List[ReasonCode] = field(default_factory=list)
    factors: List[RiskFactor] = field(default_factory=list)
    
    # Metadata
    rule_version: str = "1.0"
    calculated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    # Evidence summary
    evidence_summary: Dict[str, Any] = field(default_factory=dict)
    
    def __post_init__(self):
        """Validate assessment."""
        if not (0.0 <= self.risk_score <= 100.0):
            raise ValueError(f"Risk score must be between 0 and 100, got {self.risk_score}")
        if not (0.0 <= self.confidence <= 1.0):
            raise ValueError(f"Confidence must be between 0.0 and 1.0, got {self.confidence}")
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "assessment_id": self.assessment_id,
            "incident_id": self.incident_id,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level.value,
            "confidence": self.confidence,
            "reason_codes": [r.value for r in self.reason_codes],
            "factors": [f.to_dict() for f in self.factors],
            "rule_version": self.rule_version,
            "calculated_at": self.calculated_at.isoformat(),
            "evidence_summary": self.evidence_summary,
        }
    
    def __getitem__(self, key: str):
        val = getattr(self, key)
        if hasattr(val, "value"):
            return val.value
        return val
