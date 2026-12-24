"""Risk database models."""

from datetime import datetime
from typing import Optional, List, Dict, Any
from sqlalchemy import (
    Column,
    String,
    DateTime,
    Integer,
    Float,
    JSON,
    ForeignKey,
    Index,
    Text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import relationship

from backend.app.database.models.base import BaseModel


class RiskAssessmentModel(BaseModel):
    """Database model for risk assessments."""
    
    __tablename__ = "risk_assessments"
    
    # Core identity
    assessment_id = Column(String(36), nullable=False, unique=True, index=True)
    incident_id = Column(String(36), nullable=False, index=True)
    
    # Risk values
    risk_score = Column(Float, nullable=False)
    risk_level = Column(String(20), nullable=False)
    confidence = Column(Float, nullable=False)
    
    # Supporting data
    reason_codes = Column(JSON().with_variant(JSONB, "postgresql"), nullable=True)
    factors = Column(JSON().with_variant(JSONB, "postgresql"), nullable=True)
    
    # Metadata
    rule_version = Column(String(20), nullable=False)
    calculated_at = Column(DateTime(timezone=True), nullable=False)
    
    # Evidence summary
    evidence_summary = Column(JSON().with_variant(JSONB, "postgresql"), nullable=True)
    
    __table_args__ = (
        Index("ix_risk_assessments_incident_updated", "incident_id", "updated_at"),
        Index("ix_risk_assessments_risk_level_score", "risk_level", "risk_score"),
        Index("ix_risk_assessments_calculated_at", "calculated_at"),
    )
    
    def to_domain(self):
        """Convert to domain model."""
        from backend.app.risk.models import RiskAssessment, RiskFactor
        from backend.app.risk.enums import RiskLevel, ReasonCode
        
        assessment = RiskAssessment(
            id=self.id,
            assessment_id=self.assessment_id,
            incident_id=self.incident_id,
            risk_score=self.risk_score,
            risk_level=RiskLevel(self.risk_level),
            confidence=self.confidence,
            rule_version=self.rule_version,
            calculated_at=self.calculated_at,
            evidence_summary=self.evidence_summary or {},
        )
        
        # Convert reason codes
        if self.reason_codes:
            assessment.reason_codes = [ReasonCode(code) for code in self.reason_codes]
        
        # Convert factors
        if self.factors:
            for factor_data in self.factors:
                factor = RiskFactor(
                    reason_code=ReasonCode(factor_data["reason_code"]),
                    weight=factor_data["weight"],
                    contribution=factor_data["contribution"],
                    explanation=factor_data["explanation"],
                    observed_value=factor_data.get("observed_value"),
                    threshold=factor_data.get("threshold"),
                    metadata=factor_data.get("metadata", {}),
                )
                assessment.factors.append(factor)
        
        return assessment
    
    @classmethod
    def from_domain(cls, assessment):
        """Create database model from domain."""
        return cls(
            id=assessment.id,
            assessment_id=assessment.assessment_id,
            incident_id=assessment.incident_id,
            risk_score=assessment.risk_score,
            risk_level=assessment.risk_level.value,
            confidence=assessment.confidence,
            reason_codes=[r.value for r in assessment.reason_codes],
            factors=[f.to_dict() for f in assessment.factors],
            rule_version=assessment.rule_version,
            calculated_at=assessment.calculated_at,
            evidence_summary=assessment.evidence_summary,
        )
