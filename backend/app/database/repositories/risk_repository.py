"""Risk repository."""

from typing import Optional, List, Tuple, Dict, Any
from sqlalchemy.orm import Session
from sqlalchemy import desc, func, and_

from backend.app.database.models.risk import RiskAssessmentModel
from backend.app.risk.models import RiskAssessment
from backend.app.risk.enums import RiskLevel
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class RiskRepository:
    """Repository for risk persistence."""
    
    def __init__(self, session: Session):
        """Initialize repository with database session."""
        self.session = session
    
    def save(self, assessment: RiskAssessment) -> RiskAssessment:
        """
        Save risk assessment.
        
        Args:
            assessment: Risk assessment to save
            
        Returns:
            RiskAssessment: Saved assessment
        """
        model = RiskAssessmentModel.from_domain(assessment)
        self.session.add(model)
        self.session.commit()
        return assessment
    
    def get_by_id(self, assessment_id: str) -> Optional[RiskAssessment]:
        """Get risk assessment by ID."""
        model = self.session.query(RiskAssessmentModel).filter(
            RiskAssessmentModel.assessment_id == assessment_id
        ).first()
        
        if model:
            return model.to_domain()
        return None
    
    def get_latest_for_incident(self, incident_id: str) -> Optional[RiskAssessment]:
        """Get latest risk assessment for an incident."""
        ids = [incident_id] if isinstance(incident_id, str) else list(incident_id)
        model = self.session.query(RiskAssessmentModel).filter(
            RiskAssessmentModel.incident_id.in_(ids)
        ).order_by(
            desc(RiskAssessmentModel.calculated_at)
        ).first()
        
        if model:
            return model.to_domain()
        return None
    
    def get_by_incident_id(self, incident_id: str) -> Optional[RiskAssessment]:
        """Get latest risk assessment for an incident."""
        return self.get_latest_for_incident(incident_id)
    
    def get_history_for_incident(
        self,
        incident_id: str,
        limit: int = 10,
    ) -> List[RiskAssessment]:
        """Get risk assessment history for an incident."""
        ids = [incident_id] if isinstance(incident_id, str) else list(incident_id)
        models = self.session.query(RiskAssessmentModel).filter(
            RiskAssessmentModel.incident_id.in_(ids)
        ).order_by(
            desc(RiskAssessmentModel.calculated_at)
        ).limit(limit).all()
        
        return [m.to_domain() for m in models]
    
    def get_by_incident_ids(
        self,
        incident_ids: List[str],
        limit: int = 100,
    ) -> List[RiskAssessment]:
        """Get latest assessments for multiple incidents."""
        # Get latest assessment ID per incident
        subquery = self.session.query(
            RiskAssessmentModel.incident_id,
            func.max(RiskAssessmentModel.calculated_at).label('max_created')
        ).filter(
            RiskAssessmentModel.incident_id.in_(incident_ids)
        ).group_by(RiskAssessmentModel.incident_id).subquery()
        
        models = self.session.query(RiskAssessmentModel).join(
            subquery,
            and_(
                RiskAssessmentModel.incident_id == subquery.c.incident_id,
                RiskAssessmentModel.calculated_at == subquery.c.max_created
            )
        ).limit(limit).all()
        
        return [m.to_domain() for m in models]
    
    def get_summary(self) -> Dict[str, Any]:
        """Get risk summary."""
        # Get latest assessment per incident
        subquery = self.session.query(
            RiskAssessmentModel.incident_id,
            func.max(RiskAssessmentModel.calculated_at).label('max_created')
        ).group_by(RiskAssessmentModel.incident_id).subquery()
        
        models = self.session.query(RiskAssessmentModel).join(
            subquery,
            and_(
                RiskAssessmentModel.incident_id == subquery.c.incident_id,
                RiskAssessmentModel.calculated_at == subquery.c.max_created
            )
        ).all()
        
        total = len(models)
        
        risk_levels = {}
        for level in RiskLevel:
            count = sum(1 for m in models if m.risk_level == level.value)
            risk_levels[level.value] = count
        
        # Average score
        if total > 0:
            avg_score = sum(m.risk_score for m in models) / total
        else:
            avg_score = 0.0
        
        # Highest risk incidents
        highest = sorted(models, key=lambda m: m.risk_score, reverse=True)[:5]
        
        return {
            "total": total,
            "risk_levels": risk_levels,
            "average_score": round(avg_score, 2),
            "highest_risk": [
                {
                    "incident_id": m.incident_id,
                    "risk_score": m.risk_score,
                    "risk_level": m.risk_level,
                    "calculated_at": m.calculated_at.isoformat(),
                }
                for m in highest
            ],
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    
    def get_incidents_by_risk_level(
        self,
        risk_level: RiskLevel,
        limit: int = 100,
        offset: int = 0,
    ) -> Tuple[List[RiskAssessment], int]:
        """Get incidents by risk level."""
        # Get latest assessment per incident
        subquery = self.session.query(
            RiskAssessmentModel.incident_id,
            func.max(RiskAssessmentModel.calculated_at).label('max_created')
        ).group_by(RiskAssessmentModel.incident_id).subquery()
        
        query = self.session.query(RiskAssessmentModel).join(
            subquery,
            and_(
                RiskAssessmentModel.incident_id == subquery.c.incident_id,
                RiskAssessmentModel.calculated_at == subquery.c.max_created
            )
        ).filter(
            RiskAssessmentModel.risk_level == risk_level.value
        )
        
        total = query.count()
        models = query.order_by(
            desc(RiskAssessmentModel.risk_score)
        ).limit(limit).offset(offset).all()
        
        return [m.to_domain() for m in models], total


# Import needed for default_factory
from datetime import datetime, timezone
