"""Response recommendation repository."""

from typing import Optional, List, Dict, Any, Union
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from uuid import UUID

from backend.app.database.models.response_recommendation import ResponseRecommendation as ResponseRecommendationModel
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class ResponseRecommendationRepository:
    """Repository for response recommendations."""
    
    def __init__(self, db: Session):
        """Initialize repository.
        
        Args:
            db: Database session
        """
        self.db = db
    
    def create(self, recommendation_data: Dict[str, Any]) -> ResponseRecommendationModel:
        """Create a response recommendation.
        
        Args:
            recommendation_data: Recommendation data
            
        Returns:
            ResponseRecommendationModel: Created recommendation
        """
        try:
            incident_id = recommendation_data.get("incident_id")
            if isinstance(incident_id, str):
                try:
                    incident_id = UUID(incident_id)
                except (ValueError, AttributeError):
                    pass
            execution_id = recommendation_data.get("execution_id")
            if isinstance(execution_id, str):
                try:
                    execution_id = UUID(execution_id)
                except (ValueError, AttributeError):
                    pass

            recommendation = ResponseRecommendationModel(
                incident_id=incident_id,
                execution_id=execution_id,
                action=recommendation_data["action"],
                reason=recommendation_data["reason"],
                severity=recommendation_data["severity"],
                confidence=recommendation_data["confidence"],
                requires_human_approval=recommendation_data["requires_human_approval"],
                policy_status=recommendation_data["policy_status"],
                recommendation_metadata=recommendation_data.get("recommendation_metadata", recommendation_data.get("metadata")),
            )
            
            self.db.add(recommendation)
            self.db.commit()
            self.db.refresh(recommendation)
            
            logger.info(
                "Response recommendation created",
                recommendation_id=str(recommendation.id),
                action=recommendation.action,
                policy_status=recommendation.policy_status,
            )
            
            return recommendation
            
        except Exception as e:
            self.db.rollback()
            logger.error("Failed to create response recommendation", error=str(e), exc_info=True)
            raise
    
    def get_by_id(self, recommendation_id: Union[UUID, str]) -> Optional[ResponseRecommendationModel]:
        """Get recommendation by ID.
        
        Args:
            recommendation_id: Recommendation ID
            
        Returns:
            Optional[ResponseRecommendationModel]: Recommendation if found
        """
        if isinstance(recommendation_id, str):
            try:
                recommendation_id = UUID(recommendation_id)
            except (ValueError, AttributeError):
                pass
        return self.db.query(ResponseRecommendationModel).filter(
            ResponseRecommendationModel.id == recommendation_id
        ).first()
    
    def get_by_incident_id(self, incident_id: Union[UUID, str]) -> List[ResponseRecommendationModel]:
        """Get recommendations by incident ID.
        
        Args:
            incident_id: Incident ID
            
        Returns:
            List[ResponseRecommendationModel]: Recommendations for incident
        """
        if isinstance(incident_id, str):
            try:
                incident_id = UUID(incident_id)
            except (ValueError, AttributeError):
                pass
        return self.db.query(ResponseRecommendationModel).filter(
            ResponseRecommendationModel.incident_id == incident_id
        ).order_by(ResponseRecommendationModel.created_at.desc()).all()
    
    def get_by_execution_id(self, execution_id: Union[UUID, str]) -> Optional[ResponseRecommendationModel]:
        """Get recommendation by execution ID.
        
        Args:
            execution_id: Execution ID
            
        Returns:
            Optional[ResponseRecommendationModel]: Recommendation if found
        """
        if isinstance(execution_id, str):
            try:
                execution_id = UUID(execution_id)
            except (ValueError, AttributeError):
                pass
        return self.db.query(ResponseRecommendationModel).filter(
            ResponseRecommendationModel.execution_id == execution_id
        ).first()
    
    def list_pending_approvals(self, limit: int = 100) -> List[ResponseRecommendationModel]:
        """List recommendations pending approval.
        
        Args:
            limit: Maximum number of results
            
        Returns:
            List[ResponseRecommendationModel]: Pending recommendations
        """
        return self.db.query(ResponseRecommendationModel).filter(
            ResponseRecommendationModel.requires_human_approval == True,
            ResponseRecommendationModel.approval_status == "PENDING"
        ).order_by(ResponseRecommendationModel.created_at.desc()).limit(limit).all()
    
    def approve(self, recommendation_id: UUID, reviewed_by: str, notes: Optional[str] = None) -> Optional[ResponseRecommendationModel]:
        """Approve a recommendation.
        
        Args:
            recommendation_id: Recommendation ID
            reviewed_by: User ID of reviewer
            notes: Optional review notes
            
        Returns:
            Optional[ResponseRecommendationModel]: Updated recommendation
        """
        try:
            recommendation = self.get_by_id(recommendation_id)
            if not recommendation:
                return None
            
            recommendation.approval_status = "APPROVED"
            recommendation.reviewed_at = datetime.now(timezone.utc)
            recommendation.reviewed_by = reviewed_by
            recommendation.review_notes = notes
            
            self.db.commit()
            self.db.refresh(recommendation)
            
            logger.info(
                "Response recommendation approved",
                recommendation_id=str(recommendation_id),
                reviewed_by=reviewed_by,
            )
            
            return recommendation
            
        except Exception as e:
            self.db.rollback()
            logger.error("Failed to approve recommendation", error=str(e), exc_info=True)
            raise
    
    def reject(self, recommendation_id: UUID, reviewed_by: str, notes: Optional[str] = None) -> Optional[ResponseRecommendationModel]:
        """Reject a recommendation.
        
        Args:
            recommendation_id: Recommendation ID
            reviewed_by: User ID of reviewer
            notes: Optional review notes
            
        Returns:
            Optional[ResponseRecommendationModel]: Updated recommendation
        """
        try:
            recommendation = self.get_by_id(recommendation_id)
            if not recommendation:
                return None
            
            recommendation.approval_status = "REJECTED"
            recommendation.reviewed_at = datetime.now(timezone.utc)
            recommendation.reviewed_by = reviewed_by
            recommendation.review_notes = notes
            
            self.db.commit()
            self.db.refresh(recommendation)
            
            logger.info(
                "Response recommendation rejected",
                recommendation_id=str(recommendation_id),
                reviewed_by=reviewed_by,
            )
            
            return recommendation
            
        except Exception as e:
            self.db.rollback()
            logger.error("Failed to reject recommendation", error=str(e), exc_info=True)
            raise
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get recommendation statistics.
        
        Returns:
            Dict[str, Any]: Statistics
        """
        total = self.db.query(ResponseRecommendationModel).count()
        pending = self.db.query(ResponseRecommendationModel).filter(
            ResponseRecommendationModel.approval_status == "PENDING"
        ).count()
        approved = self.db.query(ResponseRecommendationModel).filter(
            ResponseRecommendationModel.approval_status == "APPROVED"
        ).count()
        rejected = self.db.query(ResponseRecommendationModel).filter(
            ResponseRecommendationModel.approval_status == "REJECTED"
        ).count()
        
        return {
            "total": total,
            "pending": pending,
            "approved": approved,
            "rejected": rejected,
        }
