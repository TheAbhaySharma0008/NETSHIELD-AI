"""Response recommendation service."""

from typing import Optional, List, Dict, Any
from uuid import UUID

from backend.app.database.repositories.response_recommendation_repository import ResponseRecommendationRepository
from backend.app.agents.models import ResponseRecommendation as AgentResponseRecommendation
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class ResponseRecommendationService:
    """Service for managing response recommendations."""
    
    def __init__(self, repository: ResponseRecommendationRepository):
        """Initialize service.
        
        Args:
            repository: Response recommendation repository
        """
        self.repository = repository
    
    def create_from_agent_response(
        self,
        agent_recommendation: AgentResponseRecommendation,
        execution_id: str,
    ) -> Dict[str, Any]:
        """Create recommendation from agent response.
        
        Args:
            agent_recommendation: Response recommendation from agent
            execution_id: Execution ID
            
        Returns:
            Dict[str, Any]: Created recommendation
        """
        recommendation_data = {
            "incident_id": agent_recommendation.incident_id,
            "execution_id": UUID(execution_id) if execution_id else None,
            "action": agent_recommendation.action,
            "reason": agent_recommendation.reason,
            "severity": agent_recommendation.severity,
            "confidence": agent_recommendation.confidence,
            "requires_human_approval": agent_recommendation.requires_human_approval,
            "policy_status": agent_recommendation.policy_status,
            "metadata": agent_recommendation.metadata,
        }
        
        recommendation = self.repository.create(recommendation_data)
        
        logger.info(
            "Response recommendation created from agent",
            recommendation_id=str(recommendation.id),
            action=recommendation.action,
            policy_status=recommendation.policy_status,
        )
        
        return recommendation.to_dict()
    
    def get_by_id(self, recommendation_id: str) -> Optional[Dict[str, Any]]:
        """Get recommendation by ID.
        
        Args:
            recommendation_id: Recommendation ID
            
        Returns:
            Optional[Dict[str, Any]]: Recommendation if found
        """
        recommendation = self.repository.get_by_id(UUID(recommendation_id))
        return recommendation.to_dict() if recommendation else None
    
    def get_by_incident_id(self, incident_id: str) -> List[Dict[str, Any]]:
        """Get recommendations by incident ID.
        
        Args:
            incident_id: Incident ID
            
        Returns:
            List[Dict[str, Any]]: Recommendations for incident
        """
        recommendations = self.repository.get_by_incident_id(UUID(incident_id))
        return [r.to_dict() for r in recommendations]
    
    def list_pending_approvals(self, limit: int = 100) -> List[Dict[str, Any]]:
        """List recommendations pending approval.
        
        Args:
            limit: Maximum number of results
            
        Returns:
            List[Dict[str, Any]]: Pending recommendations
        """
        recommendations = self.repository.list_pending_approvals(limit)
        return [r.to_dict() for r in recommendations]
    
    def approve(
        self,
        recommendation_id: str,
        reviewed_by: str,
        notes: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Approve a recommendation.
        
        Args:
            recommendation_id: Recommendation ID
            reviewed_by: User ID of reviewer
            notes: Optional review notes
            
        Returns:
            Optional[Dict[str, Any]]: Updated recommendation
        """
        recommendation = self.repository.approve(
            UUID(recommendation_id),
            reviewed_by,
            notes,
        )
        return recommendation.to_dict() if recommendation else None
    
    def reject(
        self,
        recommendation_id: str,
        reviewed_by: str,
        notes: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Reject a recommendation.
        
        Args:
            recommendation_id: Recommendation ID
            reviewed_by: User ID of reviewer
            notes: Optional review notes
            
        Returns:
            Optional[Dict[str, Any]]: Updated recommendation
        """
        recommendation = self.repository.reject(
            UUID(recommendation_id),
            reviewed_by,
            notes,
        )
        return recommendation.to_dict() if recommendation else None
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get recommendation statistics.
        
        Returns:
            Dict[str, Any]: Statistics
        """
        return self.repository.get_statistics()
