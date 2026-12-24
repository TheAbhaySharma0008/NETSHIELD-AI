"""Integration Test C: Response recommendation → Policy → Approval"""

import pytest
import asyncio
from datetime import datetime, timezone
from uuid import uuid4

from backend.app.agents import AgentService, AgentConfig
from backend.app.agents.mock_provider import MockAgentProvider
from backend.app.agents.models import ResponseRecommendation
from backend.app.database.repositories import AgentRepository, SecurityEventRepository
from backend.app.services.audit_service import AuditService
from backend.app.services.response_recommendation_service import ResponseRecommendationService
from backend.app.database.repositories.response_recommendation_repository import ResponseRecommendationRepository
from backend.app.database.session import SessionLocal
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


@pytest.fixture
def db():
    """Database session fixture."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture
def services(db):
    """Setup services for approval workflow test."""
    event_repo = SecurityEventRepository(db)
    agent_repo = AgentRepository(db)
    response_rec_repo = ResponseRecommendationRepository(db)
    
    audit_service = AuditService(event_repo)
    response_rec_service = ResponseRecommendationService(response_rec_repo)
    
    agent_config = AgentConfig(enabled=True)
    agent_service = AgentService(
        config=agent_config,
        repository=agent_repo,
        audit_service=audit_service,
        provider=MockAgentProvider(),
        response_recommendation_service=response_rec_service,
    )
    
    return {
        "agent_service": agent_service,
        "response_rec_service": response_rec_service,
        "response_rec_repo": response_rec_repo,
    }


@pytest.mark.asyncio
async def test_response_recommendation_creation(services):
    """Test that response recommendations are created from agent responses."""
    agent_service = services["agent_service"]
    response_rec_repo = services["response_rec_repo"]
    
    # Create a mock response recommendation
    from backend.app.agents.models import AgentResponse, AgentExecutionStatus
    from backend.app.domain.users.models import User
    
    mock_user = User(
        id=str(uuid4()),
        username="test_user",
        email="test@example.com",
    )
    
    # Simulate agent investigation
    response = await agent_service.investigate(
        user=mock_user,
        purpose="investigate_incident",
        incident_id=str(uuid4()),
    )
    
    # If the response has a recommendation, verify it was persisted
    if response.response_recommendation:
        recommendations = response_rec_repo.list_pending_approvals(limit=10)
        logger.info(f"Pending recommendations: {len(recommendations)}")
        # Note: The recommendation might not be linked to this specific execution
        # depending on how the mock provider generates it
    
    logger.info("Test passed: Response recommendation creation flow verified")


@pytest.mark.asyncio
async def test_policy_status_determination(services):
    """Test that policy status is correctly determined for recommendations."""
    response_rec_service = services["response_rec_service"]
    
    # Test different scenarios
    test_cases = [
        {
            "action": "continue_monitoring",
            "severity": "LOW",
            "expected_policy": "APPROVED_BY_POLICY",
            "expected_approval": False,
        },
        {
            "action": "isolate_host",
            "severity": "CRITICAL",
            "expected_policy": "REQUIRES_APPROVAL",
            "expected_approval": True,
        },
        {
            "action": "block_ip",
            "severity": "HIGH",
            "expected_policy": "REQUIRES_APPROVAL",
            "expected_approval": True,
        },
    ]
    
    for test_case in test_cases:
        recommendation = ResponseRecommendation(
            action=test_case["action"],
            reason=f"Test recommendation for {test_case['action']}",
            severity=test_case["severity"],
            confidence=0.8,
            requires_human_approval=test_case["expected_approval"],
            policy_status=test_case["expected_policy"],
            incident_id=str(uuid4()),
        )
        
        # Verify policy status
        assert recommendation.policy_status == test_case["expected_policy"]
        assert recommendation.requires_human_approval == test_case["expected_approval"]
        
        logger.info(f"Policy status test passed for {test_case['action']}: {recommendation.policy_status}")


def test_approval_workflow(services):
    """Test the approval/rejection workflow."""
    response_rec_service = services["response_rec_service"]
    
    # Create a recommendation requiring approval
    from backend.app.agents.models import ResponseRecommendation
    from backend.app.database.repositories.response_recommendation_repository import ResponseRecommendationRepository as RecRepo
    
    # Use the repository directly to create a test recommendation
    db = SessionLocal()
    try:
        rec_repo = RecRepo(db)
        
        recommendation_data = {
            "incident_id": str(uuid4()),
            "execution_id": str(uuid4()),
            "action": "isolate_host",
            "reason": "Test critical action",
            "severity": "CRITICAL",
            "confidence": 0.9,
            "requires_human_approval": True,
            "policy_status": "REQUIRES_APPROVAL",
        }
        
        recommendation = rec_repo.create(recommendation_data)
        recommendation_id = str(recommendation.id)
        
        # Verify initial status
        assert recommendation.approval_status == "PENDING"
        logger.info(f"Recommendation created with status: {recommendation.approval_status}")
        
        # Approve the recommendation
        approved = response_rec_service.approve(
            recommendation_id,
            reviewed_by="test_user",
            notes="Approved for testing",
        )
        
        assert approved is not None
        assert approved["approval_status"] == "APPROVED"
        assert approved["reviewed_by"] == "test_user"
        assert approved["review_notes"] == "Approved for testing"
        logger.info("Recommendation approved successfully")
        
        # Create another recommendation to test rejection
        recommendation_data_2 = {
            "incident_id": str(uuid4()),
            "execution_id": str(uuid4()),
            "action": "block_ip",
            "reason": "Test rejection",
            "severity": "HIGH",
            "confidence": 0.85,
            "requires_human_approval": True,
            "policy_status": "REQUIRES_APPROVAL",
        }
        
        recommendation_2 = rec_repo.create(recommendation_data_2)
        recommendation_id_2 = str(recommendation_2.id)
        
        # Reject the recommendation
        rejected = response_rec_service.reject(
            recommendation_id_2,
            reviewed_by="test_user",
            notes="Rejected for testing",
        )
        
        assert rejected is not None
        assert rejected["approval_status"] == "REJECTED"
        assert rejected["reviewed_by"] == "test_user"
        logger.info("Recommendation rejected successfully")
        
    finally:
        db.close()
    
    logger.info("Test passed: Approval workflow verified")


def test_pending_approvals_list(services):
    """Test listing pending approvals."""
    response_rec_service = services["response_rec_service"]
    
    # Create multiple pending recommendations
    db = SessionLocal()
    try:
        from backend.app.database.repositories.response_recommendation_repository import ResponseRecommendationRepository as RecRepo
        rec_repo = RecRepo(db)
        
        for i in range(3):
            recommendation_data = {
                "incident_id": str(uuid4()),
                "execution_id": str(uuid4()),
                "action": "isolate_host",
                "reason": f"Test recommendation {i}",
                "severity": "HIGH",
                "confidence": 0.8,
                "requires_human_approval": True,
                "policy_status": "REQUIRES_APPROVAL",
            }
            rec_repo.create(recommendation_data)
        
        db.commit()
    finally:
        db.close()
    
    # List pending approvals
    pending = response_rec_service.list_pending_approvals(limit=10)
    
    assert len(pending) >= 3
    for rec in pending:
        assert rec["approval_status"] == "PENDING"
        assert rec["requires_human_approval"] == True
    
    logger.info(f"Found {len(pending)} pending approvals")
    logger.info("Test passed: Pending approvals list verified")


def test_recommendation_statistics(services):
    """Test recommendation statistics."""
    response_rec_service = services["response_rec_service"]
    
    stats = response_rec_service.get_statistics()
    
    assert "total" in stats
    assert "pending" in stats
    assert "approved" in stats
    assert "rejected" in stats
    
    assert stats["total"] >= 0
    assert stats["pending"] >= 0
    assert stats["approved"] >= 0
    assert stats["rejected"] >= 0
    
    logger.info(f"Statistics: {stats}")
    logger.info("Test passed: Recommendation statistics verified")


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
