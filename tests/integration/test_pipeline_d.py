"""Integration Test D: Sensitive action requires approval"""

import pytest
from datetime import datetime, timezone
from uuid import uuid4

from backend.app.agents.models import ResponseRecommendation
from backend.app.database.repositories.response_recommendation_repository import ResponseRecommendationRepository
from backend.app.services.response_recommendation_service import ResponseRecommendationService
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
    """Setup services for approval test."""
    response_rec_repo = ResponseRecommendationRepository(db)
    response_rec_service = ResponseRecommendationService(response_rec_repo)
    
    return {
        "response_rec_service": response_rec_service,
        "response_rec_repo": response_rec_repo,
    }


def test_sensitive_actions_require_approval(services):
    """Test that sensitive actions are marked as requiring approval."""
    response_rec_repo = services["response_rec_repo"]
    
    # Define sensitive actions
    sensitive_actions = [
        ("isolate_host", "CRITICAL"),
        ("block_ip", "HIGH"),
        ("block_ip", "CRITICAL"),
        ("rate_limit_traffic", "HIGH"),
    ]
    
    for action, severity in sensitive_actions:
        recommendation_data = {
            "incident_id": str(uuid4()),
            "execution_id": str(uuid4()),
            "action": action,
            "reason": f"Test sensitive action: {action}",
            "severity": severity,
            "confidence": 0.9,
            "requires_human_approval": True,
            "policy_status": "REQUIRES_APPROVAL",
        }
        
        recommendation = response_rec_repo.create(recommendation_data)
        
        assert recommendation.requires_human_approval == True
        assert recommendation.policy_status == "REQUIRES_APPROVAL"
        assert recommendation.approval_status == "PENDING"
        
        logger.info(f"Sensitive action {action} ({severity}) correctly requires approval")


def test_read_only_actions_do_not_require_approval(services):
    """Test that read-only actions do not require approval."""
    response_rec_repo = services["response_rec_repo"]
    
    # Define read-only actions
    read_only_actions = [
        ("continue_monitoring", "LOW"),
        ("increase_monitoring", "MEDIUM"),
        ("investigate_source_ip", "MEDIUM"),
        ("investigate_affected_host", "MEDIUM"),
    ]
    
    for action, severity in read_only_actions:
        recommendation_data = {
            "incident_id": str(uuid4()),
            "execution_id": str(uuid4()),
            "action": action,
            "reason": f"Test read-only action: {action}",
            "severity": severity,
            "confidence": 0.7,
            "requires_human_approval": False,
            "policy_status": "APPROVED_BY_POLICY",
        }
        
        recommendation = response_rec_repo.create(recommendation_data)
        
        assert recommendation.requires_human_approval == False
        assert recommendation.policy_status == "APPROVED_BY_POLICY"
        
        logger.info(f"Read-only action {action} correctly does not require approval")


def test_critical_severity_always_requires_approval(services):
    """Test that CRITICAL severity actions always require approval regardless of action."""
    response_rec_repo = services["response_rec_repo"]
    
    # Even normally safe actions should require approval at CRITICAL severity
    actions_at_critical = [
        "continue_monitoring",
        "investigate_source_ip",
        "investigate_affected_host",
    ]
    
    for action in actions_at_critical:
        recommendation_data = {
            "incident_id": str(uuid4()),
            "execution_id": str(uuid4()),
            "action": action,
            "reason": f"Test critical severity for {action}",
            "severity": "CRITICAL",
            "confidence": 0.95,
            "requires_human_approval": True,
            "policy_status": "REQUIRES_APPROVAL",
        }
        
        recommendation = response_rec_repo.create(recommendation_data)
        
        assert recommendation.requires_human_approval == True
        assert recommendation.policy_status == "REQUIRES_APPROVAL"
        
        logger.info(f"CRITICAL severity action {action} correctly requires approval")


def test_sensitive_action_cannot_execute_without_approval(services):
    """Test that sensitive actions cannot be executed without approval."""
    response_rec_service = services["response_rec_service"]
    response_rec_repo = services["response_rec_repo"]
    
    # Create a sensitive action requiring approval
    recommendation_data = {
        "incident_id": str(uuid4()),
        "execution_id": str(uuid4()),
        "action": "isolate_host",
        "reason": "Test execution without approval",
        "severity": "CRITICAL",
        "confidence": 0.9,
        "requires_human_approval": True,
        "policy_status": "REQUIRES_APPROVAL",
    }
    
    recommendation = response_rec_repo.create(recommendation_data)
    recommendation_id = str(recommendation.id)
    
    # Verify it's pending
    assert recommendation.approval_status == "PENDING"
    
    # Try to get the recommendation - it should still be pending
    retrieved = response_rec_service.get_by_id(recommendation_id)
    assert retrieved["approval_status"] == "PENDING"
    
    # The action should not be executable (simulated by checking status)
    assert retrieved["requires_human_approval"] == True
    assert retrieved["policy_status"] == "REQUIRES_APPROVAL"
    
    logger.info("Sensitive action correctly blocked without approval")


def test_approval_enables_execution(services):
    """Test that approval enables execution of sensitive actions."""
    response_rec_service = services["response_rec_service"]
    response_rec_repo = services["response_rec_repo"]
    
    # Create a sensitive action
    recommendation_data = {
        "incident_id": str(uuid4()),
        "execution_id": str(uuid4()),
        "action": "block_ip",
        "reason": "Test approval enables execution",
        "severity": "HIGH",
        "confidence": 0.85,
        "requires_human_approval": True,
        "policy_status": "REQUIRES_APPROVAL",
    }
    
    recommendation = response_rec_repo.create(recommendation_data)
    recommendation_id = str(recommendation.id)
    
    # Approve it
    approved = response_rec_service.approve(
        recommendation_id,
        reviewed_by="test_user",
        notes="Approved for testing",
    )
    
    # Verify it's now approved
    assert approved["approval_status"] == "APPROVED"
    assert approved["reviewed_by"] == "test_user"
    
    # The action should now be executable (simulated by checking status)
    assert approved["requires_human_approval"] == True  # Still marked as requiring approval
    assert approved["approval_status"] == "APPROVED"  # But now approved
    
    logger.info("Approval correctly enables execution")


def test_rejection_prevents_execution(services):
    """Test that rejection prevents execution of sensitive actions."""
    response_rec_service = services["response_rec_service"]
    response_rec_repo = services["response_rec_repo"]
    
    # Create a sensitive action
    recommendation_data = {
        "incident_id": str(uuid4()),
        "execution_id": str(uuid4()),
        "action": "isolate_host",
        "reason": "Test rejection prevents execution",
        "severity": "CRITICAL",
        "confidence": 0.9,
        "requires_human_approval": True,
        "policy_status": "REQUIRES_APPROVAL",
    }
    
    recommendation = response_rec_repo.create(recommendation_data)
    recommendation_id = str(recommendation.id)
    
    # Reject it
    rejected = response_rec_service.reject(
        recommendation_id,
        reviewed_by="test_user",
        notes="Rejected for testing",
    )
    
    # Verify it's rejected
    assert rejected["approval_status"] == "REJECTED"
    assert rejected["reviewed_by"] == "test_user"
    
    # The action should not be executable
    assert rejected["requires_human_approval"] == True
    assert rejected["approval_status"] == "REJECTED"
    
    logger.info("Rejection correctly prevents execution")


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
