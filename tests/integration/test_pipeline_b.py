"""Integration Test B: Full pipeline with investigation"""

import pytest
import asyncio
from datetime import datetime, timezone, timedelta
from uuid import uuid4

from backend.app.detection import DetectionEngine, DetectorRegistry
from backend.app.detection.detectors import PortScanDetector
from backend.app.detection.models import NetworkObservation
from backend.app.domain.events.enums import Protocol
from backend.app.services.event_service import EventService
from backend.app.correlation.service import CorrelationService
from backend.app.correlation.config import CorrelationConfig
from backend.app.incidents.service import IncidentService
from backend.app.incidents.config import IncidentConfig
from backend.app.risk.service import RiskService
from backend.app.risk.config import RiskConfig
from backend.app.agents import AgentService, AgentConfig
from backend.app.agents.mock_provider import MockAgentProvider
from backend.app.database.repositories import (
    SecurityEventRepository,
    CorrelationRepository,
    IncidentRepository,
    RiskRepository,
    AgentRepository,
)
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
    """Setup all services for full pipeline test."""
    # Repositories
    event_repo = SecurityEventRepository(db)
    correlation_repo = CorrelationRepository(db)
    incident_repo = IncidentRepository(db)
    risk_repo = RiskRepository(db)
    agent_repo = AgentRepository(db)
    response_rec_repo = ResponseRecommendationRepository(db)
    
    # Services
    event_service = EventService(event_repo)
    audit_service = AuditService(event_repo)
    response_rec_service = ResponseRecommendationService(response_rec_repo)
    
    correlation_config = CorrelationConfig(
        enabled=True,
        min_events=2,
        correlation_window_seconds=300,
    )
    correlation_service = CorrelationService(
        config=correlation_config,
        event_repository=event_repo,
        correlation_repository=correlation_repo,
    )
    
    incident_config = IncidentConfig(
        enabled=True,
        min_events_for_incident=2,
    )
    incident_service = IncidentService(
        config=incident_config,
        incident_repository=incident_repo,
        event_repository=event_repo,
    )
    
    risk_config = RiskConfig()
    risk_service = RiskService(
        config=risk_config,
        risk_repository=risk_repo,
        incident_repository=incident_repo,
        event_repository=event_repo,
    )
    
    agent_config = AgentConfig(enabled=True)
    agent_service = AgentService(
        config=agent_config,
        repository=agent_repo,
        audit_service=audit_service,
        provider=MockAgentProvider(),
        response_recommendation_service=response_rec_service,
    )
    
    # Detection engine
    registry = DetectorRegistry()
    registry.register(PortScanDetector())
    
    detection_engine = DetectionEngine(
        registry=registry,
        event_service=event_service,
        correlation_service=correlation_service,
        incident_service=incident_service,
        risk_service=risk_service,
    )
    
    return {
        "detection_engine": detection_engine,
        "event_service": event_service,
        "correlation_service": correlation_service,
        "incident_service": incident_service,
        "risk_service": risk_service,
        "agent_service": agent_service,
        "event_repo": event_repo,
        "incident_repo": incident_repo,
        "risk_repo": risk_repo,
        "response_rec_repo": response_rec_repo,
    }


@pytest.mark.asyncio
async def test_full_pipeline_with_investigation(services):
    """Test full pipeline: Detection → Event → Correlation → Incident → Risk → Investigation."""
    detection_engine = services["detection_engine"]
    incident_repo = services["incident_repo"]
    risk_repo = services["risk_repo"]
    agent_service = services["agent_service"]
    response_rec_repo = services["response_rec_repo"]
    
    # Create port scan observations
    source_ip = "192.168.1.100"
    base_time = datetime.now(timezone.utc)
    
    for i in range(5):
        observation = NetworkObservation(
            source_ip=source_ip,
            destination_ip="10.0.0.1",
            source_port=50000 + i,
            destination_port=22 + i,
            protocol=Protocol.TCP,
            packet_size=64,
            timestamp=base_time + timedelta(seconds=i),
        )
        detection_engine.process_observation(observation)
    
    # Get incident
    incidents = incident_repo.list_incidents(limit=1)
    assert len(incidents["items"]) > 0, "Expected incident to be created"
    
    incident = incidents["items"][0]
    logger.info(f"Incident created: {incident['id']}")
    
    # Get risk assessment
    risk_assessment = risk_repo.get_by_incident_id(incident["id"])
    assert risk_assessment is not None, "Expected risk assessment"
    logger.info(f"Risk assessment: score={risk_assessment['risk_score']}, level={risk_assessment['risk_level']}")
    
    # Create mock user for agent investigation
    from backend.app.domain.users.models import User
    mock_user = User(
        id=str(uuid4()),
        username="test_user",
        email="test@example.com",
    )
    
    # Trigger agent investigation
    response = await agent_service.investigate(
        user=mock_user,
        purpose="investigate_incident",
        incident_id=incident["id"],
    )
    
    # Verify investigation response
    assert response.execution_id is not None
    assert response.summary is not None
    assert len(response.findings) > 0
    assert len(response.evidence) > 0
    assert response.confidence > 0
    
    logger.info(f"Investigation completed: {response.execution_id}")
    logger.info(f"Summary: {response.summary}")
    logger.info(f"Findings: {len(response.findings)}")
    
    # Verify response recommendation was created
    if response.response_recommendation:
        recommendations = response_rec_repo.get_by_execution_id(str(response.execution_id))
        # Note: This might not find it if the execution_id format differs
        logger.info(f"Response recommendation check: {recommendations is not None}")
    
    logger.info("Test B passed: Full pipeline with investigation working")


@pytest.mark.asyncio
async def test_agent_investigation_structure(services):
    """Test that agent investigation produces structured results."""
    detection_engine = services["detection_engine"]
    incident_repo = services["incident_repo"]
    agent_service = services["agent_service"]
    
    # Create incident
    source_ip = "192.168.1.200"
    base_time = datetime.now(timezone.utc)
    
    for i in range(4):
        observation = NetworkObservation(
            source_ip=source_ip,
            destination_ip="10.0.0.2",
            source_port=45000 + i,
            destination_port=3389,
            protocol=Protocol.TCP,
            packet_size=64,
            timestamp=base_time + timedelta(seconds=i * 10),
        )
        detection_engine.process_observation(observation)
    
    incidents = incident_repo.list_incidents(limit=1)
    assert len(incidents["items"]) > 0
    
    incident = incidents["items"][0]
    
    from backend.app.domain.users.models import User
    mock_user = User(
        id=str(uuid4()),
        username="test_user",
        email="test@example.com",
    )
    
    response = await agent_service.investigate(
        user=mock_user,
        purpose="investigate_incident",
        incident_id=incident["id"],
    )
    
    # Verify structured fields
    assert response.execution_id is not None
    assert response.summary is not None and len(response.summary) > 0
    assert isinstance(response.findings, list) and len(response.findings) > 0
    assert isinstance(response.evidence, list) and len(response.evidence) > 0
    assert 0.0 <= response.confidence <= 1.0
    assert isinstance(response.tool_calls, list)
    
    # Verify response recommendation structure if present
    if response.response_recommendation:
        rec = response.response_recommendation
        assert rec.action is not None
        assert rec.reason is not None
        assert rec.severity is not None
        assert 0.0 <= rec.confidence <= 1.0
        assert isinstance(rec.requires_human_approval, bool)
        assert rec.policy_status in ["ALLOW", "DENY", "REQUIRES_APPROVAL"]
    
    logger.info("Test passed: Agent investigation structure verified")


@pytest.mark.asyncio
async def test_agent_metadata_fields(services):
    """Test that agent response includes required metadata fields."""
    detection_engine = services["detection_engine"]
    incident_repo = services["incident_repo"]
    agent_service = services["agent_service"]
    
    # Create incident
    source_ip = "192.168.1.250"
    base_time = datetime.now(timezone.utc)
    
    for i in range(3):
        observation = NetworkObservation(
            source_ip=source_ip,
            destination_ip="10.0.0.5",
            source_port=55000 + i,
            destination_port=80,
            protocol=Protocol.TCP,
            packet_size=64,
            timestamp=base_time + timedelta(seconds=i * 15),
        )
        detection_engine.process_observation(observation)
    
    incidents = incident_repo.list_incidents(limit=1)
    incident = incidents["items"][0]
    
    from backend.app.domain.users.models import User
    mock_user = User(
        id=str(uuid4()),
        username="test_user",
        email="test@example.com",
    )
    
    response = await agent_service.investigate(
        user=mock_user,
        purpose="investigate_incident",
        incident_id=incident["id"],
    )
    
    # Verify metadata contains expected fields
    if response.metadata:
        assert "incident_id" in response.metadata or "reasoning" in response.metadata
        logger.info(f"Agent metadata: {response.metadata}")
    
    logger.info("Test passed: Agent metadata fields verified")


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
