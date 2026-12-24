"""Integration Test A: Detection → Event → Correlation → Incident → Risk"""

import pytest
from datetime import datetime, timezone, timedelta
from uuid import uuid4

from backend.app.detection import DetectionEngine, DetectorRegistry
from backend.app.detection.detectors import PortScanDetector
from backend.app.detection.models import NetworkObservation
from backend.app.domain.events.enums import Protocol, EventType, Severity
from backend.app.services.event_service import EventService
from backend.app.correlation.service import CorrelationService
from backend.app.correlation.config import CorrelationConfig
from backend.app.incidents.service import IncidentService
from backend.app.incidents.config import IncidentConfig
from backend.app.risk.service import RiskService
from backend.app.risk.config import RiskConfig
from backend.app.database.repositories import (
    SecurityEventRepository,
    CorrelationRepository,
    IncidentRepository,
    RiskRepository,
)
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
    """Setup all services for pipeline test."""
    # Repositories
    event_repo = SecurityEventRepository(db)
    correlation_repo = CorrelationRepository(db)
    incident_repo = IncidentRepository(db)
    risk_repo = RiskRepository(db)
    
    # Services
    event_service = EventService(event_repo)
    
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
        "event_repo": event_repo,
        "correlation_repo": correlation_repo,
        "incident_repo": incident_repo,
        "risk_repo": risk_repo,
    }


def test_pipeline_detection_to_risk(services):
    """Test complete pipeline: Detection → Event → Correlation → Incident → Risk."""
    detection_engine = services["detection_engine"]
    event_repo = services["event_repo"]
    correlation_repo = services["correlation_repo"]
    incident_repo = services["incident_repo"]
    risk_repo = services["risk_repo"]
    
    # Create multiple port scan observations to trigger correlation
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
    
    # Verify events were created
    events = event_repo.list_events(limit=10, source_ip=source_ip)
    assert len(events["items"]) >= 5, f"Expected at least 5 events, got {len(events['items'])}"
    logger.info(f"Created {len(events['items'])} security events")
    
    # Verify correlation groups were created
    correlation_groups = correlation_repo.list_open_groups(limit=10)
    assert len(correlation_groups) > 0, "Expected correlation groups to be created"
    logger.info(f"Created {len(correlation_groups)} correlation groups")
    
    # Verify incidents were created
    incidents = incident_repo.list_incidents(limit=10)
    assert len(incidents["items"]) > 0, "Expected incidents to be created"
    logger.info(f"Created {len(incidents['items'])} incidents")
    
    # Verify risk assessments were created
    incident = incidents["items"][0]
    risk_assessment = risk_repo.get_by_incident_id(incident["id"])
    assert risk_assessment is not None, "Expected risk assessment to be created"
    logger.info(f"Risk assessment created: score={risk_assessment['risk_score']}, level={risk_assessment['risk_level']}")
    
    # Verify pipeline connectivity
    assert risk_assessment["incident_id"] == incident["id"], "Risk assessment should link to incident"
    assert incident["correlation_group_id"] is not None, "Incident should have correlation group"
    
    logger.info("Test A passed: Detection → Event → Correlation → Incident → Risk pipeline working")


def test_pipeline_event_persistence(services):
    """Test that events are properly persisted with correct schema."""
    detection_engine = services["detection_engine"]
    event_repo = services["event_repo"]
    
    observation = NetworkObservation(
        source_ip="192.168.1.200",
        destination_ip="10.0.0.2",
        source_port=12345,
        destination_port=80,
        protocol=Protocol.TCP,
        packet_size=128,
        timestamp=datetime.now(timezone.utc),
    )
    
    detection_engine.process_observation(observation)
    
    events = event_repo.list_events(limit=1, source_ip="192.168.1.200")
    assert len(events["items"]) == 1
    
    event = events["items"][0]
    assert event["source_ip"] == "192.168.1.200"
    assert event["destination_ip"] == "10.0.0.2"
    assert event["detector"] == "port_scan_detector"
    assert event["event_type"] == EventType.PORT_SCAN.value
    
    logger.info("Test passed: Event persistence verified")


def test_pipeline_correlation_rules(services):
    """Test that correlation rules are applied correctly."""
    detection_engine = services["detection_engine"]
    correlation_repo = services["correlation_repo"]
    
    # Create events from same source
    source_ip = "192.168.1.150"
    base_time = datetime.now(timezone.utc)
    
    for i in range(3):
        observation = NetworkObservation(
            source_ip=source_ip,
            destination_ip="10.0.0.3",
            source_port=40000 + i,
            destination_port=80,
            protocol=Protocol.TCP,
            packet_size=64,
            timestamp=base_time + timedelta(seconds=i * 10),
        )
        detection_engine.process_observation(observation)
    
    # Check correlation groups
    groups = correlation_repo.list_open_groups(limit=10)
    assert len(groups) > 0
    
    # Verify group has events from same source
    group = groups[0]
    group_events = correlation_repo.get_group_events(group["id"])
    assert len(group_events) >= 3
    
    # Verify all events have same source IP
    source_ips = {e["source_ip"] for e in group_events}
    assert source_ip in source_ips
    
    logger.info("Test passed: Correlation rules applied correctly")


def test_pipeline_risk_calculation(services):
    """Test that risk calculation produces valid scores."""
    detection_engine = services["detection_engine"]
    incident_repo = services["incident_repo"]
    risk_repo = services["risk_repo"]
    
    # Create enough events to trigger incident
    source_ip = "192.168.1.175"
    base_time = datetime.now(timezone.utc)
    
    for i in range(4):
        observation = NetworkObservation(
            source_ip=source_ip,
            destination_ip="10.0.0.4",
            source_port=30000 + i,
            destination_port=443,
            protocol=Protocol.TCP,
            packet_size=64,
            timestamp=base_time + timedelta(seconds=i * 5),
        )
        detection_engine.process_observation(observation)
    
    # Get incident
    incidents = incident_repo.list_incidents(limit=1)
    assert len(incidents["items"]) > 0
    
    incident = incidents["items"][0]
    risk_assessment = risk_repo.get_by_incident_id(incident["id"])
    
    assert risk_assessment is not None
    assert 0.0 <= risk_assessment["risk_score"] <= 100.0
    assert risk_assessment["risk_level"] in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    assert 0.0 <= risk_assessment["confidence"] <= 1.0
    
    logger.info(f"Risk calculation verified: score={risk_assessment['risk_score']}, level={risk_assessment['risk_level']}")


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
