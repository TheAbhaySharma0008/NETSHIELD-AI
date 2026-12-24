"""Test correlation service group matching regression."""
import pytest
from datetime import datetime, timezone, timedelta

from backend.app.correlation.service import CorrelationService
from backend.app.correlation.config import CorrelationConfig
from backend.app.correlation.models import CorrelationGroup
from backend.app.correlation.enums import CorrelationStatus
from backend.app.domain.events import SecurityEvent, EventProvenance, Confidence
from backend.app.domain.events.enums import EventType, Severity, DetectionMethod


@pytest.fixture
def correlation_config():
    """Test correlation configuration."""
    return CorrelationConfig(
        enabled=True,
        min_events=2,
        correlation_window_seconds=300,
        max_lookback_seconds=600,
        max_candidates=100,
        max_open_groups=50,
    )


def create_test_event(event_id, source_ip, destination_ip, timestamp_offset=0):
    """Helper to create a test SecurityEvent with all required fields."""
    return SecurityEvent(
        event_id=event_id,
        event_type=EventType.PORT_SCAN,
        severity=Severity.HIGH,
        source_ip=source_ip,
        destination_ip=destination_ip,
        event_timestamp=datetime.now(timezone.utc) - timedelta(seconds=timestamp_offset),
        detector="port_scan_detector",
        detection_method=DetectionMethod.RULE,
        confidence=Confidence(0.9),
        description="Port scan detected",
        provenance=EventProvenance(
            detector="port_scan_detector",
            detection_method=DetectionMethod.RULE.value,
            sensor_id="sensor-001",
        ),
    )


def test_find_existing_group_duplicate_event(correlation_config):
    """Test that duplicate events are matched to their existing group."""
    service = CorrelationService(config=correlation_config)

    # Create a group with an event
    group = CorrelationGroup()
    group.add_event(
        event_id="event-001",
        event_timestamp=datetime.now(timezone.utc) - timedelta(seconds=100),
        source_ip="192.168.1.100",
        destination_ip="10.0.0.1",
    )

    # Create the same event
    event = create_test_event("event-001", "192.168.1.100", "10.0.0.1", 100)

    # Should find the existing group
    found_group = service._find_existing_group(event, [group])
    assert found_group is not None
    assert found_group == group


def test_find_existing_group_same_source_ip(correlation_config):
    """Test that events with same source IP within time window match the group."""
    service = CorrelationService(config=correlation_config)

    # Create a group
    group = CorrelationGroup()
    group.add_event(
        event_id="event-001",
        event_timestamp=datetime.now(timezone.utc) - timedelta(seconds=100),
        source_ip="192.168.1.100",
        destination_ip="10.0.0.1",
    )

    # Create a new event with same source IP
    event = create_test_event("event-002", "192.168.1.100", "10.0.0.2", 50)

    # Should find the existing group (same source IP, within time window)
    found_group = service._find_existing_group(event, [group])
    assert found_group is not None
    assert found_group == group


def test_find_existing_group_different_source_ip(correlation_config):
    """Test that events with different source IP do not match the group."""
    service = CorrelationService(config=correlation_config)

    # Create a group
    group = CorrelationGroup()
    group.add_event(
        event_id="event-001",
        event_timestamp=datetime.now(timezone.utc) - timedelta(seconds=100),
        source_ip="192.168.1.100",
        destination_ip="10.0.0.1",
    )

    # Create a new event with different source IP
    event = create_test_event("event-002", "192.168.1.200", "10.0.0.2", 50)

    # Should NOT find the existing group (different source IP)
    found_group = service._find_existing_group(event, [group])
    assert found_group is None


def test_find_existing_group_outside_time_window(correlation_config):
    """Test that events outside the time window do not match the group."""
    service = CorrelationService(config=correlation_config)

    # Create a group
    group = CorrelationGroup()
    group.add_event(
        event_id="event-001",
        event_timestamp=datetime.now(timezone.utc) - timedelta(seconds=1000),
        source_ip="192.168.1.100",
        destination_ip="10.0.0.1",
    )

    # Create a new event with same source but outside time window
    event = create_test_event("event-002", "192.168.1.100", "10.0.0.2", 0)

    # Should NOT find the existing group (outside time window)
    found_group = service._find_existing_group(event, [group])
    assert found_group is None


def test_find_existing_group_closed_group(correlation_config):
    """Test that closed groups are not matched."""
    service = CorrelationService(config=correlation_config)

    # Create a closed group
    group = CorrelationGroup()
    group.add_event(
        event_id="event-001",
        event_timestamp=datetime.now(timezone.utc) - timedelta(seconds=100),
        source_ip="192.168.1.100",
        destination_ip="10.0.0.1",
    )
    group.close()
    group.status = CorrelationStatus.CLOSED

    # Create a new event with same source IP
    event = create_test_event("event-002", "192.168.1.100", "10.0.0.2", 50)

    # Should NOT find the closed group
    found_group = service._find_existing_group(event, [group])
    assert found_group is None


def test_find_existing_group_multiple_groups_same_source(correlation_config):
    """Test that when multiple groups match, the one with highest score is returned."""
    service = CorrelationService(config=correlation_config)

    # Create group 1 with fewer events
    group1 = CorrelationGroup()
    group1.add_event(
        event_id="event-001",
        event_timestamp=datetime.now(timezone.utc) - timedelta(seconds=100),
        source_ip="192.168.1.100",
        destination_ip="10.0.0.1",
    )

    # Create group 2 with more events (should be preferred)
    group2 = CorrelationGroup()
    group2.add_event(
        event_id="event-002",
        event_timestamp=datetime.now(timezone.utc) - timedelta(seconds=100),
        source_ip="192.168.1.100",
        destination_ip="10.0.0.2",
    )
    group2.add_event(
        event_id="event-003",
        event_timestamp=datetime.now(timezone.utc) - timedelta(seconds=90),
        source_ip="192.168.1.100",
        destination_ip="10.0.0.3",
    )

    # Create a new event with same source IP
    event = create_test_event("event-004", "192.168.1.100", "10.0.0.4", 50)

    # Should find group2 (more events = higher score)
    found_group = service._find_existing_group(event, [group1, group2])
    assert found_group is not None
    assert found_group == group2
