"""Integration test configuration - clears singleton registry between tests."""
import pytest
from backend.app.detection.registry import DetectorRegistry


@pytest.fixture(autouse=True)
def clear_detector_registry():
    """Reset the DetectorRegistry singleton before each integration test.
    
    DetectorRegistry is a singleton that persists across tests. Each test's
    `services` fixture calls registry.register(PortScanDetector()), which
    raises DetectorRegistrationError on the second test. Clearing before
    each test prevents this cross-test contamination.
    """
    DetectorRegistry().clear()
    yield
    DetectorRegistry().clear()
