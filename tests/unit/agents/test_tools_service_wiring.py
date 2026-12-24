"""Test agent tools service wiring regression."""
import pytest
from unittest.mock import Mock, MagicMock

from backend.app.agents.tools import _get_services, handle_get_incident, handle_get_risk_assessment


def test_get_services_wiring_incident_service():
    """Verify IncidentService receives both incident and event repositories."""
    from backend.app.incidents.service import IncidentService
    from backend.app.database.repositories.incident_repository import IncidentRepository
    from backend.app.database.repositories import SecurityEventRepository

    services = _get_services()

    assert "incident_service" in services
    incident_service = services["incident_service"]
    assert isinstance(incident_service, IncidentService)
    assert incident_service.incident_repository is not None
    assert incident_service.event_repository is not None
    assert isinstance(incident_service.incident_repository, IncidentRepository)
    assert isinstance(incident_service.event_repository, SecurityEventRepository)


def test_get_services_wiring_risk_service():
    """Verify RiskService receives risk, incident, and event repositories."""
    from backend.app.risk.service import RiskService
    from backend.app.database.repositories.risk_repository import RiskRepository
    from backend.app.database.repositories.incident_repository import IncidentRepository
    from backend.app.database.repositories import SecurityEventRepository

    services = _get_services()

    assert "risk_service" in services
    risk_service = services["risk_service"]
    assert isinstance(risk_service, RiskService)
    assert risk_service.risk_repository is not None
    assert risk_service.incident_repository is not None
    assert risk_service.event_repository is not None
    assert isinstance(risk_service.risk_repository, RiskRepository)
    assert isinstance(risk_service.incident_repository, IncidentRepository)
    assert isinstance(risk_service.event_repository, SecurityEventRepository)


def test_get_services_wiring_event_service():
    """Verify EventService receives security event repository."""
    from backend.app.services.event_service import EventService
    from backend.app.database.repositories import SecurityEventRepository

    services = _get_services()

    assert "event_service" in services
    event_service = services["event_service"]
    assert isinstance(event_service, EventService)
    assert event_service.repository is not None
    assert isinstance(event_service.repository, SecurityEventRepository)


def test_get_incident_tool_with_missing_incident():
    """Verify get_incident tool returns structured error for missing incident."""
    import asyncio

    async def test():
        result = await handle_get_incident({"incident_id": "nonexistent-id"})
        assert result["success"] is False
        assert "not found" in result["error"].lower()

    asyncio.run(test())


def test_get_risk_assessment_tool_with_missing_incident():
    """Verify get_risk_assessment tool returns structured error for missing incident."""
    import asyncio

    async def test():
        result = await handle_get_risk_assessment({"incident_id": "nonexistent-id"})
        assert result["success"] is False
        assert "not found" in result["error"].lower() or "no risk assessment" in result["error"].lower()

    asyncio.run(test())
