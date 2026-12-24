"""Security tests for risk engine."""

import pytest


class TestRiskSecurity:
    """Security tests for risk engine."""

    def test_risk_score_deterministic(self):
        """Test that risk scores are deterministic."""
        from backend.app.risk.config import RiskConfig
        from backend.app.risk.engine import RiskEngine
        from backend.app.incidents.models import Incident
        from backend.app.domain.events import SecurityEvent
        from backend.app.domain.events.enums import EventType, Severity, DetectionMethod
        
        # Create identical incidents
        incident1 = Incident(
            id="test1",
            title="Test Incident 1",
            severity=Severity.HIGH,
        )
        incident2 = Incident(
            id="test2",
            title="Test Incident 2",
            severity=Severity.HIGH,
        )
        
        events = [
            SecurityEvent(
                event_type=EventType.PORT_SCAN,
                severity=Severity.HIGH,
                confidence=0.9,
                detector="test",
                detection_method=DetectionMethod.RULE,
                description="Test event",
                provenance={"detector": "test", "detection_method": "RULE"},
            )
        ]
        
        config = RiskConfig()
        engine = RiskEngine(config)
        
        assessment1 = engine.assess(incident1, events)
        assessment2 = engine.assess(incident2, events)
        
        # Scores should be identical
        assert assessment1.risk_score == assessment2.risk_score
        assert assessment1.risk_level == assessment2.risk_level
        assert assessment1.confidence == assessment2.confidence

    def test_client_cannot_set_risk(self, client, admin_token):
        """Test that clients cannot set risk values."""
        # Risk is calculated server-side, not client-provided
        response = client.post(
            "/api/v1/incidents",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={
                "title": "Test Incident",
                "description": "Test description",
                "severity": "HIGH",
                "risk_score": 95.0,  # Client attempting to set risk
                "risk_level": "CRITICAL",  # Client attempting to set level
            },
        )
        
        # Should succeed but risk should be calculated server-side
        assert response.status_code in [200, 201]
        data = response.json()
        
        # Risk should not be the client-provided value
        if "risk_score" in data:
            assert data["risk_score"] != 95.0

    def test_risk_engine_rejects_nan(self):
        """Test that risk engine rejects NaN values."""
        from backend.app.risk.config import RiskConfig
        from backend.app.risk.engine import RiskEngine
        from backend.app.incidents.models import Incident
        from backend.app.domain.events import SecurityEvent
        from backend.app.domain.events.enums import EventType, Severity, DetectionMethod
        
        incident = Incident(
            id="test",
            title="Test Incident",
            severity=Severity.HIGH,
        )
        
        import math
        events = [
            SecurityEvent(
                event_type=EventType.PORT_SCAN,
                severity=Severity.HIGH,
                confidence=float('nan'),  # NaN confidence
                detector="test",
                detection_method=DetectionMethod.RULE,
                description="Test event",
                provenance={"detector": "test", "detection_method": "RULE"},
            )
        ]
        
        config = RiskConfig()
        engine = RiskEngine(config)
        
        # Should handle gracefully
        assessment = engine.assess(incident, events)
        assert assessment is not None
        assert 0.0 <= assessment.risk_score <= 100.0

    def test_risk_engine_rejects_infinity(self):
        """Test that risk engine rejects Infinity values."""
        from backend.app.risk.config import RiskConfig
        from backend.app.risk.engine import RiskEngine
        from backend.app.incidents.models import Incident
        from backend.app.domain.events import SecurityEvent
        from backend.app.domain.events.enums import EventType, Severity, DetectionMethod
        
        incident = Incident(
            id="test",
            title="Test Incident",
            severity=Severity.HIGH,
        )
        
        import math
        events = [
            SecurityEvent(
                event_type=EventType.PORT_SCAN,
                severity=Severity.HIGH,
                confidence=float('inf'),  # Infinite confidence
                detector="test",
                detection_method=DetectionMethod.RULE,
                description="Test event",
                provenance={"detector": "test", "detection_method": "RULE"},
            )
        ]
        
        config = RiskConfig()
        engine = RiskEngine(config)
        
        # Should handle gracefully
        assessment = engine.assess(incident, events)
        assert assessment is not None
        assert 0.0 <= assessment.risk_score <= 100.0
