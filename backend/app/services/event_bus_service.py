"""Service for integrating event bus with domain services."""

from typing import Optional

from backend.app.realtime.event_bus import event_bus
from backend.app.realtime.events import (
    SecurityEventCreatedEvent,
    IncidentCreatedEvent,
    IncidentUpdatedEvent,
    IncidentStatusChangedEvent,
    RiskAssessmentCreatedEvent,
    MLDetectionEvent,
)
from backend.app.domain.events import SecurityEvent
from backend.app.incidents.models import Incident
from backend.app.risk.models import RiskAssessment
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class EventBusService:
    """
    Service for publishing events to the realtime event bus.
    
    Acts as a bridge between domain services and the event bus.
    """
    
    @staticmethod
    def publish_security_event(event: SecurityEvent) -> int:
        """
        Publish a security event to the realtime bus.
        
        Args:
            event: Security event to publish
            
        Returns:
            int: Number of subscribers that received the event
        """
        event_data = {
            "event_id": event.event_id,
            "timestamp": event.event_timestamp.isoformat(),
            "event_type": event.event_type.value,
            "severity": event.severity.value,
            "confidence": event.confidence,
            "source_ip": event.source_ip,
            "destination_ip": event.destination_ip,
            "source_port": event.source_port,
            "destination_port": event.destination_port,
            "protocol": event.protocol.value if event.protocol else None,
            "detector": event.detector,
            "detection_method": event.detection_method.value,
            "attack_category": event.attack_category.value if event.attack_category else None,
            "description": event.description,
        }
        
        realtime_event = SecurityEventCreatedEvent(event_data)
        return event_bus.publish(realtime_event)
    
    @staticmethod
    def publish_incident_created(incident: Incident) -> int:
        """
        Publish an incident creation event.
        
        Args:
            incident: Incident that was created
            
        Returns:
            int: Number of subscribers that received the event
        """
        incident_data = incident.to_dict()
        realtime_event = IncidentCreatedEvent(incident_data)
        return event_bus.publish(realtime_event)
    
    @staticmethod
    def publish_incident_updated(incident: Incident) -> int:
        """
        Publish an incident update event.
        
        Args:
            incident: Incident that was updated
            
        Returns:
            int: Number of subscribers that received the event
        """
        incident_data = incident.to_dict()
        realtime_event = IncidentUpdatedEvent(incident_data)
        return event_bus.publish(realtime_event)
    
    @staticmethod
    def publish_incident_status_changed(
        incident_id: str,
        old_status: str,
        new_status: str,
        incident_data: dict,
    ) -> int:
        """
        Publish an incident status change event.
        
        Args:
            incident_id: Incident ID
            old_status: Old status
            new_status: New status
            incident_data: Incident data
            
        Returns:
            int: Number of subscribers that received the event
        """
        realtime_event = IncidentStatusChangedEvent(
            incident_id=incident_id,
            old_status=old_status,
            new_status=new_status,
            data=incident_data,
        )
        return event_bus.publish(realtime_event)
    
    @staticmethod
    def publish_risk_assessment(assessment: RiskAssessment) -> int:
        """
        Publish a risk assessment event.
        
        Args:
            assessment: Risk assessment that was created
            
        Returns:
            int: Number of subscribers that received the event
        """
        assessment_data = assessment.to_dict()
        realtime_event = RiskAssessmentCreatedEvent(assessment_data)
        return event_bus.publish(realtime_event)
    
    @staticmethod
    def publish_ml_detection(detection_data: dict) -> int:
        """
        Publish an ML detection event.
        
        Args:
            detection_data: ML detection data
            
        Returns:
            int: Number of subscribers that received the event
        """
        realtime_event = MLDetectionEvent(detection_data)
        return event_bus.publish(realtime_event)

    @staticmethod
    def publish_agent_execution_started(execution) -> int:
        """Publish an agent execution started event.

        Args:
            execution: AgentExecution that started

        Returns:
            int: Number of subscribers that received the event
        """
        try:
            from backend.app.realtime.events import AgentExecutionEvent
            event_data = {
                "execution_id": execution.execution_id,
                "status": "STARTED",
                "purpose": getattr(execution, "purpose", ""),
            }
            realtime_event = AgentExecutionEvent(event_data)
            return event_bus.publish(realtime_event)
        except Exception:
            # Non-fatal: event bus is optional for test environments
            return 0

    @staticmethod
    def publish_agent_execution_completed(execution) -> int:
        """Publish an agent execution completed event.

        Args:
            execution: AgentExecution that completed

        Returns:
            int: Number of subscribers that received the event
        """
        try:
            from backend.app.realtime.events import AgentExecutionEvent
            event_data = {
                "execution_id": execution.execution_id,
                "status": "COMPLETED",
                "purpose": getattr(execution, "purpose", ""),
            }
            realtime_event = AgentExecutionEvent(event_data)
            return event_bus.publish(realtime_event)
        except Exception:
            # Non-fatal: event bus is optional for test environments
            return 0
