"""Agent tools for NetShield AI services."""

from dataclasses import dataclass, field
from typing import Optional, Dict, Any, List, Callable, Awaitable
from enum import Enum

from backend.app.agents.enums import AgentToolRiskClass
from backend.app.core.permissions import Permission
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


@dataclass
class AgentTool:
    """Agent tool definition."""
    
    name: str
    description: str
    version: str = "1.0.0"
    risk_class: AgentToolRiskClass = AgentToolRiskClass.READ
    required_permission: Optional[Permission] = None
    input_schema: Dict[str, Any] = field(default_factory=dict)
    output_schema: Dict[str, Any] = field(default_factory=dict)
    handler: Optional[Callable] = None
    requires_approval: bool = False
    audit_classification: str = "read"
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "name": self.name,
            "description": self.description,
            "version": self.version,
            "risk_class": self.risk_class.value,
            "required_permission": self.required_permission.value if self.required_permission else None,
            "requires_approval": self.requires_approval,
            "input_schema": self.input_schema,
            "output_schema": self.output_schema,
        }


class ToolRegistry:
    """Registry for agent tools."""
    
    _tools: Dict[str, AgentTool] = {}
    
    @classmethod
    def register(cls, tool: AgentTool) -> None:
        """Register a tool."""
        if tool.name in cls._tools:
            logger.warning("Tool already registered, overwriting", tool_name=tool.name)
        cls._tools[tool.name] = tool
        logger.debug("Tool registered", tool_name=tool.name)
    
    @classmethod
    def get(cls, name: str) -> Optional[AgentTool]:
        """Get a tool by name."""
        return cls._tools.get(name)
    
    @classmethod
    def list_tools(cls) -> List[AgentTool]:
        """List all registered tools."""
        return list(cls._tools.values())
    
    @classmethod
    def clear(cls) -> None:
        """Clear all tools (for testing)."""
        cls._tools.clear()


# ===== Tool Handlers =====

def _get_services():
    """Get service instances (lazy import to avoid circular deps)."""
    from backend.app.services.event_service import EventService
    from backend.app.incidents.service import IncidentService
    from backend.app.risk.service import RiskService
    from backend.app.database.session import SessionLocal
    from backend.app.database.repositories import SecurityEventRepository
    from backend.app.database.repositories.incident_repository import IncidentRepository
    from backend.app.database.repositories.risk_repository import RiskRepository
    
    db = SessionLocal()
    event_repo = SecurityEventRepository(db)
    incident_repo = IncidentRepository(db)
    risk_repo = RiskRepository(db)
    
    return {
        "event_service": EventService(event_repo),
        "incident_service": IncidentService(
            incident_repository=incident_repo,
            event_repository=event_repo,
        ),
        "risk_service": RiskService(
            risk_repository=risk_repo,
            incident_repository=incident_repo,
            event_repository=event_repo,
        ),
        "db": db,
    }


async def handle_get_security_event(args: Dict[str, Any]) -> Dict[str, Any]:
    """Handle get_security_event tool call."""
    event_id = args.get("event_id")
    if not event_id:
        return {"success": False, "error": "event_id is required"}
    
    services = _get_services()
    try:
        event = services["event_service"].get_event(event_id)
        if not event:
            return {"success": False, "error": f"Event not found: {event_id}"}
        return {"success": True, "data": event.to_dict()}
    except Exception as e:
        logger.error("Tool error", tool="get_security_event", error=str(e))
        return {"success": False, "error": str(e)}
    finally:
        services["db"].close()


async def handle_search_security_events(args: Dict[str, Any]) -> Dict[str, Any]:
    """Handle search_security_events tool call."""
    limit = min(args.get("limit", 50), 100)
    offset = args.get("offset", 0)
    source_ip = args.get("source_ip")
    destination_ip = args.get("destination_ip")
    event_type = args.get("event_type")
    severity = args.get("severity")
    
    services = _get_services()
    try:
        result = services["event_service"].list_events(
            limit=limit,
            offset=offset,
            source_ip=source_ip,
            destination_ip=destination_ip,
            event_type=event_type,
            severity=severity,
        )
        return {
            "success": True,
            "data": {
                "items": [e.to_dict() for e in result["items"]],
                "total": result["total"],
                "limit": result["limit"],
                "offset": result["offset"],
            }
        }
    except Exception as e:
        logger.error("Tool error", tool="search_security_events", error=str(e))
        return {"success": False, "error": str(e)}
    finally:
        services["db"].close()


async def handle_get_incident(args: Dict[str, Any]) -> Dict[str, Any]:
    """Handle get_incident tool call."""
    incident_id = args.get("incident_id")
    if not incident_id:
        return {"success": False, "error": "incident_id is required"}
    
    services = _get_services()
    try:
        incident = services["incident_service"].get_incident(incident_id)
        if not incident:
            return {"success": False, "error": f"Incident not found: {incident_id}"}
        return {"success": True, "data": incident.to_dict()}
    except Exception as e:
        logger.error("Tool error", tool="get_incident", error=str(e))
        return {"success": False, "error": str(e)}
    finally:
        services["db"].close()


async def handle_search_incidents(args: Dict[str, Any]) -> Dict[str, Any]:
    """Handle search_incidents tool call."""
    limit = min(args.get("limit", 50), 100)
    offset = args.get("offset", 0)
    status = args.get("status")
    severity = args.get("severity")
    source_ip = args.get("source_ip")
    assigned_to = args.get("assigned_to")
    
    services = _get_services()
    try:
        from backend.app.incidents.enums import IncidentStatus, IncidentSeverity
        
        status_filter = None
        if status:
            try:
                status_filter = IncidentStatus(status.upper())
            except ValueError:
                pass
        
        severity_filter = None
        if severity:
            try:
                severity_filter = IncidentSeverity(severity.upper())
            except ValueError:
                pass
        
        incidents, total = services["incident_service"].list_incidents(
            limit=limit,
            offset=offset,
            status=status_filter,
            severity=severity_filter,
            source_ip=source_ip,
            assigned_to=assigned_to,
        )
        return {
            "success": True,
            "data": {
                "items": [i.to_dict() for i in incidents],
                "total": total,
                "limit": limit,
                "offset": offset,
            }
        }
    except Exception as e:
        logger.error("Tool error", tool="search_incidents", error=str(e))
        return {"success": False, "error": str(e)}
    finally:
        services["db"].close()


async def handle_get_incident_timeline(args: Dict[str, Any]) -> Dict[str, Any]:
    """Handle get_incident_timeline tool call."""
    incident_id = args.get("incident_id")
    if not incident_id:
        return {"success": False, "error": "incident_id is required"}
    
    services = _get_services()
    try:
        incident = services["incident_service"].get_incident(incident_id)
        if not incident:
            return {"success": False, "error": f"Incident not found: {incident_id}"}
        
        timeline = [t.to_dict() for t in incident.timeline]
        return {"success": True, "data": {"timeline": timeline, "incident_id": incident_id}}
    except Exception as e:
        logger.error("Tool error", tool="get_incident_timeline", error=str(e))
        return {"success": False, "error": str(e)}
    finally:
        services["db"].close()


async def handle_get_risk_assessment(args: Dict[str, Any]) -> Dict[str, Any]:
    """Handle get_risk_assessment tool call."""
    incident_id = args.get("incident_id")
    if not incident_id:
        return {"success": False, "error": "incident_id is required"}
    
    services = _get_services()
    try:
        assessment = services["risk_service"].get_risk(incident_id)
        if not assessment:
            return {"success": False, "error": f"No risk assessment found for incident: {incident_id}"}
        return {"success": True, "data": assessment.to_dict()}
    except Exception as e:
        logger.error("Tool error", tool="get_risk_assessment", error=str(e))
        return {"success": False, "error": str(e)}
    finally:
        services["db"].close()


async def handle_get_risk_history(args: Dict[str, Any]) -> Dict[str, Any]:
    """Handle get_risk_history tool call."""
    incident_id = args.get("incident_id")
    if not incident_id:
        return {"success": False, "error": "incident_id is required"}
    
    limit = min(args.get("limit", 10), 50)
    
    services = _get_services()
    try:
        history = services["risk_service"].get_risk_history(incident_id, limit=limit)
        return {
            "success": True,
            "data": {
                "history": [h.to_dict() for h in history],
                "incident_id": incident_id,
                "count": len(history),
            }
        }
    except Exception as e:
        logger.error("Tool error", tool="get_risk_history", error=str(e))
        return {"success": False, "error": str(e)}
    finally:
        services["db"].close()


async def handle_get_detector_status(args: Dict[str, Any]) -> Dict[str, Any]:
    """Handle get_detector_status tool call."""
    from backend.app.detection.registry import DetectorRegistry
    
    try:
        registry = DetectorRegistry()
        metadata = registry.get_metadata()
        return {"success": True, "data": {"detectors": metadata}}
    except Exception as e:
        logger.error("Tool error", tool="get_detector_status", error=str(e))
        return {"success": False, "error": str(e)}


async def handle_get_ml_status(args: Dict[str, Any]) -> Dict[str, Any]:
    """Handle get_ml_status tool call."""
    from backend.app.ml.registry import MLRegistry
    
    try:
        service = MLRegistry().get_default()
        if service:
            metadata = service.get_metadata()
            return {"success": True, "data": {"ml": metadata}}
        return {"success": True, "data": {"ml": {"available": False}}}
    except Exception as e:
        logger.error("Tool error", tool="get_ml_status", error=str(e))
        return {"success": False, "error": str(e)}


async def handle_get_system_status(args: Dict[str, Any]) -> Dict[str, Any]:
    """Handle get_system_status tool call."""
    from backend.app.detection.engine import DetectionEngine
    
    try:
        # Get detection engine status
        from backend.app.lifespan import _detection_engine
        detection_status = {}
        if _detection_engine:
            detection_status = _detection_engine.get_status()
        
        return {
            "success": True,
            "data": {
                "system": {
                    "version": "0.1.0",
                    "status": "running",
                },
                "detection": detection_status,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        }
    except Exception as e:
        logger.error("Tool error", tool="get_system_status", error=str(e))
        return {"success": False, "error": str(e)}


# ===== Register Tools =====

def register_all_tools() -> None:
    """Register all agent tools."""
    from backend.app.core.permissions import Permission
    
    tools = [
        AgentTool(
            name="get_security_event",
            description="Get a security event by ID",
            required_permission=Permission.EVENT_READ,
            input_schema={
                "type": "object",
                "properties": {
                    "event_id": {"type": "string", "description": "Event ID"},
                },
                "required": ["event_id"],
            },
            handler=handle_get_security_event,
        ),
        AgentTool(
            name="search_security_events",
            description="Search security events with filters",
            required_permission=Permission.EVENT_READ,
            input_schema={
                "type": "object",
                "properties": {
                    "limit": {"type": "integer", "default": 50, "maximum": 100},
                    "offset": {"type": "integer", "default": 0},
                    "source_ip": {"type": "string"},
                    "destination_ip": {"type": "string"},
                    "event_type": {"type": "string"},
                    "severity": {"type": "string"},
                },
            },
            handler=handle_search_security_events,
        ),
        AgentTool(
            name="get_incident",
            description="Get an incident by ID",
            required_permission=Permission.INCIDENT_READ,
            input_schema={
                "type": "object",
                "properties": {
                    "incident_id": {"type": "string", "description": "Incident ID"},
                },
                "required": ["incident_id"],
            },
            handler=handle_get_incident,
        ),
        AgentTool(
            name="search_incidents",
            description="Search incidents with filters",
            required_permission=Permission.INCIDENT_READ,
            input_schema={
                "type": "object",
                "properties": {
                    "limit": {"type": "integer", "default": 50, "maximum": 100},
                    "offset": {"type": "integer", "default": 0},
                    "status": {"type": "string"},
                    "severity": {"type": "string"},
                    "source_ip": {"type": "string"},
                    "assigned_to": {"type": "string"},
                },
            },
            handler=handle_search_incidents,
        ),
        AgentTool(
            name="get_incident_timeline",
            description="Get timeline of an incident",
            required_permission=Permission.INCIDENT_READ,
            input_schema={
                "type": "object",
                "properties": {
                    "incident_id": {"type": "string", "description": "Incident ID"},
                },
                "required": ["incident_id"],
            },
            handler=handle_get_incident_timeline,
        ),
        AgentTool(
            name="get_risk_assessment",
            description="Get risk assessment for an incident",
            required_permission=Permission.RISK_READ,
            input_schema={
                "type": "object",
                "properties": {
                    "incident_id": {"type": "string", "description": "Incident ID"},
                },
                "required": ["incident_id"],
            },
            handler=handle_get_risk_assessment,
        ),
        AgentTool(
            name="get_risk_history",
            description="Get risk assessment history for an incident",
            required_permission=Permission.RISK_READ,
            input_schema={
                "type": "object",
                "properties": {
                    "incident_id": {"type": "string", "description": "Incident ID"},
                    "limit": {"type": "integer", "default": 10, "maximum": 50},
                },
                "required": ["incident_id"],
            },
            handler=handle_get_risk_history,
        ),
        AgentTool(
            name="get_detector_status",
            description="Get status of all detectors",
            required_permission=Permission.SYSTEM_MONITOR,
            input_schema={"type": "object", "properties": {}},
            handler=handle_get_detector_status,
        ),
        AgentTool(
            name="get_ml_status",
            description="Get ML subsystem status",
            required_permission=Permission.ML_READ,
            input_schema={"type": "object", "properties": {}},
            handler=handle_get_ml_status,
        ),
        AgentTool(
            name="get_system_status",
            description="Get overall system status",
            required_permission=Permission.SYSTEM_MONITOR,
            input_schema={"type": "object", "properties": {}},
            handler=handle_get_system_status,
        ),
    ]
    
    for tool in tools:
        ToolRegistry.register(tool)
    
    logger.info("Agent tools registered", count=len(tools))


# Import needed for default_factory
from datetime import datetime, timezone


# Public handler aliases used by the package API.
get_security_event = handle_get_security_event
search_security_events = handle_search_security_events
get_incident = handle_get_incident
search_incidents = handle_search_incidents
get_incident_timeline = handle_get_incident_timeline
get_risk_assessment = handle_get_risk_assessment
get_risk_history = handle_get_risk_history
get_detector_status = handle_get_detector_status
get_ml_status = handle_get_ml_status
get_system_status = handle_get_system_status
