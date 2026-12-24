"""Mock agent provider for development and testing."""

from typing import Optional, Dict, Any, List
from datetime import datetime, timezone
import asyncio

from backend.app.agents.provider import AgentProvider
from backend.app.agents.models import AgentRequest, AgentResponse, AgentExecution, ResponseRecommendation
from backend.app.agents.tools import ToolRegistry
from backend.app.agents.enums import AgentExecutionStatus
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class MockAgentProvider(AgentProvider):
    """
    Mock agent provider for testing.
    
    Simulates agent reasoning without calling an LLM.
    """
    
    def __init__(self):
        """Initialize mock provider."""
        self._executions = {}
    
    async def _call_tool(self, request: AgentRequest, tool, arguments):
        """Run a tool only if the policy engine allows it for the requesting user's role.

        The role is set server-side by AgentService. Denied or approval-requiring
        calls are not executed; they return a failed result instead.
        """
        from types import SimpleNamespace
        from backend.app.agents.policy import AgentPolicyEngine, PolicyDecision
        from backend.app.core.permissions import Role

        role_value = (request.context or {}).get("user_role")
        if role_value is None:
            return {"success": False, "error": "Policy denied: no user role on request"}
        try:
            role = Role(role_value)
        except ValueError:
            return {"success": False, "error": "Policy denied: unknown role"}
        result = AgentPolicyEngine().evaluate(SimpleNamespace(role=role), tool.name, arguments)
        if result.decision != PolicyDecision.ALLOWED:
            return {"success": False, "error": f"Policy {result.decision.value}: {result.reason}"}
        return await tool.handler(arguments)

    def validate_request(self, request: AgentRequest) -> Optional[str]:
        """
        Validate an agent request.
        
        Returns:
            Optional[str]: Error message or None if valid
        """
        if not request.purpose:
            return "Purpose is required"
        if not request.user_id:
            return "User ID is required"
        return None
    
    def get_available_capabilities(self) -> List[str]:
        """Get available capabilities."""
        return [
            "investigate_incident",
            "investigate_event",
            "search_events",
            "search_incidents",
            "summarize",
        ]
    
    async def execute(self, request: AgentRequest) -> AgentResponse:
        """
        Execute an agent request (mock implementation).
        
        Args:
            request: Agent request
            
        Returns:
            AgentResponse: Agent response
        """
        logger.info(
            "Mock agent executing",
            purpose=request.purpose,
            user_id=request.user_id,
        )
        
        # Simulate processing
        await asyncio.sleep(0.1)
        
        # Handle different purposes
        if request.purpose == "investigate_incident" and request.incident_id:
            return await self._investigate_incident(request)
        elif request.purpose == "investigate_event" and request.event_id:
            return await self._investigate_event(request)
        elif request.purpose == "search_events" and request.query:
            return await self._search_events(request)
        elif request.purpose == "search_incidents" and request.query:
            return await self._search_incidents(request)
        elif request.purpose == "summarize":
            return await self._summarize(request)
        else:
            return await self._default_response(request)
    
    async def _investigate_incident(self, request: AgentRequest) -> AgentResponse:
        """Investigate an incident."""
        incident_id = request.incident_id
        
        # Try to get incident via tool
        tool = ToolRegistry.get("get_incident")
        if tool and tool.handler:
            result = await self._call_tool(request, tool, {"incident_id": incident_id})
            
            if result.get("success"):
                incident_data = result.get("data", {})
                
                # Get timeline
                timeline_tool = ToolRegistry.get("get_incident_timeline")
                timeline_result = None
                if timeline_tool and timeline_tool.handler:
                    timeline_result = await self._call_tool(request, timeline_tool, {"incident_id": incident_id})
                
                # Get risk
                risk_tool = ToolRegistry.get("get_risk_assessment")
                risk_result = None
                if risk_tool and risk_tool.handler:
                    risk_result = await self._call_tool(request, risk_tool, {"incident_id": incident_id})
                
                findings = []
                evidence = []
                
                # Determine attack type from incident data
                attack_type = self._determine_attack_type(incident_data)
                
                # Extract affected entities
                affected_entities = self._extract_affected_entities(incident_data)
                
                if incident_data:
                    findings.append({
                        "type": "incident_details",
                        "description": f"Incident {incident_id} found",
                        "severity": incident_data.get("severity"),
                        "status": incident_data.get("status"),
                        "attack_type": attack_type,
                    })
                    evidence.append({
                        "type": "incident",
                        "data": incident_data,
                    })
                
                timeline_entries = []
                if timeline_result and timeline_result.get("success"):
                    timeline = timeline_result.get("data", {}).get("timeline", [])
                    timeline_entries = timeline[:10]  # Limit
                    findings.append({
                        "type": "timeline",
                        "description": f"Found {len(timeline)} timeline entries",
                        "count": len(timeline),
                    })
                    evidence.append({
                        "type": "timeline",
                        "data": timeline_entries,
                    })
                
                risk_data = None
                if risk_result and risk_result.get("success"):
                    risk_data = risk_result.get("data", {})
                    findings.append({
                        "type": "risk_assessment",
                        "description": f"Risk score: {risk_data.get('risk_score', 'N/A')}",
                        "risk_level": risk_data.get("risk_level"),
                        "confidence": risk_data.get("confidence"),
                    })
                    evidence.append({
                        "type": "risk",
                        "data": risk_data,
                    })
                
                # Generate structured recommendation
                recommended_action = self._generate_recommendation(
                    attack_type,
                    incident_data.get("severity"),
                    risk_data.get("risk_level") if risk_data else None
                )
                
                # Create ResponseRecommendation object
                response_recommendation = ResponseRecommendation(
                    action=recommended_action["action"],
                    reason=recommended_action["reason"],
                    severity=recommended_action["severity"],
                    confidence=recommended_action["confidence"],
                    requires_human_approval=recommended_action["requires_human_approval"],
                    policy_status=recommended_action["policy_status"],
                    incident_id=incident_id,
                )
                
                return AgentResponse(
                    execution_id=request.request_id,
                    summary=f"Investigation of incident {incident_id} completed",
                    findings=findings,
                    evidence=evidence,
                    risk_context=risk_data,
                    recommended_next_steps=[recommended_action["action"]],
                    confidence=0.85,
                    tool_calls=[
                        {"tool": "get_incident", "status": "success"},
                        {"tool": "get_incident_timeline", "status": "success" if timeline_result else "failed"},
                        {"tool": "get_risk_assessment", "status": "success" if risk_result else "failed"},
                    ],
                    limitations=["Mock provider - limited to available data"],
                    status=AgentExecutionStatus.COMPLETED,
                    response_recommendation=response_recommendation,
                    metadata={
                        "incident_id": incident_id,
                        "attack_type": attack_type,
                        "affected_entities": affected_entities,
                        "timeline_count": len(timeline_entries),
                        "reasoning": "Mock provider uses deterministic rules based on incident severity and event patterns",
                    },
                )
        
        return await self._default_response(request)
    
    async def _investigate_event(self, request: AgentRequest) -> AgentResponse:
        """Investigate an event."""
        event_id = request.event_id
        
        tool = ToolRegistry.get("get_security_event")
        if tool and tool.handler:
            result = await self._call_tool(request, tool, {"event_id": event_id})
            
            if result.get("success"):
                event_data = result.get("data", {})
                
                return AgentResponse(
                    execution_id=request.request_id,
                    summary=f"Investigation of event {event_id} completed",
                    findings=[
                        {
                            "type": "event_details",
                            "description": f"Event {event_id} found",
                            "event_type": event_data.get("event_type"),
                            "severity": event_data.get("severity"),
                            "confidence": event_data.get("confidence"),
                        }
                    ],
                    evidence=[{"type": "event", "data": event_data}],
                    recommended_next_steps=[
                        "Check if this event is part of a larger incident",
                        "Review related events from same source",
                    ],
                    confidence=0.9,
                    tool_calls=[{"tool": "get_security_event", "status": "success"}],
                    limitations=["Mock provider - limited to available data"],
                    status=AgentExecutionStatus.COMPLETED,
                )
        
        return await self._default_response(request)
    
    async def _search_events(self, request: AgentRequest) -> AgentResponse:
        """Search events."""
        tool = ToolRegistry.get("search_security_events")
        if tool and tool.handler:
            result = await self._call_tool(request, tool, {"query": request.query, "limit": 20})
            
            if result.get("success"):
                data = result.get("data", {})
                items = data.get("items", [])
                
                return AgentResponse(
                    execution_id=request.request_id,
                    summary=f"Found {len(items)} events matching '{request.query}'",
                    findings=[
                        {
                            "type": "search_results",
                            "description": f"Found {len(items)} events",
                            "count": len(items),
                        }
                    ],
                    evidence=[{"type": "events", "data": items}],
                    recommended_next_steps=[
                        "Review events for patterns",
                        "Correlate with incidents",
                    ],
                    confidence=0.8,
                    tool_calls=[{"tool": "search_security_events", "status": "success"}],
                    limitations=["Mock provider - limited to available data"],
                    status=AgentExecutionStatus.COMPLETED,
                )
        
        return await self._default_response(request)
    
    async def _search_incidents(self, request: AgentRequest) -> AgentResponse:
        """Search incidents."""
        tool = ToolRegistry.get("search_incidents")
        if tool and tool.handler:
            result = await self._call_tool(request, tool, {"query": request.query, "limit": 20})
            
            if result.get("success"):
                data = result.get("data", {})
                items = data.get("items", [])
                
                return AgentResponse(
                    execution_id=request.request_id,
                    summary=f"Found {len(items)} incidents matching '{request.query}'",
                    findings=[
                        {
                            "type": "search_results",
                            "description": f"Found {len(items)} incidents",
                            "count": len(items),
                        }
                    ],
                    evidence=[{"type": "incidents", "data": items}],
                    recommended_next_steps=[
                        "Review high-risk incidents first",
                        "Check for patterns across incidents",
                    ],
                    confidence=0.8,
                    tool_calls=[{"tool": "search_incidents", "status": "success"}],
                    limitations=["Mock provider - limited to available data"],
                    status=AgentExecutionStatus.COMPLETED,
                )
        
        return await self._default_response(request)
    
    async def _summarize(self, request: AgentRequest) -> AgentResponse:
        """Summarize information."""
        return AgentResponse(
            execution_id=request.request_id,
            summary="Summary generation completed",
            findings=[
                {
                    "type": "summary",
                    "description": "Mock summary generated",
                    "context": request.context,
                }
            ],
            evidence=[],
            recommended_next_steps=[
                "Provide more specific context for better summary",
            ],
            confidence=0.7,
            tool_calls=[],
            limitations=["Mock provider - limited summarization"],
            status=AgentExecutionStatus.COMPLETED,
        )
    
    async def _default_response(self, request: AgentRequest) -> AgentResponse:
        """Default response for unknown purposes."""
        return AgentResponse(
            execution_id=request.request_id,
            summary=f"Mock agent: {request.purpose}",
            findings=[
                {
                    "type": "info",
                    "description": f"Mock provider received request: {request.purpose}",
                    "context": request.context,
                }
            ],
            evidence=[],
            recommended_next_steps=[
                "Specify incident_id for incident investigation",
                "Specify event_id for event investigation",
            ],
            confidence=0.5,
            tool_calls=[],
            limitations=["Mock provider - no real LLM inference"],
            status=AgentExecutionStatus.COMPLETED,
        )
    
    def _determine_attack_type(self, incident_data: Dict[str, Any]) -> str:
        """Determine attack type from incident data."""
        # Deterministic rules based on incident metadata
        metadata = incident_data.get("metadata", {})
        attack_stages = metadata.get("attack_stages", [])
        
        if "RECONNAISSANCE" in attack_stages:
            return "RECONNAISSANCE"
        elif "CREDENTIAL_ACCESS" in attack_stages:
            return "CREDENTIAL_ATTACK"
        elif "INITIAL_ACCESS" in attack_stages:
            return "INITIAL_ACCESS"
        elif "EXECUTION" in attack_stages:
            return "EXECUTION"
        elif "COMMAND_AND_CONTROL" in attack_stages:
            return "C2_COMMUNICATION"
        elif "EXFILTRATION" in attack_stages:
            return "DATA_EXFILTRATION"
        else:
            return "UNKNOWN"
    
    def _extract_affected_entities(self, incident_data: Dict[str, Any]) -> Dict[str, Any]:
        """Extract affected entities from incident data."""
        return {
            "source_ips": [incident_data.get("source_ip")] if incident_data.get("source_ip") else [],
            "destination_ips": [incident_data.get("destination_ip")] if incident_data.get("destination_ip") else [],
            "affected_hosts": incident_data.get("metadata", {}).get("affected_hosts", []),
            "event_count": len(incident_data.get("event_ids", [])),
        }
    
    def _generate_recommendation(self, attack_type: str, severity: str, risk_level: str) -> Dict[str, Any]:
        """Generate structured recommendation based on attack type and severity."""
        severity = severity or "MEDIUM"
        risk_level = risk_level or "MEDIUM"
        
        # Determine if action requires approval
        requires_approval = severity in ["HIGH", "CRITICAL"] or risk_level in ["HIGH", "CRITICAL"]
        
        # Determine action based on attack type and severity
        if attack_type == "RECONNAISSANCE":
            if severity == "CRITICAL":
                return {
                    "action": "block_ip",
                    "reason": "Critical reconnaissance activity detected",
                    "severity": severity,
                    "confidence": 0.9,
                    "requires_human_approval": True,
                    "policy_status": "REQUIRES_APPROVAL",
                }
            else:
                return {
                    "action": "increase_monitoring",
                    "reason": "Reconnaissance activity detected",
                    "severity": severity,
                    "confidence": 0.8,
                    "requires_human_approval": requires_approval,
                    "policy_status": "ALLOW",
                }
        elif attack_type == "CREDENTIAL_ATTACK":
            return {
                "action": "investigate_source_ip",
                "reason": "Credential attack detected",
                "severity": severity,
                "confidence": 0.85,
                "requires_human_approval": requires_approval,
                "policy_status": "ALLOW",
            }
        elif attack_type == "INITIAL_ACCESS":
            if severity in ["HIGH", "CRITICAL"]:
                return {
                    "action": "isolate_host",
                    "reason": "Critical initial access detected",
                    "severity": severity,
                    "confidence": 0.9,
                    "requires_human_approval": True,
                    "policy_status": "REQUIRES_APPROVAL",
                }
            else:
                return {
                    "action": "investigate_affected_host",
                    "reason": "Initial access detected",
                    "severity": severity,
                    "confidence": 0.8,
                    "requires_human_approval": requires_approval,
                    "policy_status": "ALLOW",
                }
        elif attack_type == "EXECUTION":
            if severity == "CRITICAL":
                return {
                    "action": "isolate_host",
                    "reason": "Critical execution detected",
                    "severity": severity,
                    "confidence": 0.95,
                    "requires_human_approval": True,
                    "policy_status": "REQUIRES_APPROVAL",
                }
            else:
                return {
                    "action": "investigate_affected_host",
                    "reason": "Execution detected",
                    "severity": severity,
                    "confidence": 0.8,
                    "requires_human_approval": requires_approval,
                    "policy_status": "ALLOW",
                }
        elif attack_type == "C2_COMMUNICATION":
            return {
                "action": "block_ip",
                "reason": "Command and control communication detected",
                "severity": severity,
                "confidence": 0.9,
                "requires_human_approval": True,
                "policy_status": "REQUIRES_APPROVAL",
            }
        elif attack_type == "DATA_EXFILTRATION":
            return {
                "action": "isolate_host",
                "reason": "Data exfiltration detected",
                "severity": severity,
                "confidence": 0.95,
                "requires_human_approval": True,
                "policy_status": "REQUIRES_APPROVAL",
            }
        else:
            return {
                "action": "continue_monitoring",
                "reason": "Unknown attack type, continue monitoring",
                "severity": severity,
                "confidence": 0.5,
                "requires_human_approval": requires_approval,
                "policy_status": "ALLOW",
            }
