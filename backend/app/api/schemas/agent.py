"""Agent API schemas."""

from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field

from backend.app.agents.models import AgentResponse, AgentExecution


class AgentInvestigateRequest(BaseModel):
    """Request for agent investigation."""
    
    purpose: str = Field(..., description="Purpose of investigation")
    incident_id: Optional[str] = Field(None, description="Incident ID to investigate")
    event_id: Optional[str] = Field(None, description="Event ID to investigate")
    query: Optional[str] = Field(None, description="Search query")
    context: Optional[Dict[str, Any]] = Field(None, description="Additional context")


class AgentInvestigateResponse(BaseModel):
    """Response from agent investigation."""
    
    execution_id: str
    summary: str
    findings: List[Dict[str, Any]]
    evidence: List[Dict[str, Any]]
    risk_context: Optional[Dict[str, Any]]
    recommended_next_steps: List[str]
    confidence: float
    tool_calls: List[Dict[str, Any]]
    limitations: List[str]
    status: str
    
    @classmethod
    def from_domain(cls, response: AgentResponse):
        """Convert domain to response."""
        return cls(
            execution_id=response.execution_id,
            summary=response.summary,
            findings=response.findings,
            evidence=response.evidence,
            risk_context=response.risk_context,
            recommended_next_steps=response.recommended_next_steps,
            confidence=response.confidence,
            tool_calls=response.tool_calls,
            limitations=response.limitations,
            status=response.status.value,
        )


class AgentExecutionResponse(BaseModel):
    """Response for agent execution."""
    
    execution_id: str
    agent_id: str
    requesting_user_id: str
    purpose: str
    status: str
    created_at: datetime
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    input_summary: Optional[str]
    output_summary: Optional[str]
    tool_calls: List[Dict[str, Any]]
    error: Optional[str]
    metadata: Dict[str, Any]
    
    @classmethod
    def from_domain(cls, execution: AgentExecution):
        """Convert domain to response."""
        return cls(
            execution_id=execution.execution_id,
            agent_id=execution.agent_id,
            requesting_user_id=execution.requesting_user_id,
            purpose=execution.purpose,
            status=execution.status.value,
            created_at=execution.created_at,
            started_at=execution.started_at,
            completed_at=execution.completed_at,
            input_summary=execution.input_summary,
            output_summary=execution.output_summary,
            tool_calls=[
                {
                    "tool_name": tc.tool_name,
                    "call_id": tc.call_id,
                    "arguments": tc.arguments,
                    "timestamp": tc.timestamp.isoformat(),
                }
                for tc in execution.tool_calls
            ],
            error=execution.error,
            metadata=execution.metadata,
        )


class AgentExecutionListResponse(BaseModel):
    """Response for list of executions."""
    
    items: List[AgentExecutionResponse]
    total: int
    limit: int
    offset: int


class AgentToolResponse(BaseModel):
    """Response for agent tool."""
    
    name: str
    description: str
    version: str
    risk_class: str
    required_permission: Optional[str]
    requires_approval: bool
    input_schema: Dict[str, Any]
    output_schema: Dict[str, Any]


class AgentToolListResponse(BaseModel):
    """Response for list of tools."""
    
    items: List[Dict[str, Any]]


class AgentStatusResponse(BaseModel):
    """Response for agent system status."""
    
    enabled: bool
    provider: str
    executions_started: int
    executions_completed: int
    executions_failed: int
    tools_available: int
    max_concurrent: int
