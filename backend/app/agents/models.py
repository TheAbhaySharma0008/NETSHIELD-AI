"""Agent domain models."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
from uuid import uuid4

from backend.app.agents.enums import (
    AgentStatus,
    AgentExecutionStatus,
    AgentToolRiskClass,
    AgentActionType,
)


@dataclass
class Agent:
    """Agent domain model."""
    
    id: str = field(default_factory=lambda: str(uuid4()))
    name: str = ""
    description: str = ""
    version: str = "1.0.0"
    status: AgentStatus = AgentStatus.IDLE
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "version": self.version,
            "status": self.status.value,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }


@dataclass
class AgentToolCall:
    """A tool call made by an agent."""
    
    tool_name: str
    arguments: Dict[str, Any]
    call_id: str = field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    result: Optional["AgentToolResult"] = None


@dataclass
class AgentToolResult:
    """Result of a tool call."""
    
    success: bool
    data: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    tool_name: str = ""
    call_id: str = ""
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class AgentAction:
    """An action performed by an agent."""
    
    action_type: AgentActionType
    description: str
    tool_calls: List[AgentToolCall] = field(default_factory=list)
    result: Optional[Dict[str, Any]] = None
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class AgentExecution:
    """Agent execution record."""
    
    execution_id: str = field(default_factory=lambda: str(uuid4()))
    agent_id: str = ""
    requesting_user_id: str = ""
    purpose: str = ""
    status: AgentExecutionStatus = AgentExecutionStatus.PENDING
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    input_summary: Optional[str] = None
    output_summary: Optional[str] = None
    actions: List[AgentAction] = field(default_factory=list)
    tool_calls: List[AgentToolCall] = field(default_factory=list)
    error: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def start(self) -> None:
        """Start execution."""
        self.status = AgentExecutionStatus.RUNNING
        self.started_at = datetime.now(timezone.utc)
    
    def complete(self, output_summary: str) -> None:
        """Complete execution."""
        self.status = AgentExecutionStatus.COMPLETED
        self.completed_at = datetime.now(timezone.utc)
        self.output_summary = output_summary
    
    def fail(self, error: str) -> None:
        """Fail execution."""
        self.status = AgentExecutionStatus.FAILED
        self.completed_at = datetime.now(timezone.utc)
        self.error = error
    
    def timeout(self) -> None:
        """Timeout execution."""
        self.status = AgentExecutionStatus.TIMEOUT
        self.completed_at = datetime.now(timezone.utc)
        self.error = "Execution timeout"
    
    def add_tool_call(self, tool_call: AgentToolCall) -> None:
        """Add a tool call to execution."""
        self.tool_calls.append(tool_call)
    
    def add_action(self, action: AgentAction) -> None:
        """Add an action to execution."""
        self.actions.append(action)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "execution_id": self.execution_id,
            "agent_id": self.agent_id,
            "requesting_user_id": self.requesting_user_id,
            "purpose": self.purpose,
            "status": self.status.value,
            "created_at": self.created_at.isoformat(),
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "input_summary": self.input_summary,
            "output_summary": self.output_summary,
            "tool_calls": [
                {
                    "tool_name": tc.tool_name,
                    "call_id": tc.call_id,
                    "arguments": tc.arguments,
                    "timestamp": tc.timestamp.isoformat(),
                    "result": {
                        "success": tc.result.success,
                        "data": tc.result.data,
                        "error": tc.result.error,
                    } if tc.result else None,
                }
                for tc in self.tool_calls
            ],
            "error": self.error,
            "metadata": self.metadata,
        }


@dataclass
class AgentRequest:
    """Agent investigation request."""
    
    purpose: str
    incident_id: Optional[str] = None
    event_id: Optional[str] = None
    query: Optional[str] = None
    context: Dict[str, Any] = field(default_factory=dict)
    user_id: str = ""
    request_id: str = field(default_factory=lambda: str(uuid4()))


@dataclass
class ResponseRecommendation:
    """Structured response recommendation."""
    
    action: str
    reason: str
    severity: str
    confidence: float
    requires_human_approval: bool
    policy_status: str  # ALLOW, DENY, REQUIRES_APPROVAL
    incident_id: Optional[str] = None
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AgentResponse:
    """Agent investigation response."""
    
    execution_id: str
    summary: str
    findings: List[Dict[str, Any]]
    evidence: List[Dict[str, Any]]
    risk_context: Optional[Dict[str, Any]] = None
    recommended_next_steps: List[str] = field(default_factory=list)
    confidence: float = 0.0
    tool_calls: List[Dict[str, Any]] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)
    status: AgentExecutionStatus = AgentExecutionStatus.COMPLETED
    response_recommendation: Optional[ResponseRecommendation] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "execution_id": self.execution_id,
            "summary": self.summary,
            "findings": self.findings,
            "evidence": self.evidence,
            "risk_context": self.risk_context,
            "recommended_next_steps": self.recommended_next_steps,
            "confidence": self.confidence,
            "tool_calls": self.tool_calls,
            "limitations": self.limitations,
            "status": self.status.value,
        }
