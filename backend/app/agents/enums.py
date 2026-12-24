"""Agent enums."""

from enum import Enum


class AgentStatus(str, Enum):
    """Status of an agent."""
    
    IDLE = "IDLE"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"


class AgentExecutionStatus(str, Enum):
    """Status of an agent execution."""
    
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"
    CANCELLED = "CANCELLED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"


class AgentToolRiskClass(str, Enum):
    """Risk classification for agent tools."""
    
    READ = "READ"
    ANALYZE = "ANALYZE"
    WRITE = "WRITE"
    CONTROL = "CONTROL"


class AgentActionType(str, Enum):
    """Types of agent actions."""
    
    INVESTIGATE = "INVESTIGATE"
    SUMMARIZE = "SUMMARIZE"
    SEARCH = "SEARCH"
    ANALYZE = "ANALYZE"
    REPORT = "REPORT"
    RECOMMEND = "RECOMMEND"
