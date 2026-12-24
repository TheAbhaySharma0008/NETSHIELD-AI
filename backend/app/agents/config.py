"""Agent configuration."""

from dataclasses import dataclass, field
from typing import Optional, Dict, Any


@dataclass
class AgentConfig:
    """Configuration for agent infrastructure."""
    
    # Global settings
    enabled: bool = True
    
    # Execution limits
    max_execution_seconds: int = 60
    max_tool_calls: int = 20
    max_concurrent_executions: int = 10
    
    # Provider settings
    provider_type: str = "mock"  # mock, openai, anthropic, custom
    
    # Security
    require_approval_for_writes: bool = True
    require_approval_for_control: bool = True
    
    # Tool limits
    max_input_size: int = 4096
    max_output_size: int = 10240
    
    @classmethod
    def from_env(cls) -> "AgentConfig":
        """Create config from environment variables."""
        import os
        
        return cls(
            enabled=os.getenv("AGENT_ENABLED", "true").lower() == "true",
            max_execution_seconds=int(os.getenv("AGENT_MAX_EXECUTION_SECONDS", "60")),
            max_tool_calls=int(os.getenv("AGENT_MAX_TOOL_CALLS", "20")),
            max_concurrent_executions=int(os.getenv("AGENT_MAX_CONCURRENT", "10")),
            provider_type=os.getenv("AGENT_PROVIDER", "mock"),
            require_approval_for_writes=os.getenv("AGENT_REQUIRE_APPROVAL_WRITES", "true").lower() == "true",
            require_approval_for_control=os.getenv("AGENT_REQUIRE_APPROVAL_CONTROL", "true").lower() == "true",
            max_input_size=int(os.getenv("AGENT_MAX_INPUT_SIZE", "4096")),
            max_output_size=int(os.getenv("AGENT_MAX_OUTPUT_SIZE", "10240")),
        )
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "enabled": self.enabled,
            "max_execution_seconds": self.max_execution_seconds,
            "max_tool_calls": self.max_tool_calls,
            "max_concurrent_executions": self.max_concurrent_executions,
            "provider_type": self.provider_type,
            "require_approval_for_writes": self.require_approval_for_writes,
            "require_approval_for_control": self.require_approval_for_control,
        }
