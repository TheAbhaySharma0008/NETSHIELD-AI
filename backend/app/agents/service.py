"""Agent service."""

from typing import Optional, List, Dict, Any
from datetime import datetime, timezone
import asyncio

from backend.app.agents.models import (
    Agent,
    AgentExecution,
    AgentRequest,
    AgentResponse,
    AgentToolCall,
    AgentToolResult,
    AgentAction,
)
from backend.app.agents.enums import (
    AgentExecutionStatus,
    AgentActionType,
    AgentToolRiskClass,
)
from backend.app.agents.provider import AgentProvider
from backend.app.agents.mock_provider import MockAgentProvider
from backend.app.agents.tools import ToolRegistry
from backend.app.agents.policy import AgentPolicyEngine, PolicyDecision
from backend.app.agents.config import AgentConfig
from backend.app.core.permissions import Permission
from backend.app.domain.users.models import User
from backend.app.services.audit_service import AuditService
from backend.app.services.event_bus_service import EventBusService
from backend.app.database.repositories.agent_repository import AgentRepository
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class AgentService:
    """
    Agent service for orchestrating agent execution.
    
    Manages agent lifecycle, policy enforcement, and execution.
    """
    
    def __init__(
        self,
        config: AgentConfig,
        repository: AgentRepository,
        audit_service: AuditService,
        provider: Optional[AgentProvider] = None,
        response_recommendation_service=None,
    ):
        """
        Initialize agent service.
        
        Args:
            config: Agent configuration
            repository: Agent repository
            audit_service: Audit service
            provider: Agent provider (uses MockAgentProvider if None)
            response_recommendation_service: Response recommendation service
        """
        self.config = config
        self.repository = repository
        self.audit_service = audit_service
        self.provider = provider or MockAgentProvider()
        self.response_recommendation_service = response_recommendation_service
        self.policy_engine = AgentPolicyEngine()
        self.event_bus = EventBusService()
        self._executions: Dict[str, AgentExecution] = {}
        self._stats = {
            "executions_started": 0,
            "executions_completed": 0,
            "executions_failed": 0,
            "tools_called": 0,
        }
        
        # Register tools if not already done
        if not ToolRegistry.list_tools():
            from backend.app.agents.tools import register_all_tools
            register_all_tools()
    
    def get_agent(self, agent_id: str) -> Optional[Agent]:
        """Get agent by ID."""
        # For now, return a default agent
        return Agent(
            id=agent_id,
            name="NetShield AI Agent",
            description="Provider-independent security investigation agent",
            version="1.0.0",
        )
    
    def get_available_tools(self, user: User) -> List[Dict[str, Any]]:
        """Get tools available to a user."""
        return self.policy_engine.get_available_tools(user)
    
    def get_tool(self, tool_name: str) -> Optional[Dict[str, Any]]:
        """Get tool by name."""
        tool = ToolRegistry.get(tool_name)
        if tool:
            return tool.to_dict()
        return None
    
    async def investigate(
        self,
        user: User,
        purpose: str,
        incident_id: Optional[str] = None,
        event_id: Optional[str] = None,
        query: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> AgentResponse:
        """
        Start an agent investigation.
        
        Args:
            user: User requesting the investigation
            purpose: Investigation purpose
            incident_id: Optional incident ID
            event_id: Optional event ID
            query: Optional search query
            context: Optional context
            
        Returns:
            AgentResponse: Investigation response
        """
        # Check if agent is enabled
        if not self.config.enabled:
            raise ValueError("Agent is disabled")
        
        # Create execution record
        execution = AgentExecution(
            agent_id="netshield-agent",
            requesting_user_id=user.id,
            purpose=purpose,
        )
        execution.metadata["requesting_username"] = getattr(user, "username", None)
        execution.start()
        
        # Create request
        request = AgentRequest(
            purpose=purpose,
            incident_id=incident_id,
            event_id=event_id,
            query=query,
            context=context or {},
            user_id=user.id,
        )
        # Set server-side (never taken from the client) so every provider,
        # including the mock, can check each tool call against the user's role.
        request.context["user_role"] = getattr(user.role, "value", user.role)
        
        # Validate request
        error = self.provider.validate_request(request)
        if error:
            execution.fail(error)
            self._save_execution(execution)
            self._audit(execution, "FAILED", error)
            raise ValueError(error)
        
        self._stats["executions_started"] += 1
        
        # Store execution
        self._executions[execution.execution_id] = execution
        
        # Audit start
        self._audit(execution, "STARTED", "Agent execution started")
        self.event_bus.publish_agent_execution_started(execution)
        
        try:
            # Execute with timeout
            response = await asyncio.wait_for(
                self._execute_with_policy(request, user, execution),
                timeout=self.config.max_execution_seconds,
            )
            
            # Report the execution's own ID (the mock provider returned its
            # request ID, which no endpoint could look up).
            response.execution_id = execution.execution_id

            # Complete execution
            execution.complete(response.summary)
            self._stats["executions_completed"] += 1
            
            # Persist response recommendation if present
            if response.response_recommendation and self.response_recommendation_service:
                try:
                    self.response_recommendation_service.create_from_agent_response(
                        response.response_recommendation,
                        execution.execution_id,
                    )
                    logger.info(
                        "Response recommendation persisted",
                        execution_id=execution.execution_id,
                        action=response.response_recommendation.action,
                    )
                except Exception as rec_error:
                    logger.warning(
                        "Failed to persist response recommendation",
                        execution_id=execution.execution_id,
                        error=str(rec_error),
                    )
            
            # Persist the finished run. It used to live only in memory, so the
            # dashboard's GET /agents/executions/{id} returned 404.
            self._save_execution(execution)

            # Audit completion
            self._audit(execution, "COMPLETED", "Agent execution completed")
            self.event_bus.publish_agent_execution_completed(execution)
            
            return response
            
        except asyncio.TimeoutError:
            execution.timeout()
            self._save_execution(execution)
            self._stats["executions_failed"] += 1
            self._audit(execution, "TIMEOUT", "Execution timed out")
            self.event_bus.publish_agent_execution_failed(execution)
            raise TimeoutError("Agent execution timed out")
            
        except Exception as e:
            execution.fail(str(e))
            self._save_execution(execution)
            self._stats["executions_failed"] += 1
            self._audit(execution, "FAILED", str(e))
            self.event_bus.publish_agent_execution_failed(execution)
            raise
    
    async def _execute_with_policy(
        self,
        request: AgentRequest,
        user: User,
        execution: AgentExecution,
    ) -> AgentResponse:
        """Execute with policy enforcement."""
        # For mock provider, we execute directly
        # For real providers, this would coordinate tool calls
        return await self.provider.execute(request)
    
    async def _execute_tool_call(
        self,
        user: User,
        tool_name: str,
        arguments: Dict[str, Any],
        execution: AgentExecution,
    ) -> AgentToolResult:
        """Execute a tool call with policy enforcement."""
        # Check policy
        policy_result = self.policy_engine.evaluate(user, tool_name, arguments)
        
        if policy_result.decision == PolicyDecision.DENIED:
            self._stats["tools_called"] += 1
            self._audit_tool_call(execution, tool_name, arguments, "DENIED", policy_result.reason)
            return AgentToolResult(
                success=False,
                error=policy_result.reason,
                tool_name=tool_name,
            )
        
        if policy_result.decision == PolicyDecision.REQUIRES_APPROVAL:
            self._audit_tool_call(execution, tool_name, arguments, "APPROVAL_REQUIRED", policy_result.reason)
            return AgentToolResult(
                success=False,
                error="Tool requires human approval",
                tool_name=tool_name,
            )
        
        # Get tool and execute
        tool = ToolRegistry.get(tool_name)
        if not tool or not tool.handler:
            return AgentToolResult(
                success=False,
                error=f"Tool '{tool_name}' not found or has no handler",
                tool_name=tool_name,
            )
        
        try:
            # Execute handler (may be async)
            import asyncio
            if asyncio.iscoroutinefunction(tool.handler):
                result = await tool.handler(arguments)
            else:
                result = tool.handler(arguments)
            
            self._stats["tools_called"] += 1
            self._audit_tool_call(execution, tool_name, arguments, "SUCCESS", "Tool executed")
            
            return AgentToolResult(
                success=result.get("success", False),
                data=result.get("data"),
                error=result.get("error"),
                tool_name=tool_name,
            )
            
        except Exception as e:
            self._audit_tool_call(execution, tool_name, arguments, "ERROR", str(e))
            return AgentToolResult(
                success=False,
                error=str(e),
                tool_name=tool_name,
            )
    
    def get_execution(self, execution_id: str) -> Optional[AgentExecution]:
        """Get execution by ID."""
        # Check memory first
        if execution_id in self._executions:
            return self._executions[execution_id]
        
        # Check repository
        if self.repository:
            return self.repository.get_by_id(execution_id)
        
        return None
    
    def list_executions(
        self,
        user_id: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[List[AgentExecution], int]:
        """List agent executions."""
        if self.repository:
            return self.repository.list_executions(
                user_id=user_id,
                limit=limit,
                offset=offset,
            )
        
        # Return from memory
        executions = list(self._executions.values())
        if user_id:
            executions = [e for e in executions if e.requesting_user_id == user_id]
        return executions[offset:offset+limit], len(executions)
    
    def _save_execution(self, execution: AgentExecution) -> None:
        """Save execution to repository."""
        if self.repository:
            try:
                self.repository.save(execution)
            except Exception as e:  # saving must never break the investigation itself
                logger.warning("Failed to persist agent execution", execution_id=execution.execution_id, error=str(e))
    
    def _audit(self, execution: AgentExecution, status: str, details: str) -> None:
        """Audit agent execution."""
        if self.audit_service:
            self.audit_service.log(
                actor_user_id=execution.requesting_user_id,
                actor_type="USER",
                actor_username=(execution.metadata or {}).get("requesting_username"),
                action=f"agent:execution:{status.lower()}",
                resource_type="agent",
                resource_id=execution.execution_id,
                outcome=status,
                details={
                    "execution_id": execution.execution_id,
                    "purpose": execution.purpose,
                    "status": status,
                    "details": details,
                },
            )
    
    def _audit_tool_call(
        self,
        execution: AgentExecution,
        tool_name: str,
        arguments: Dict[str, Any],
        outcome: str,
        details: str,
    ) -> None:
        """Audit tool call."""
        if self.audit_service:
            self.audit_service.log(
                actor_user_id=execution.requesting_user_id,
                actor_type="USER",
                actor_username=(execution.metadata or {}).get("requesting_username"),
                action=f"agent:tool:{tool_name}",
                resource_type="tool",
                resource_id=tool_name,
                outcome=outcome,
                details={
                    "execution_id": execution.execution_id,
                    "tool": tool_name,
                    "arguments": arguments,
                    "outcome": outcome,
                    "details": details,
                },
            )
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get service statistics."""
        return {
            **self._stats,
            "enabled": self.config.enabled,
            "max_execution_seconds": self.config.max_execution_seconds,
            "max_tool_calls": self.config.max_tool_calls,
            "tools_available": len(ToolRegistry.list_tools()),
        }
