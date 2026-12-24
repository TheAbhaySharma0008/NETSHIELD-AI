"""Agent API routes."""

from typing import Optional
from fastapi import APIRouter, Depends, Query, HTTPException, status

from backend.app.api.dependencies.auth import (
    require_authenticated_user,
    require_permission,
    require_system_admin,
)
from backend.app.api.schemas.agent import (
    AgentInvestigateRequest,
    AgentInvestigateResponse,
    AgentExecutionResponse,
    AgentExecutionListResponse,
    AgentToolListResponse,
    AgentToolResponse,
    AgentStatusResponse,
)
from backend.app.agents.service import AgentService
from backend.app.agents.config import AgentConfig
from backend.app.agents.exceptions import (
    AgentNotFoundError,
    ToolNotFoundError,
    PolicyViolationError,
    ExecutionTimeoutError,
)
from backend.app.core.permissions import Permission
from backend.app.domain.users.models import User
from backend.app.core.logging import get_logger
from sqlalchemy.orm import Session
from backend.app.database.session import get_db

logger = get_logger(__name__)
router = APIRouter()


def get_agent_service(db: Session = Depends(get_db)) -> AgentService:
    """Build an AgentService bound to this request's database session.

    The original code called AgentService() with no arguments, which raised a
    TypeError (HTTP 500) on every agent endpoint. Building it per request also
    works when the start-up pipeline is disabled (for example in tests).
    """
    from backend.app.agents import AgentConfig
    from backend.app.database.repositories import AgentRepository
    from backend.app.database.repositories.audit_repository import AuditRepository
    from backend.app.database.repositories.response_recommendation_repository import (
        ResponseRecommendationRepository,
    )
    from backend.app.services.audit_service import AuditService
    from backend.app.services.response_recommendation_service import ResponseRecommendationService

    from backend.app.agents.provider_factory import create_agent_provider

    return AgentService(
        config=AgentConfig.from_env(),
        provider=create_agent_provider(),
        repository=AgentRepository(db),
        audit_service=AuditService(repository=AuditRepository(db)),
        response_recommendation_service=ResponseRecommendationService(
            ResponseRecommendationRepository(db)
        ),
    )


@router.post("/agents/investigate", response_model=AgentInvestigateResponse)
async def investigate(
    request: AgentInvestigateRequest,
    user: User = Depends(require_permission(Permission.AGENT_USE)),
    service: AgentService = Depends(get_agent_service),
) -> AgentInvestigateResponse:
    """
    Start an agent investigation.
    
    Requires AGENT_USE permission.
    """
    try:
        response = await service.investigate(
            user=user,
            purpose=request.purpose,
            incident_id=request.incident_id,
            event_id=request.event_id,
            query=request.query,
            context=request.context,
        )
        return AgentInvestigateResponse.from_domain(response)
    
    except PolicyViolationError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(e),
        )
    except ExecutionTimeoutError as e:
        raise HTTPException(
            status_code=status.HTTP_408_REQUEST_TIMEOUT,
            detail=str(e),
        )
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )
    except Exception as e:
        logger.error("Agent investigation failed", error=str(e), exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Agent investigation failed",
        )


@router.get("/agents/executions/{execution_id}", response_model=AgentExecutionResponse)
async def get_execution(
    execution_id: str,
    user: User = Depends(require_authenticated_user),
    service: AgentService = Depends(get_agent_service),
) -> AgentExecutionResponse:
    """
    Get agent execution by ID.
    """
    execution = service.get_execution(execution_id)
    if not execution:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Execution not found: {execution_id}",
        )
    
    # Check authorization
    if execution.requesting_user_id != user.id:
        # Check if user has admin permission to view other executions
        from backend.app.core.permissions import has_permission
        if not has_permission(user.role, Permission.AUDIT_READ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cannot view other users' executions",
            )
    
    return AgentExecutionResponse.from_domain(execution)


@router.get("/agents/executions", response_model=AgentExecutionListResponse)
async def list_executions(
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    user: User = Depends(require_authenticated_user),
    service: AgentService = Depends(get_agent_service),
) -> AgentExecutionListResponse:
    """
    List agent executions.
    """
    user_id = user.id
    
    # Admin can see all, others see only their own
    from backend.app.core.permissions import has_permission
    if has_permission(user.role, Permission.AUDIT_READ):
        user_id = None
    
    executions, total = service.list_executions(
        user_id=user_id,
        limit=limit,
        offset=offset,
    )
    
    return AgentExecutionListResponse(
        items=[AgentExecutionResponse.from_domain(e) for e in executions],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/agents/tools", response_model=AgentToolListResponse)
async def list_tools(
    user: User = Depends(require_authenticated_user),
    service: AgentService = Depends(get_agent_service),
) -> AgentToolListResponse:
    """
    List available agent tools.
    """
    tools = service.get_available_tools(user)
    return AgentToolListResponse(items=tools)


@router.get("/agents/tools/{tool_name}", response_model=AgentToolResponse)
async def get_tool(
    tool_name: str,
    user: User = Depends(require_authenticated_user),
    service: AgentService = Depends(get_agent_service),
) -> AgentToolResponse:
    """
    Get tool by name.
    """
    tool = service.get_tool(tool_name)
    if not tool:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Tool not found: {tool_name}",
        )
    
    # Check if user has permission to use this tool
    available = service.get_available_tools(user)
    if not any(t["name"] == tool_name for t in available):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Tool '{tool_name}' not available to your role",
        )
    
    return AgentToolResponse(**tool)


@router.get("/agents/status", response_model=AgentStatusResponse)
async def get_agent_status(
    user: User = Depends(require_authenticated_user),
    service: AgentService = Depends(get_agent_service),
) -> AgentStatusResponse:
    """
    Get agent system status.
    """
    stats = service.get_statistics()
    config = AgentConfig.from_env().to_dict()
    
    return AgentStatusResponse(
        enabled=stats.get("enabled", False),
        provider=config.get("provider_type", "unknown"),
        executions_started=stats.get("executions_started", 0),
        executions_completed=stats.get("executions_completed", 0),
        executions_failed=stats.get("executions_failed", 0),
        tools_available=stats.get("tools_available", 0),
        max_concurrent=config.get("max_concurrent_executions", 10),
    )
