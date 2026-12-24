"""Realtime SSE API routes."""

from fastapi import APIRouter, Depends, Request, HTTPException, status
from fastapi.responses import StreamingResponse

from backend.app.api.dependencies.auth import require_authenticated_user, require_stream_user
from backend.app.api.schemas.realtime import RealtimeStatusResponse, RealtimeStatsResponse
from backend.app.domain.users.models import User
from backend.app.realtime.event_bus import event_bus
from backend.app.realtime.sse import sse_stream
from backend.app.core.logging import get_logger
from backend.app.config import get_settings

logger = get_logger(__name__)
router = APIRouter()
settings = get_settings()


@router.get("/realtime/events")
async def realtime_events(
    request: Request,
    user: User = Depends(require_stream_user),
) -> StreamingResponse:
    """
    SSE endpoint for realtime events.
    
    Requires authentication. Streams security events, incidents,
    risk assessments, and system status updates.
    """
    # Create subscriber
    connection_manager = event_bus.get_connection_manager()
    subscriber = connection_manager.create_subscriber(
        user_id=user.id,
        username=user.username,
        role=user.role.value,
    )
    
    if not subscriber:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many SSE connections. Please close existing connections.",
        )
    
    logger.info(
        "SSE connection established",
        user_id=user.id,
        subscriber_id=subscriber.subscriber_id,
    )
    
    # Return SSE stream
    return await sse_stream(
        request=request,
        subscriber=subscriber,
        heartbeat_interval=30,
    )


@router.get("/realtime/status", response_model=RealtimeStatusResponse)
async def realtime_status(
    user: User = Depends(require_authenticated_user),
) -> RealtimeStatusResponse:
    """
    Get realtime system status.
    """
    stats = event_bus.get_statistics()
    return RealtimeStatusResponse(
        is_running=stats.get("is_running", False),
        current_connections=stats.get("connections", {}).get("current_connections", 0),
        events_published=stats.get("events_published", 0),
        events_delivered=stats.get("events_delivered", 0),
    )


@router.get("/realtime/stats", response_model=RealtimeStatsResponse)
async def realtime_stats(
    user: User = Depends(require_authenticated_user),
) -> RealtimeStatsResponse:
    """
    Get detailed realtime statistics (admin only).
    """
    stats = event_bus.get_statistics()
    connections = event_bus.get_connection_manager().get_connection_info()
    
    return RealtimeStatsResponse(
        statistics=stats,
        connections=connections,
    )
