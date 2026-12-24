"""SSE streaming implementation."""

import json
import asyncio
from typing import AsyncGenerator, Optional
from fastapi.responses import StreamingResponse
from starlette.requests import Request

from backend.app.realtime.event_bus import event_bus
from backend.app.realtime.subscriber import Subscriber
from backend.app.realtime.events import RealtimeEvent, HeartbeatEvent
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


async def sse_stream(
    request: Request,
    subscriber: Subscriber,
    heartbeat_interval: int = 30,
) -> StreamingResponse:
    """
    Create SSE streaming response.
    
    Args:
        request: FastAPI request
        subscriber: SSE subscriber
        heartbeat_interval: Heartbeat interval in seconds
        
    Returns:
        StreamingResponse: SSE streaming response
    """
    async def event_generator() -> AsyncGenerator[str, None]:
        """Generate SSE events."""
        try:
            # Send initial connection confirmation
            yield f"event: connected\ndata: {json.dumps({'status': 'connected', 'subscriber_id': subscriber.subscriber_id})}\n\n"
            
            # Track heartbeat
            last_heartbeat = 0
            
            while subscriber.is_active:
                # Check if client disconnected
                if await request.is_disconnected():
                    logger.info(
                        "SSE client disconnected",
                        subscriber_id=subscriber.subscriber_id,
                    )
                    break
                
                # Get next event from queue
                event = await subscriber.queue.get(timeout=1.0)
                
                if event:
                    # Update heartbeat time
                    subscriber.update_heartbeat()
                    
                    # Convert to SSE format
                    event_type, event_id, data = event.to_sse()
                    yield f"event: {event_type}\nid: {event_id}\ndata: {data}\n\n"
                    
                    logger.debug(
                        "SSE event sent",
                        subscriber_id=subscriber.subscriber_id,
                        event_type=event_type,
                    )
                
                # Send heartbeat if needed
                import time
                current_time = time.time()
                if current_time - last_heartbeat >= heartbeat_interval:
                    heartbeat = HeartbeatEvent()
                    _, _, data = heartbeat.to_sse()
                    yield f"event: HEARTBEAT\nid: {heartbeat.event_id}\ndata: {data}\n\n"
                    last_heartbeat = current_time
        
        except asyncio.CancelledError:
            logger.info(
                "SSE stream cancelled",
                subscriber_id=subscriber.subscriber_id,
            )
        except Exception as e:
            logger.error(
                "SSE stream error",
                subscriber_id=subscriber.subscriber_id,
                error=str(e),
                exc_info=True,
            )
        finally:
            # Clean up subscriber
            event_bus.get_connection_manager().remove_subscriber(subscriber.subscriber_id)
            logger.info(
                "SSE stream closed",
                subscriber_id=subscriber.subscriber_id,
            )
    
    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",  # Disable nginx buffering
            "Access-Control-Allow-Origin": "*",  # Configure as needed
        },
    )
