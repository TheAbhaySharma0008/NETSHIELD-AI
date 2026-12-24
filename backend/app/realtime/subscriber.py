"""SSE subscriber with bounded queue."""

import asyncio
import threading
from typing import Optional, Dict, Any
from collections import deque
from datetime import datetime, timezone

from backend.app.realtime.events import RealtimeEvent, HeartbeatEvent
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class SubscriberQueue:
    """Bounded queue for SSE messages."""
    
    def __init__(self, max_size: int = 100):
        """
        Initialize bounded queue.
        
        Args:
            max_size: Maximum number of messages to queue
        """
        self.max_size = max_size
        self._queue: deque = deque(maxlen=max_size)
        self._lock = threading.Lock()
        self._event = asyncio.Event()
    
    def put(self, event: RealtimeEvent) -> bool:
        """
        Add event to queue.
        
        Returns:
            bool: True if event was added, False if queue is full
        """
        with self._lock:
            if len(self._queue) >= self.max_size:
                return False
            self._queue.append(event)
            self._event.set()
            return True
    
    def put_heartbeat(self) -> None:
        """Add heartbeat event (never fails)."""
        # Heartbeats are small and can replace oldest
        with self._lock:
            if len(self._queue) >= self.max_size:
                self._queue.popleft()
            self._queue.append(HeartbeatEvent())
            self._event.set()
    
    async def get(self, timeout: float = 0.5) -> Optional[RealtimeEvent]:
        """
        Get next event from queue.
        
        Args:
            timeout: Timeout in seconds
            
        Returns:
            Optional[RealtimeEvent]: Event or None if timeout
        """
        try:
            await asyncio.wait_for(self._event.wait(), timeout)
        except asyncio.TimeoutError:
            return None
        
        with self._lock:
            if not self._queue:
                self._event.clear()
                return None
            
            event = self._queue.popleft()
            if not self._queue:
                self._event.clear()
            return event
    
    def clear(self) -> None:
        """Clear the queue."""
        with self._lock:
            self._queue.clear()
            self._event.clear()
    
    def size(self) -> int:
        """Get current queue size."""
        with self._lock:
            return len(self._queue)


class Subscriber:
    """SSE subscriber with queue and metadata."""
    
    def __init__(
        self,
        subscriber_id: str,
        user_id: str,
        username: str,
        role: str,
        max_queue_size: int = 100,
        heartbeat_interval: int = 30,
    ):
        """
        Initialize subscriber.
        
        Args:
            subscriber_id: Unique subscriber ID
            user_id: User ID
            username: Username
            role: User role
            max_queue_size: Maximum queue size
            heartbeat_interval: Heartbeat interval in seconds
        """
        self.subscriber_id = subscriber_id
        self.user_id = user_id
        self.username = username
        self.role = role
        self.created_at = datetime.now(timezone.utc)
        self.last_heartbeat = datetime.now(timezone.utc)
        self.is_active = True
        
        self.queue = SubscriberQueue(max_size=max_queue_size)
        self.heartbeat_interval = heartbeat_interval
    
    def can_receive(self, event_type: str) -> bool:
        """
        Check if subscriber can receive event type.
        
        Args:
            event_type: Event type to check
            
        Returns:
            bool: True if allowed
        """
        # Currently all authenticated users receive all events
        # Future: Filter based on role/permissions
        return self.is_active
    
    def update_heartbeat(self) -> None:
        """Update last heartbeat time."""
        self.last_heartbeat = datetime.now(timezone.utc)
    
    def is_expired(self, timeout_seconds: int = 60) -> bool:
        """
        Check if subscriber is expired.
        
        Args:
            timeout_seconds: Timeout in seconds
            
        Returns:
            bool: True if expired
        """
        if not self.is_active:
            return True
        elapsed = (datetime.now(timezone.utc) - self.last_heartbeat).total_seconds()
        return elapsed > timeout_seconds
    
    def close(self) -> None:
        """Close subscriber."""
        self.is_active = False
        self.queue.clear()
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "subscriber_id": self.subscriber_id,
            "user_id": self.user_id,
            "username": self.username,
            "role": self.role,
            "created_at": self.created_at.isoformat(),
            "last_heartbeat": self.last_heartbeat.isoformat(),
            "is_active": self.is_active,
            "queue_size": self.queue.size(),
        }
