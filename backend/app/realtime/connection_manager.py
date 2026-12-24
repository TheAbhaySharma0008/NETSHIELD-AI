"""SSE connection manager."""

import asyncio
import threading
from typing import Dict, Optional, List, Set
from datetime import datetime, timezone
from uuid import uuid4

from backend.app.realtime.subscriber import Subscriber
from backend.app.realtime.events import RealtimeEvent
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class ConnectionManager:
    """
    Manages SSE connections.
    
    Thread-safe connection management with limits.
    """
    
    def __init__(
        self,
        max_connections_per_user: int = 20,  # each dashboard tab opens 2 streams; closed tabs free up at the next heartbeat
        max_total_connections: int = 1000,
        max_queue_size: int = 100,
        heartbeat_interval: int = 30,
    ):
        """
        Initialize connection manager.
        
        Args:
            max_connections_per_user: Maximum connections per user
            max_total_connections: Maximum total connections
            max_queue_size: Maximum queue size per subscriber
            heartbeat_interval: Heartbeat interval in seconds
        """
        self.max_connections_per_user = max_connections_per_user
        self.max_total_connections = max_total_connections
        self.max_queue_size = max_queue_size
        self.heartbeat_interval = heartbeat_interval
        
        self._subscribers: Dict[str, Subscriber] = {}
        self._user_subscribers: Dict[str, Set[str]] = {}
        self._lock = threading.Lock()
        
        self._stats = {
            "connections_created": 0,
            "connections_closed": 0,
            "connections_rejected": 0,
        }
    
    def create_subscriber(
        self,
        user_id: str,
        username: str,
        role: str,
    ) -> Optional[Subscriber]:
        """
        Create a new subscriber.
        
        Args:
            user_id: User ID
            username: Username
            role: User role
            
        Returns:
            Optional[Subscriber]: Subscriber or None if limit reached
        """
        with self._lock:
            # Check per-user limit
            user_connections = self._user_subscribers.get(user_id, set())
            if len(user_connections) >= self.max_connections_per_user:
                self._stats["connections_rejected"] += 1
                logger.warning(
                    "User connection limit reached",
                    user_id=user_id,
                    current=len(user_connections),
                    max=self.max_connections_per_user,
                )
                return None
            
            # Check total limit
            if len(self._subscribers) >= self.max_total_connections:
                self._stats["connections_rejected"] += 1
                logger.warning(
                    "Total connection limit reached",
                    current=len(self._subscribers),
                    max=self.max_total_connections,
                )
                return None
            
            # Create subscriber
            subscriber_id = str(uuid4())
            subscriber = Subscriber(
                subscriber_id=subscriber_id,
                user_id=user_id,
                username=username,
                role=role,
                max_queue_size=self.max_queue_size,
                heartbeat_interval=self.heartbeat_interval,
            )
            
            self._subscribers[subscriber_id] = subscriber
            self._user_subscribers.setdefault(user_id, set()).add(subscriber_id)
            
            self._stats["connections_created"] += 1
            
            logger.info(
                "SSE connection created",
                subscriber_id=subscriber_id,
                user_id=user_id,
                total_connections=len(self._subscribers),
            )
            
            return subscriber
    
    def get_subscriber(self, subscriber_id: str) -> Optional[Subscriber]:
        """Get subscriber by ID."""
        with self._lock:
            return self._subscribers.get(subscriber_id)
    
    def remove_subscriber(self, subscriber_id: str) -> None:
        """Remove subscriber."""
        with self._lock:
            subscriber = self._subscribers.pop(subscriber_id, None)
            if subscriber:
                subscriber.close()
                
                # Remove from user mapping
                user_connections = self._user_subscribers.get(subscriber.user_id, set())
                user_connections.discard(subscriber_id)
                if not user_connections:
                    self._user_subscribers.pop(subscriber.user_id, None)
                
                self._stats["connections_closed"] += 1
                
                logger.info(
                    "SSE connection closed",
                    subscriber_id=subscriber_id,
                    user_id=subscriber.user_id,
                    remaining=len(self._subscribers),
                )
    
    def get_active_subscribers(self) -> List[Subscriber]:
        """Get all active subscribers."""
        with self._lock:
            return list(self._subscribers.values())
    
    def get_subscribers_for_user(self, user_id: str) -> List[Subscriber]:
        """Get all subscribers for a user."""
        with self._lock:
            subscriber_ids = self._user_subscribers.get(user_id, set())
            return [
                self._subscribers[sid]
                for sid in subscriber_ids
                if sid in self._subscribers
            ]
    
    def cleanup_stale(self, timeout_seconds: int = 60) -> int:
        """
        Clean up stale connections.
        
        Args:
            timeout_seconds: Timeout in seconds
            
        Returns:
            int: Number of connections cleaned up
        """
        stale_ids = []
        
        with self._lock:
            for subscriber_id, subscriber in self._subscribers.items():
                if subscriber.is_expired(timeout_seconds):
                    stale_ids.append(subscriber_id)
            
            for subscriber_id in stale_ids:
                self._subscribers.pop(subscriber_id, None)
                # Remove from user mapping
                for user_id, connections in self._user_subscribers.items():
                    if subscriber_id in connections:
                        connections.discard(subscriber_id)
                        break
        
        self._stats["connections_closed"] += len(stale_ids)
        
        if stale_ids:
            logger.info(
                "Cleaned up stale SSE connections",
                count=len(stale_ids),
            )
        
        return len(stale_ids)
    
    def broadcast(
        self,
        event: RealtimeEvent,
        user_id: Optional[str] = None,
    ) -> int:
        """
        Broadcast event to subscribers.
        
        Args:
            event: Event to broadcast
            user_id: Optional user ID to filter
            
        Returns:
            int: Number of subscribers that received the event
        """
        delivered = 0
        
        with self._lock:
            subscribers = list(self._subscribers.values())
        
        for subscriber in subscribers:
            # Check user filter
            if user_id and subscriber.user_id != user_id:
                continue
            
            # Check if subscriber can receive this event
            if not subscriber.can_receive(event.event_type.value):
                continue
            
            # Try to add to queue
            if subscriber.queue.put(event):
                delivered += 1
            else:
                logger.warning(
                    "Subscriber queue full, event dropped",
                    subscriber_id=subscriber.subscriber_id,
                    event_type=event.event_type.value,
                )
        
        return delivered
    
    def get_statistics(self) -> Dict:
        """Get connection statistics."""
        with self._lock:
            return {
                **self._stats,
                "current_connections": len(self._subscribers),
                "current_users": len(self._user_subscribers),
                "max_connections_per_user": self.max_connections_per_user,
                "max_total_connections": self.max_total_connections,
                "max_queue_size": self.max_queue_size,
            }
    
    def get_connection_info(self) -> List[Dict]:
        """Get detailed connection information."""
        with self._lock:
            return [s.to_dict() for s in self._subscribers.values()]
