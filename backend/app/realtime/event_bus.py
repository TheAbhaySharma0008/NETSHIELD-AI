"""Internal event bus for realtime events."""

import asyncio
import threading
from typing import List, Optional, Dict, Any, Callable
from collections import defaultdict

from backend.app.realtime.events import RealtimeEvent
from backend.app.realtime.connection_manager import ConnectionManager
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class EventBus:
    """
    Internal event bus for realtime events.
    
    Provider-independent event bus for publishing and subscribing
    to realtime events. Currently in-memory, designed to be
    replaceable with Redis/Kafka later.
    """
    
    _instance = None
    _lock = threading.Lock()
    
    def __new__(cls):
        """Singleton pattern."""
        with cls._lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
                cls._instance._initialized = False
            return cls._instance
    
    def __init__(self):
        """Initialize event bus."""
        if not hasattr(self, '_initialized') or not self._initialized:
            self._subscribers: List[Callable] = []
            self._connection_manager = ConnectionManager()
            self._is_running = False
            self._stats = {
                "events_published": 0,
                "events_delivered": 0,
                "errors": 0,
            }
            self._initialized = True
    
    def start(self) -> None:
        """Start the event bus."""
        if self._is_running:
            return
        
        self._is_running = True
        logger.info("Event bus started")
    
    def stop(self) -> None:
        """Stop the event bus."""
        if not self._is_running:
            return
        
        self._is_running = False
        
        # Clean up all connections
        connections = self._connection_manager.get_active_subscribers()
        for conn in connections:
            self._connection_manager.remove_subscriber(conn.subscriber_id)
        
        logger.info("Event bus stopped, cleaned up connections")
    
    def publish(self, event: RealtimeEvent) -> int:
        """
        Publish an event to the event bus.
        
        Args:
            event: Event to publish
            
        Returns:
            int: Number of subscribers that received the event
        """
        if not self._is_running:
            logger.warning("Event bus not running, event dropped", event_type=event.event_type.value)
            return 0
        
        self._stats["events_published"] += 1
        
        # Broadcast to SSE connections
        delivered = self._connection_manager.broadcast(event)
        self._stats["events_delivered"] += delivered
        
        # Call internal subscribers
        for callback in self._subscribers:
            try:
                callback(event)
            except Exception as e:
                self._stats["errors"] += 1
                logger.error(
                    "Event bus subscriber callback failed",
                    error=str(e),
                    exc_info=True,
                )
        
        logger.debug(
            "Event published",
            event_type=event.event_type.value,
            delivered=delivered,
            subscribers=len(self._subscribers),
        )
        
        return delivered
    
    def subscribe(self, callback: Callable) -> None:
        """
        Subscribe to events.
        
        Args:
            callback: Callback function to receive events
        """
        self._subscribers.append(callback)
    
    def unsubscribe(self, callback: Callable) -> None:
        """
        Unsubscribe from events.
        
        Args:
            callback: Callback function to remove
        """
        if callback in self._subscribers:
            self._subscribers.remove(callback)
    
    def get_connection_manager(self) -> ConnectionManager:
        """Get the connection manager."""
        return self._connection_manager
    
    def get_statistics(self) -> Dict:
        """Get event bus statistics."""
        return {
            **self._stats,
            "is_running": self._is_running,
            "internal_subscribers": len(self._subscribers),
            "connections": self._connection_manager.get_statistics(),
        }
    
    def cleanup_stale(self) -> int:
        """Clean up stale connections."""
        return self._connection_manager.cleanup_stale()


# Global singleton instance
event_bus = EventBus()
