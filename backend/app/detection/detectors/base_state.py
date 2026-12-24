"""Base state management for detectors."""

from typing import Dict, Any, List, Optional
from datetime import datetime, timedelta, timezone
import threading


class DetectorState:
    """
    Bounded state management for detectors.
    
    Provides thread-safe, bounded storage with expiration.
    """
    
    def __init__(
        self,
        max_size: int = 10000,
        max_items_per_key: int = 1000,
        expiration_seconds: int = 3600,
    ):
        """
        Initialize state manager.
        
        Args:
            max_size: Maximum number of keys to track
            max_items_per_key: Maximum items per key
            expiration_seconds: Item expiration in seconds
        """
        self.max_size = max_size
        self.max_items_per_key = max_items_per_key
        self.expiration_seconds = expiration_seconds
        self._data: Dict[str, List[tuple]] = {}
        self._lock = threading.Lock()
        # Time of the latest observation seen. Expiry is measured against it,
        # so windows follow traffic time (as the brute-force detector does),
        # not the wall clock, and replayed traffic is judged correctly.
        self._clock = None
    
    def add(self, key: str, value: Any, timestamp: Any = None) -> None:
        """
        Add a value for a key.
        
        Args:
            key: Key to associate with value
            value: Value to store
        """
        with self._lock:
            if timestamp is not None and (self._clock is None or timestamp > self._clock):
                self._clock = timestamp
            # Clean expired entries
            self._clean_expired()
            
            # If key doesn't exist, create it
            if key not in self._data:
                if len(self._data) >= self.max_size:
                    # Remove oldest key (LRU)
                    oldest_key = next(iter(self._data))
                    del self._data[oldest_key]
                self._data[key] = []
            
            # Add value with timestamp
            self._data[key].append((timestamp or datetime.now(timezone.utc), value))
            
            # Trim if over limit
            if len(self._data[key]) > self.max_items_per_key:
                self._data[key] = self._data[key][-self.max_items_per_key:]
    
    def get(self, key: str) -> List[Any]:
        """
        Get all values for a key.
        
        Args:
            key: Key to retrieve
            
        Returns:
            List[Any]: List of values (expired filtered out)
        """
        with self._lock:
            self._clean_expired()
            if key not in self._data:
                return []
            return [item[1] for item in self._data[key]]
    
    def get_all(self) -> Dict[str, List[Any]]:
        """
        Get all data.
        
        Returns:
            Dict[str, List[Any]]: All data (expired filtered out)
        """
        with self._lock:
            self._clean_expired()
            return {k: [item[1] for item in v] for k, v in self._data.items()}
    
    def count(self, key: str) -> int:
        """
        Get count of values for a key.
        
        Args:
            key: Key to count
            
        Returns:
            int: Number of values (expired filtered out)
        """
        with self._lock:
            self._clean_expired()
            if key not in self._data:
                return 0
            return len(self._data[key])
    
    def clear(self) -> None:
        """Clear all state."""
        with self._lock:
            self._data.clear()
    
    def _clean_expired(self) -> None:
        """Remove expired entries."""
        now = self._clock or datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=self.expiration_seconds)
        
        for key in list(self._data.keys()):
            # Filter out expired entries
            self._data[key] = [
                (ts, val) for ts, val in self._data[key]
                if ts >= cutoff
            ]
            # Remove empty keys
            if not self._data[key]:
                del self._data[key]
