"""ML registry for model management."""

import threading
from typing import Dict, Optional, List
from backend.app.ml.service import MLService
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class MLRegistry:
    """
    Registry for ML services.
    
    Singleton registry for ML model instances.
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
        """Initialize registry."""
        if not hasattr(self, '_initialized') or not self._initialized:
            self._services: Dict[str, MLService] = {}
            self._default_service: Optional[str] = None
            self._initialized = True
    
    def register(self, name: str, service: MLService) -> None:
        """Register an ML service."""
        self._services[name] = service
        if not self._default_service:
            self._default_service = name
        logger.info("ML service registered", service_name=name)
    
    def get(self, name: Optional[str] = None) -> Optional[MLService]:
        """Get an ML service by name."""
        if name:
            return self._services.get(name)
        if self._default_service:
            return self._services.get(self._default_service)
        return None
    
    def get_default(self) -> Optional[MLService]:
        """Get the default ML service."""
        return self.get(self._default_service)
    
    def list_services(self) -> List[str]:
        """List registered service names."""
        return list(self._services.keys())
    
    def set_default(self, name: str) -> None:
        """Set the default service."""
        if name not in self._services:
            raise ValueError(f"Service '{name}' not registered")
        self._default_service = name
        logger.info("Default ML service set", service_name=name)
