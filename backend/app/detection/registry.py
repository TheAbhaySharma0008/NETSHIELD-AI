"""Detector registry for managing detectors."""

from typing import Dict, List, Optional, Type, Any
from threading import Lock

from backend.app.detection.base import BaseDetector
from backend.app.detection.exceptions import (
    DetectorRegistrationError,
    DetectorNotFoundError,
)


class DetectorRegistry:
    """
    Registry for managing detectors.
    
    Thread-safe singleton registry for detector instances and classes.
    Supports lazy instantiation of detector classes.
    """
    
    _instance = None
    _lock = Lock()
    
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
            self._detectors: Dict[str, BaseDetector] = {}
            self._detector_classes: Dict[str, Type[BaseDetector]] = {}
            self._detector_metadata: Dict[str, Dict[str, Any]] = {}
            self._initialized = True
    
    def register(self, detector: BaseDetector) -> None:
        """
        Register a detector instance.
        
        Args:
            detector: Detector instance to register
            
        Raises:
            DetectorRegistrationError: If detector already registered
        """
        with self._lock:
            if detector.name in self._detectors:
                raise DetectorRegistrationError(
                    f"Detector '{detector.name}' already registered"
                )
            self._detectors[detector.name] = detector
            self._detector_metadata[detector.name] = detector.get_metadata()
    
    def register_class(self, detector_class: Type[BaseDetector]) -> None:
        """
        Register a detector class for lazy instantiation.
        
        Args:
            detector_class: Detector class to register
            
        Raises:
            DetectorRegistrationError: If detector class already registered
        """
        # Get name from class
        name = getattr(detector_class, 'name', detector_class.__name__)
        
        with self._lock:
            if name in self._detector_classes:
                raise DetectorRegistrationError(
                    f"Detector class '{name}' already registered"
                )
            self._detector_classes[name] = detector_class
    
    def get(self, name: str) -> BaseDetector:
        """
        Get a detector by name.
        
        Args:
            name: Detector name
            
        Returns:
            BaseDetector: Detector instance
            
        Raises:
            DetectorNotFoundError: If detector not found
        """
        with self._lock:
            # Check if already instantiated
            if name in self._detectors:
                return self._detectors[name]
            
            # Try to instantiate from class
            if name in self._detector_classes:
                detector_class = self._detector_classes[name]
                detector = detector_class()
                self._detectors[name] = detector
                self._detector_metadata[name] = detector.get_metadata()
                return detector
            
            raise DetectorNotFoundError(f"Detector '{name}' not found")
    
    def get_all(self, enabled_only: bool = True) -> List[BaseDetector]:
        """
        Get all registered detectors.
        
        Args:
            enabled_only: Only return enabled detectors
            
        Returns:
            List[BaseDetector]: List of detectors
        """
        with self._lock:
            # Instantiate any registered classes
            for name, detector_class in self._detector_classes.items():
                if name not in self._detectors:
                    self._detectors[name] = detector_class()
                    self._detector_metadata[name] = self._detectors[name].get_metadata()
            
            detectors = list(self._detectors.values())
            if enabled_only:
                detectors = [d for d in detectors if d.enabled]
            return detectors
    
    def get_metadata(self) -> List[Dict[str, Any]]:
        """
        Get metadata for all detectors.
        
        Returns:
            List[Dict[str, Any]]: Detector metadata
        """
        self.get_all(enabled_only=False)  # Ensure all instantiated
        return list(self._detector_metadata.values())
    
    def enable(self, name: str) -> None:
        """
        Enable a detector.
        
        Args:
            name: Detector name
            
        Raises:
            DetectorNotFoundError: If detector not found
        """
        detector = self.get(name)
        detector.enabled = True
        self._detector_metadata[name] = detector.get_metadata()
    
    def disable(self, name: str) -> None:
        """
        Disable a detector.
        
        Args:
            name: Detector name
            
        Raises:
            DetectorNotFoundError: If detector not found
        """
        detector = self.get(name)
        detector.enabled = False
        self._detector_metadata[name] = detector.get_metadata()
    
    def unregister(self, name: str) -> None:
        """
        Unregister a detector.
        
        Args:
            name: Detector name
            
        Raises:
            DetectorNotFoundError: If detector not found
        """
        with self._lock:
            if name not in self._detectors and name not in self._detector_classes:
                raise DetectorNotFoundError(f"Detector '{name}' not found")
            self._detectors.pop(name, None)
            self._detector_classes.pop(name, None)
            self._detector_metadata.pop(name, None)
    
    def clear(self) -> None:
        """Clear all detectors (for testing)."""
        with self._lock:
            self._detectors.clear()
            self._detector_classes.clear()
            self._detector_metadata.clear()
