"""Packet capture abstractions."""

from abc import ABC, abstractmethod
from typing import Optional, Dict, Any, Callable
from datetime import datetime

from backend.app.detection.models import NetworkObservation


class PacketCaptureSource(ABC):
    """Abstract interface for packet capture sources."""
    
    @abstractmethod
    def start(self) -> None:
        """Start capturing packets."""
        pass
    
    @abstractmethod
    def stop(self) -> None:
        """Stop capturing packets."""
        pass
    
    @abstractmethod
    def is_running(self) -> bool:
        """Check if capture is running."""
        pass
    
    @abstractmethod
    def set_filter(self, filter_expr: Optional[str]) -> None:
        """Set BPF filter expression."""
        pass
    
    @abstractmethod
    def get_interface(self) -> str:
        """Get capture interface name."""
        pass
    
    @abstractmethod
    def get_statistics(self) -> Dict[str, Any]:
        """Get capture statistics."""
        pass


class PacketCaptureListener(ABC):
    """Listener for packet capture events."""
    
    @abstractmethod
    def on_packet(self, packet_data: Dict[str, Any]) -> None:
        """Called when a packet is captured."""
        pass
    
    @abstractmethod
    def on_error(self, error: Exception) -> None:
        """Called when an error occurs."""
        pass
    
    @abstractmethod
    def on_stop(self) -> None:
        """Called when capture stops."""
        pass


class PacketNormalizer(ABC):
    """
    Normalizes raw packet data into NetworkObservation.
    
    Converts platform-specific packet representations into the
    canonical observation format used by detectors.
    """
    
    @abstractmethod
    def normalize(self, packet_data: Dict[str, Any]) -> Optional[NetworkObservation]:
        """
        Normalize a packet to NetworkObservation.
        
        Args:
            packet_data: Raw packet data from capture source
            
        Returns:
            Optional[NetworkObservation]: Normalized observation or None
        """
        pass
