"""Feature extraction from network observations."""

from typing import Dict, Any, Optional, List, Tuple
from datetime import datetime, timezone
from collections import defaultdict
import threading

from backend.app.detection.models import NetworkObservation
from backend.app.ml.schemas import FeatureSchema
from backend.app.ml.exceptions import FeatureExtractionError
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class FlowKey:
    """Key for flow aggregation."""
    
    def __init__(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int, protocol: str):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol
    
    def to_tuple(self) -> tuple:
        return (self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol)
    
    def __hash__(self):
        return hash(self.to_tuple())
    
    def __eq__(self, other):
        return isinstance(other, FlowKey) and self.to_tuple() == other.to_tuple()
    
    def __repr__(self):
        return f"FlowKey({self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port} [{self.protocol}])"


class FlowStats:
    """Bounded flow statistics."""
    
    def __init__(self, max_packets: int = 1000):
        self.packet_count = 0
        self.byte_count = 0
        self.first_timestamp: Optional[datetime] = None
        self.last_timestamp: Optional[datetime] = None
        self.max_packets = max_packets
        self._complete = False
    
    def add_packet(self, packet: NetworkObservation) -> bool:
        """
        Add packet to flow.
        
        Returns:
            bool: True if flow is complete (max packets reached)
        """
        if self._complete:
            return True
        
        self.packet_count += 1
        self.byte_count += packet.raw_metadata.get("packet_size", 0)
        
        if self.first_timestamp is None:
            self.first_timestamp = packet.timestamp
        self.last_timestamp = packet.timestamp
        
        if self.packet_count >= self.max_packets:
            self._complete = True
        
        return self._complete
    
    def get_features(self) -> Dict[str, Any]:
        """Extract features from flow statistics."""
        features = {
            "flow_packet_count": self.packet_count,
            "flow_byte_count": self.byte_count,
        }
        
        if self.first_timestamp and self.last_timestamp:
            duration = (self.last_timestamp - self.first_timestamp).total_seconds()
            features["flow_duration"] = duration
            features["flow_packets_per_second"] = self.packet_count / max(1.0, duration)
            features["flow_bytes_per_second"] = self.byte_count / max(1.0, duration)
        
        return features
    
    def is_expired(self, timeout_seconds: int) -> bool:
        """Check if flow has expired."""
        if not self.last_timestamp:
            return True
        now = datetime.now(timezone.utc)
        return (now - self.last_timestamp).total_seconds() > timeout_seconds


class FeatureExtractor:
    """
    Extracts ML features from network observations.
    
    Supports flow aggregation and feature computation.
    """
    
    def __init__(
        self,
        schema: Optional[FeatureSchema] = None,
        max_active_flows: int = 10000,
        flow_timeout_seconds: int = 60,
        max_packets_per_flow: int = 1000,
    ):
        """
        Initialize feature extractor.
        
        Args:
            schema: Feature schema
            max_active_flows: Maximum flows to track
            flow_timeout_seconds: Flow expiration timeout
            max_packets_per_flow: Max packets per flow
        """
        self.schema = schema
        self._flows: Dict[FlowKey, FlowStats] = {}
        self._lock = threading.Lock()
        self._max_active_flows = max_active_flows
        self._flow_timeout_seconds = flow_timeout_seconds
        self._max_packets_per_flow = max_packets_per_flow
        self._completed_flows: List[Dict[str, Any]] = []
    
    def extract_features(
        self,
        observation: NetworkObservation,
    ) -> Optional[Dict[str, Any]]:
        """
        Extract features from a single observation.
        
        For flow-based models, this may aggregate the observation
        and only return features when the flow is complete.
        
        Args:
            observation: Network observation
            
        Returns:
            Optional[Dict[str, Any]]: Extracted features or None
        """
        # Create flow key
        key = self._make_flow_key(observation)
        if not key:
            return None
        
        with self._lock:
            # Clean expired flows
            self._clean_expired_flows()
            
            # Get or create flow
            flow = self._get_or_create_flow(key)
            if not flow:
                return None
            
            # Add packet to flow
            is_complete = flow.add_packet(observation)
            
            # If flow is complete, extract features
            if is_complete:
                features = flow.get_features()
                # Add initial packet features
                features.update(self._extract_packet_features(observation))
                return features
            
            return None
    
    def extract_features_complete(
        self,
        observation: NetworkObservation,
    ) -> Optional[Dict[str, Any]]:
        """
        Force complete extraction for a single packet.
        
        Used for testing or when flow aggregation isn't needed.
        """
        return self._extract_packet_features(observation)
    
    def _make_flow_key(self, observation: NetworkObservation) -> Optional[FlowKey]:
        """Create flow key from observation."""
        if not observation.source_ip or not observation.destination_ip:
            return None
        
        return FlowKey(
            src_ip=observation.source_ip,
            dst_ip=observation.destination_ip,
            src_port=observation.source_port or 0,
            dst_port=observation.destination_port or 0,
            protocol=observation.protocol.value if observation.protocol else "OTHER",
        )
    
    def _get_or_create_flow(self, key: FlowKey) -> Optional[FlowStats]:
        """Get existing flow or create new one."""
        if key in self._flows:
            return self._flows[key]
        
        # Enforce max flows
        if len(self._flows) >= self._max_active_flows:
            logger.warning("Max active flows reached, removing oldest")
            self._remove_oldest_flow()
        
        flow = FlowStats(max_packets=self._max_packets_per_flow)
        self._flows[key] = flow
        return flow
    
    def _remove_oldest_flow(self):
        """Remove oldest flow (LRU)."""
        if self._flows:
            oldest_key = next(iter(self._flows))
            del self._flows[oldest_key]
    
    def _clean_expired_flows(self):
        """Remove expired flows."""
        expired_keys = [
            key for key, flow in self._flows.items()
            if flow.is_expired(self._flow_timeout_seconds)
        ]
        
        for key in expired_keys:
            del self._flows[key]
    
    def _extract_packet_features(self, observation: NetworkObservation) -> Dict[str, Any]:
        """Extract features from a single packet."""
        features = {}
        
        # Basic packet features
        features["packet_size"] = observation.raw_metadata.get("packet_size", 0)
        features["protocol"] = observation.protocol.value if observation.protocol else "OTHER"
        features["has_source_ip"] = 1.0 if observation.source_ip else 0.0
        features["has_destination_ip"] = 1.0 if observation.destination_ip else 0.0
        features["has_source_port"] = 1.0 if observation.source_port is not None else 0.0
        features["has_destination_port"] = 1.0 if observation.destination_port is not None else 0.0
        
        # Timestamp features
        features["timestamp_hour"] = observation.timestamp.hour
        features["timestamp_minute"] = observation.timestamp.minute
        
        return features
    
    def get_flow_count(self) -> int:
        """Get number of active flows."""
        return len(self._flows)
    
    def clear(self) -> None:
        """Clear all flows."""
        with self._lock:
            self._flows.clear()
