"""Packet to NetworkObservation normalization."""

from typing import Optional, Dict, Any
from datetime import datetime, timezone
import logging

from backend.app.capture.interfaces import PacketNormalizer
from backend.app.detection.models import NetworkObservation, Protocol
from backend.app.core.security import validate_ip, validate_port

logger = logging.getLogger(__name__)


class PacketNormalizerImpl(PacketNormalizer):
    """
    Normalizes raw packet data to NetworkObservation.
    
    Extracts IP addresses, ports, protocol, and metadata from
    various packet representation formats.
    """
    
    def __init__(self, max_metadata_size: int = 1024 * 1024):
        """
        Initialize normalizer.
        
        Args:
            max_metadata_size: Maximum size of metadata dict
        """
        self.max_metadata_size = max_metadata_size
    
    def normalize(self, packet_data: Dict[str, Any]) -> Optional[NetworkObservation]:
        """
        Normalize a packet to NetworkObservation.
        
        Supports:
        - Scapy packet objects (dict with keys)
        - Raw packet data with fields
        - Dictionary representations
        
        Args:
            packet_data: Raw packet data
            
        Returns:
            Optional[NetworkObservation]: Normalized observation or None
        """
        try:
            # Extract timestamp
            timestamp = self._extract_timestamp(packet_data)
            
            # Extract IP addresses
            src_ip = self._extract_source_ip(packet_data)
            dst_ip = self._extract_destination_ip(packet_data)
            
            # Validate IPs
            if src_ip and not validate_ip(src_ip):
                logger.debug("Invalid source IP, skipping packet")
                return None
            if dst_ip and not validate_ip(dst_ip):
                logger.debug("Invalid destination IP, skipping packet")
                return None
            
            # Extract ports
            src_port = self._extract_source_port(packet_data)
            dst_port = self._extract_destination_port(packet_data)
            
            # Validate ports
            if src_port is not None and not validate_port(src_port):
                src_port = None
            if dst_port is not None and not validate_port(dst_port):
                dst_port = None
            
            # Extract protocol
            protocol = self._extract_protocol(packet_data)
            
            # Extract metadata (bounded)
            raw_metadata = self._extract_metadata(packet_data)
            
            # Create observation
            observation = NetworkObservation(
                timestamp=timestamp,
                source_ip=src_ip,
                destination_ip=dst_ip,
                source_port=src_port,
                destination_port=dst_port,
                protocol=protocol,
                raw_metadata=raw_metadata,
            )
            
            return observation
            
        except Exception as e:
            logger.debug("Failed to normalize packet", error=str(e))
            return None
    
    def _extract_timestamp(self, data: Dict[str, Any]) -> datetime:
        """Extract timestamp from packet data."""
        # Try common timestamp fields
        for key in ["time", "timestamp", "packet_time"]:
            if key in data:
                value = data[key]
                if isinstance(value, datetime):
                    if value.tzinfo is None:
                        return value.replace(tzinfo=timezone.utc)
                    return value
                if isinstance(value, (int, float)):
                    return datetime.fromtimestamp(value, tz=timezone.utc)
        
        return datetime.now(timezone.utc)
    
    def _extract_source_ip(self, data: Dict[str, Any]) -> Optional[str]:
        """Extract source IP from packet data."""
        # Try common field names
        for key in ["src_ip", "source_ip", "ip_src", "src", "saddr"]:
            if key in data:
                return str(data[key])
        
        # Scapy-specific
        if hasattr(data.get("packet"), "src"):
            return str(data["packet"].src)
        
        return None
    
    def _extract_destination_ip(self, data: Dict[str, Any]) -> Optional[str]:
        """Extract destination IP from packet data."""
        # Try common field names
        for key in ["dst_ip", "destination_ip", "ip_dst", "dst", "daddr"]:
            if key in data:
                return str(data[key])
        
        # Scapy-specific
        if hasattr(data.get("packet"), "dst"):
            return str(data["packet"].dst)
        
        return None
    
    def _extract_source_port(self, data: Dict[str, Any]) -> Optional[int]:
        """Extract source port from packet data."""
        # Try common field names
        for key in ["src_port", "sport", "source_port"]:
            if key in data:
                try:
                    return int(data[key])
                except (ValueError, TypeError):
                    pass
        
        # Scapy-specific
        if hasattr(data.get("packet"), "sport"):
            return int(data["packet"].sport)
        
        return None
    
    def _extract_destination_port(self, data: Dict[str, Any]) -> Optional[int]:
        """Extract destination port from packet data."""
        # Try common field names
        for key in ["dst_port", "dport", "destination_port"]:
            if key in data:
                try:
                    return int(data[key])
                except (ValueError, TypeError):
                    pass
        
        # Scapy-specific
        if hasattr(data.get("packet"), "dport"):
            return int(data["packet"].dport)
        
        return None
    
    def _extract_protocol(self, data: Dict[str, Any]) -> Optional[Protocol]:
        """Extract protocol from packet data."""
        protocol_name = None
        
        # Try common field names
        for key in ["protocol", "proto", "protocol_name"]:
            if key in data:
                protocol_name = str(data[key])
                break
        
        # Scapy-specific
        if hasattr(data.get("packet"), "proto"):
            protocol_num = data["packet"].proto
            # Map common protocols
            if protocol_num == 6:
                protocol_name = "TCP"
            elif protocol_num == 17:
                protocol_name = "UDP"
            elif protocol_num == 1:
                protocol_name = "ICMP"
            elif protocol_num == 8:
                protocol_name = "HTTP"
            elif protocol_num == 443:
                protocol_name = "HTTPS"
            elif protocol_num == 53:
                protocol_name = "DNS"
        
        # Live capture gives the IP protocol number ("6"); map numbers to names
        if protocol_name in {"6", "17", "1"}:
            protocol_name = {"6": "TCP", "17": "UDP", "1": "ICMP"}[protocol_name]

        # Try to map to Protocol enum
        if protocol_name:
            protocol_name = protocol_name.upper()
            try:
                return Protocol(protocol_name)
            except ValueError:
                pass
        
        return None
    
    def _extract_metadata(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Extract bounded metadata from packet data."""
        metadata = {}
        
        # Extract standard fields
        for key in ["packet_size", "packet_length", "ttl", "tos", "flags"]:
            if key in data:
                try:
                    metadata[key] = data[key]
                except Exception:
                    pass
        
        # Limit metadata size
        import json
        metadata_str = json.dumps(metadata, default=str)
        if len(metadata_str) > self.max_metadata_size:
            metadata = {"size_truncated": True}
        
        return metadata
