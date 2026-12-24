"""Network observation models for detection."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional, Dict, Any
from enum import Enum

from backend.app.core.security import validate_ip, validate_port


class Protocol(str, Enum):
    """Network protocol enum for observations."""
    
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    HTTP = "HTTP"
    HTTPS = "HTTPS"
    DNS = "DNS"
    SSH = "SSH"
    FTP = "FTP"
    SMTP = "SMTP"
    OTHER = "OTHER"


@dataclass
class NetworkObservation:
    """
    Normalized network observation for detection.
    
    This is the input model for all detectors. All fields are validated
    to prevent injection attacks and malformed data.
    """
    
    # Core fields
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    # Network context
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[Protocol] = None
    
    # Authentication context (for brute force detection)
    authentication_failed: bool = False
    username: Optional[str] = None
    service: Optional[str] = None
    
    # Packet/connection metadata
    packet_count: Optional[int] = None
    packet_size: Optional[int] = None
    bytes_transferred: Optional[int] = None
    connection_established: bool = False
    
    # Additional metadata (bounded)
    raw_metadata: Dict[str, Any] = field(default_factory=dict)
    
    def __post_init__(self):
        """Validate observation fields."""
        # Timestamp validation
        if self.timestamp and self.timestamp.tzinfo is None:
            self.timestamp = self.timestamp.replace(tzinfo=timezone.utc)
        
        # IP validation
        if self.source_ip and not validate_ip(self.source_ip):
            raise ValueError(f"Invalid source IP: {self.source_ip}")
        if self.destination_ip and not validate_ip(self.destination_ip):
            raise ValueError(f"Invalid destination IP: {self.destination_ip}")
        
        # Port validation
        if self.source_port is not None and not validate_port(self.source_port):
            raise ValueError(f"Invalid source port: {self.source_port}")
        if self.destination_port is not None and not validate_port(self.destination_port):
            raise ValueError(f"Invalid destination port: {self.destination_port}")
        
        # Metadata bounds
        if self.packet_count is not None and self.packet_count < 0:
            raise ValueError(f"Invalid packet count: {self.packet_count}")
        if self.bytes_transferred is not None and self.bytes_transferred < 0:
            raise ValueError(f"Invalid bytes transferred: {self.bytes_transferred}")
        
        # Username bounds
        if self.username and len(self.username) > 255:
            raise ValueError(f"Username too long: {len(self.username)}")
        if self.service and len(self.service) > 255:
            raise ValueError(f"Service too long: {len(self.service)}")
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "timestamp": self.timestamp.isoformat(),
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "protocol": self.protocol.value if self.protocol else None,
            "authentication_failed": self.authentication_failed,
            "username": self.username,
            "service": self.service,
            "packet_count": self.packet_count,
            "bytes_transferred": self.bytes_transferred,
            "connection_established": self.connection_established,
            "raw_metadata": self.raw_metadata,
        }
