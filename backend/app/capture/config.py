"""Packet capture configuration."""

from dataclasses import dataclass, field
from typing import Optional, List


@dataclass
class CaptureConfig:
    """Configuration for packet capture."""
    
    # Interface configuration
    interface: str = ""
    promiscuous: bool = True
    monitor_mode: bool = False
    
    # Capture limits
    snapshot_length: int = 65536
    buffer_size: int = 1024 * 1024  # 1MB
    
    # Filtering
    bpf_filter: Optional[str] = None
    
    # Processing limits
    max_packets_per_batch: int = 100
    max_queue_size: int = 1000
    timeout_seconds: float = 1.0
    
    # Security
    max_packet_metadata_size: int = 1024 * 1024  # 1MB
    allow_loopback: bool = False
    
    # Logging
    log_packet_summary: bool = True
    log_packet_payload: bool = False  # SECURITY: Keep False for production
    
    @classmethod
    def from_env(cls) -> "CaptureConfig":
        """Create config from environment variables."""
        import os
        
        return cls(
            interface=os.getenv("CAPTURE_INTERFACE", ""),
            promiscuous=os.getenv("CAPTURE_PROMISCUOUS", "true").lower() == "true",
            monitor_mode=os.getenv("CAPTURE_MONITOR_MODE", "false").lower() == "true",
            snapshot_length=int(os.getenv("CAPTURE_SNAPLEN", "65536")),
            bpf_filter=os.getenv("CAPTURE_FILTER"),
            max_packets_per_batch=int(os.getenv("CAPTURE_BATCH_SIZE", "100")),
            max_queue_size=int(os.getenv("CAPTURE_QUEUE_SIZE", "1000")),
            timeout_seconds=float(os.getenv("CAPTURE_TIMEOUT", "1.0")),
            allow_loopback=os.getenv("CAPTURE_ALLOW_LOOPBACK", "false").lower() == "true",
            log_packet_summary=os.getenv("CAPTURE_LOG_SUMMARY", "true").lower() == "true",
        )
    
    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "interface": self.interface,
            "promiscuous": self.promiscuous,
            "monitor_mode": self.monitor_mode,
            "snapshot_length": self.snapshot_length,
            "bpf_filter": self.bpf_filter,
            "max_packets_per_batch": self.max_packets_per_batch,
            "max_queue_size": self.max_queue_size,
            "timeout_seconds": self.timeout_seconds,
            "allow_loopback": self.allow_loopback,
        }
