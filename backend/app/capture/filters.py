"""Packet filtering utilities."""

from typing import Optional, List, Dict, Any
from datetime import datetime, timezone


class PacketFilter:
    """
    Safe packet filtering.
    
    Provides controlled filtering without arbitrary BPF execution.
    """
    
    def __init__(
        self,
        allow_ips: Optional[List[str]] = None,
        deny_ips: Optional[List[str]] = None,
        allow_ports: Optional[List[int]] = None,
        deny_ports: Optional[List[int]] = None,
        allow_protocols: Optional[List[str]] = None,
        max_packet_size: Optional[int] = None,
    ):
        """
        Initialize packet filter.
        
        Args:
            allow_ips: Allowed IP addresses
            deny_ips: Denied IP addresses
            allow_ports: Allowed ports
            deny_ports: Denied ports
            allow_protocols: Allowed protocols
            max_packet_size: Maximum packet size
        """
        self.allow_ips = allow_ips or []
        self.deny_ips = deny_ips or []
        self.allow_ports = allow_ports or []
        self.deny_ports = deny_ports or []
        self.allow_protocols = allow_protocols or []
        self.max_packet_size = max_packet_size
    
    def should_process(self, packet_data: Dict[str, Any]) -> bool:
        """
        Determine if packet should be processed.
        
        Returns True if packet passes all filters.
        """
        # IP filtering
        src_ip = packet_data.get("src_ip")
        dst_ip = packet_data.get("dst_ip")
        
        if src_ip and self.allow_ips:
            if src_ip not in self.allow_ips and dst_ip not in self.allow_ips:
                return False
        
        if src_ip and self.deny_ips:
            if src_ip in self.deny_ips or dst_ip in self.deny_ips:
                return False
        
        # Port filtering
        sport = packet_data.get("sport")
        dport = packet_data.get("dport")
        
        if sport is not None and self.allow_ports:
            if sport not in self.allow_ports and dport not in self.allow_ports:
                return False
        
        if sport is not None and self.deny_ports:
            if sport in self.deny_ports or dport in self.deny_ports:
                return False
        
        # Protocol filtering
        protocol = packet_data.get("protocol")
        if protocol and self.allow_protocols:
            if str(protocol) not in self.allow_protocols:
                return False
        
        # Size filtering
        if self.max_packet_size:
            size = packet_data.get("packet_size", 0)
            if size > self.max_packet_size:
                return False
        
        return True


class BPFFilter:
    """
    BPF filter expression builder.
    
    Provides safe construction of BPF filters without arbitrary input.
    """
    
    @staticmethod
    def from_config(
        protocol: Optional[str] = None,
        source_ip: Optional[str] = None,
        destination_ip: Optional[str] = None,
        source_port: Optional[int] = None,
        destination_port: Optional[int] = None,
        host: Optional[str] = None,
    ) -> Optional[str]:
        """
        Build BPF filter from parameters.
        
        Args:
            protocol: Protocol name (tcp, udp, icmp)
            source_ip: Source IP
            destination_ip: Destination IP
            source_port: Source port
            destination_port: Destination port
            host: Host IP (any direction)
        
        Returns:
            Optional[str]: BPF filter expression
        """
        parts = []
        
        if protocol:
            parts.append(protocol.lower())
        
        if host:
            parts.append(f"host {host}")
        
        if source_ip:
            parts.append(f"src host {source_ip}")
        
        if destination_ip:
            parts.append(f"dst host {destination_ip}")
        
        if source_port:
            parts.append(f"src port {source_port}")
        
        if destination_port:
            parts.append(f"dst port {destination_port}")
        
        return " and ".join(parts) if parts else None
    
    @staticmethod
    def validate(filter_expr: str) -> bool:
        """
        Validate BPF filter expression.
        
        Basic validation to prevent injection.
        """
        # Simple validation - reject dangerous characters
        dangerous_chars = [";", "&", "|", "<", ">", "(", ")", "{", "}", "[", "]"]
        for char in dangerous_chars:
            if char in filter_expr:
                return False
        
        # Whitelist of allowed keywords (simplified)
        allowed_keywords = [
            "host", "net", "port", "src", "dst", "tcp", "udp", "icmp",
            "and", "or", "not", "ether", "ip", "ip6", "vlan", "mpls",
            "arp", "rarp", "decnet", "lat", "sca", "moprc", "mopdl",
            "greater", "less", "inbound", "outbound", "vlan", "mpls",
        ]
        # Simple check - split by spaces and check tokens
        tokens = filter_expr.split()
        for token in tokens:
            token_lower = token.lower()
            # Skip numbers and simple expressions
            if token_lower.replace(".", "").replace(":", "").replace("-", "").isdigit():
                continue
            if token_lower not in allowed_keywords and not token_lower.startswith("port"):
                return False
        
        return True
