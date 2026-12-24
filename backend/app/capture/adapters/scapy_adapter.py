"""Scapy-based packet capture adapter."""

from typing import Optional, Dict, Any, Callable
import threading
import time
from queue import Queue, Empty

from backend.app.capture.interfaces import PacketCaptureSource
from backend.app.capture.exceptions import (
    CapturePermissionError,
    CaptureInterfaceError,
    CaptureShutdownError,
)
from backend.app.capture.config import CaptureConfig
from backend.app.core.logging import get_logger

logger = get_logger(__name__)

try:
    from scapy.all import (
        sniff, conf, get_if_list, get_if_hwaddr,
        Ether, IP, TCP, UDP, ICMP, Raw
    )
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    logger.warning("Scapy not available - install with: pip install scapy")


class ScapyCaptureAdapter(PacketCaptureSource):
    """
    Scapy-based packet capture implementation.
    
    Provides live packet capture using Scapy's sniff() function.
    """
    
    def __init__(
        self,
        config: CaptureConfig,
        packet_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        """
        Initialize Scapy capture adapter.
        
        Args:
            config: Capture configuration
            packet_callback: Callback for captured packets
            
        Raises:
            CapturePermissionError: If Scapy not available
        """
        if not SCAPY_AVAILABLE:
            raise CapturePermissionError(
                "Scapy not available. Install with: pip install scapy"
            )
        
        self.config = config
        self._callback = packet_callback
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._packet_queue: Queue = Queue(maxsize=config.max_queue_size)
        self._stats = {
            "packets_captured": 0,
            "packets_dropped": 0,
            "errors": 0,
            "start_time": None,
            "stop_time": None,
        }
        
        # Validate interface
        self._validate_interface()
    
    def _validate_interface(self) -> None:
        """Validate capture interface exists."""
        if not self.config.interface:
            # Try to detect default interface
            interfaces = get_if_list()
            if interfaces:
                self.config.interface = interfaces[0]
                logger.info(f"Auto-selected interface: {self.config.interface}")
            else:
                raise CaptureInterfaceError("No network interfaces found")
        
        interfaces = get_if_list()
        name = self.config.interface
        # On Windows, Scapy lists adapters as "{GUID}" while their Npcap name
        # is "\Device\NPF_{GUID}"; accept either form.
        known = set(interfaces)
        try:
            from scapy.all import conf
            for iface in conf.ifaces.values():
                for attr in ("network_name", "name", "description", "guid"):
                    value = getattr(iface, attr, None)
                    if value:
                        known.add(str(value))
        except Exception:
            pass
        if name not in known and not any(name.endswith(i) for i in interfaces if i.startswith("{")):
            raise CaptureInterfaceError(
                f"Interface '{self.config.interface}' not found. "
                f"Available: {interfaces}"
            )
    
    def start(self) -> None:
        """Start capturing packets."""
        if self._running:
            logger.warning("Capture already running")
            return
        
        try:
            self._running = True
            self._stats["start_time"] = time.time()
            
            # Start capture thread
            self._thread = threading.Thread(target=self._capture_loop, daemon=True)
            self._thread.start()
            
            logger.info(
                "Packet capture started",
                interface=self.config.interface,
                filter=self.config.bpf_filter,
            )
        except Exception as e:
            self._running = False
            raise CapturePermissionError(f"Failed to start capture: {e}")
    
    def stop(self) -> None:
        """Stop capturing packets."""
        if not self._running:
            return
        
        self._running = False
        self._stats["stop_time"] = time.time()
        
        if self._thread:
            self._thread.join(timeout=5.0)
            self._thread = None
        
        logger.info(
            "Packet capture stopped",
            interface=self.config.interface,
            packets_captured=self._stats["packets_captured"],
        )
    
    def is_running(self) -> bool:
        """Check if capture is running."""
        return self._running
    
    def set_filter(self, filter_expr: Optional[str]) -> None:
        """
        Set BPF filter expression.
        
        Note: Scapy doesn't support dynamic filter changes during sniff.
        This will apply on next capture start.
        """
        self.config.bpf_filter = filter_expr
        logger.info("Filter updated", filter=filter_expr)
    
    def get_interface(self) -> str:
        """Get capture interface name."""
        return self.config.interface
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get capture statistics."""
        return {
            **self._stats,
            "interface": self.config.interface,
            "promiscuous": self.config.promiscuous,
            "filter": self.config.bpf_filter,
            "packets_in_queue": self._packet_queue.qsize(),
        }
    
    def _capture_loop(self) -> None:
        """Main capture loop."""
        try:
            # Scapy sniff
            kwargs = dict(
                iface=self.config.interface,
                prn=self._packet_handler,
                store=False,
                count=0,  # Unlimited
                promisc=self.config.promiscuous,
                # Lets stop() end the capture at the next packet
                stop_filter=lambda _pkt: not self._running,
            )
            if self.config.bpf_filter:
                kwargs["filter"] = self.config.bpf_filter
            if self.config.monitor_mode:
                kwargs["monitor"] = True
            # snaplen is not accepted by every Scapy socket type (it fails on
            # Linux L2 sockets), so it is not passed; full packets are captured.
            sniff(**kwargs)
        except Exception as e:
            if self._running:
                logger.error("Capture loop error", error=str(e), exc_info=True)
                self._stats["errors"] += 1
        finally:
            self._running = False
    
    def _packet_handler(self, packet) -> None:
        """
        Handle captured packet.
        
        Converts Scapy packet to dict and passes to callback.
        """
        if not self._running:
            return
        
        try:
            # Convert packet to dict
            packet_data = self._packet_to_dict(packet)
            
            # Add to queue
            try:
                self._packet_queue.put(packet_data, timeout=0.5)
                self._stats["packets_captured"] += 1
            except Exception:
                self._stats["packets_dropped"] += 1

            # Hand packets to the callback straight away. (Before, the queue was
            # only emptied once it was full, so the first 1,000 packets never
            # reached detection.)
            if self._callback:
                try:
                    self._process_queue()
                except Exception:
                    pass
        
        except Exception as e:
            self._stats["errors"] += 1
            logger.debug("Packet handler error", error=str(e))
    
    def _packet_to_dict(self, packet) -> Dict[str, Any]:
        """
        Convert Scapy packet to dictionary.
        
        Extracts relevant fields for normalization.
        """
        packet_dict = {
            "time": packet.time if hasattr(packet, "time") else time.time(),
        }
        
        # IP layer
        if IP in packet:
            ip_layer = packet[IP]
            packet_dict["src_ip"] = ip_layer.src
            packet_dict["dst_ip"] = ip_layer.dst
            packet_dict["protocol"] = ip_layer.proto
            packet_dict["ttl"] = ip_layer.ttl
        
        # TCP layer
        if TCP in packet:
            tcp_layer = packet[TCP]
            packet_dict["sport"] = tcp_layer.sport
            packet_dict["dport"] = tcp_layer.dport
            packet_dict["flags"] = tcp_layer.flags
        
        # UDP layer
        if UDP in packet:
            udp_layer = packet[UDP]
            packet_dict["sport"] = udp_layer.sport
            packet_dict["dport"] = udp_layer.dport
        
        # Metadata
        packet_dict["packet_size"] = len(packet)
        packet_dict["has_payload"] = Raw in packet
        
        return packet_dict
    
    def _process_queue(self) -> None:
        """Process packets from queue."""
        while not self._packet_queue.empty():
            try:
                packet_data = self._packet_queue.get_nowait()
                if self._callback:
                    self._callback(packet_data)
            except Empty:
                break
            except Exception as e:
                logger.debug("Queue processing error", error=str(e))
    
    def __del__(self):
        """Cleanup on deletion."""
        if getattr(self, "_running", False):
            self.stop()
