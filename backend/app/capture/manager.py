"""Capture lifecycle manager."""

from typing import Optional, Callable, Dict, Any
import threading
import time

from backend.app.capture.interfaces import PacketCaptureSource
from backend.app.capture.config import CaptureConfig
from backend.app.capture.normalizer import PacketNormalizerImpl
from backend.app.capture.filters import PacketFilter
from backend.app.capture.adapters.scapy_adapter import ScapyCaptureAdapter
from backend.app.detection.engine import DetectionEngine
from backend.app.detection.models import NetworkObservation
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class CaptureManager:
    """
    Manages packet capture lifecycle.
    
    Orchestrates capture, normalization, and detection integration.
    """
    
    def __init__(
        self,
        config: CaptureConfig,
        detection_engine: Optional[DetectionEngine] = None,
        normalizer: Optional[PacketNormalizerImpl] = None,
    ):
        """
        Initialize capture manager.
        
        Args:
            config: Capture configuration
            detection_engine: Detection engine for processing
            normalizer: Packet normalizer
        """
        self.config = config
        self.detection_engine = detection_engine
        self.normalizer = normalizer or PacketNormalizerImpl()
        self._capture_source: Optional[PacketCaptureSource] = None
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._stats = {
            "packets_processed": 0,
            "observations_created": 0,
            "detections_produced": 0,
            "errors": 0,
        }
    
    def start(self) -> None:
        """Start capture manager."""
        if self._running:
            logger.warning("Capture manager already running")
            return
        
        # Create capture source
        self._capture_source = ScapyCaptureAdapter(
            config=self.config,
            packet_callback=self._on_packet,
        )
        
        # Start capture in background thread
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        
        logger.info(
            "Capture manager started",
            interface=self.config.interface,
            filter=self.config.bpf_filter,
        )
    
    def stop(self) -> None:
        """Stop capture manager."""
        if not self._running:
            return
        
        self._running = False
        
        if self._capture_source:
            self._capture_source.stop()
        
        if self._thread:
            self._thread.join(timeout=5.0)
            self._thread = None
        
        logger.info("Capture manager stopped")
    
    def _run(self) -> None:
        """Main capture loop."""
        try:
            if self._capture_source:
                self._capture_source.start()
        except Exception as e:
            logger.error("Capture manager run error", error=str(e), exc_info=True)
            self._running = False
    
    def _on_packet(self, packet_data: Dict[str, Any]) -> None:
        """
        Handle captured packet.
        
        Normalizes and sends to detection engine.
        """
        if not self._running:
            return
        
        try:
            self._stats["packets_processed"] += 1
            
            # Normalize packet to observation
            observation = self.normalizer.normalize(packet_data)
            
            if not observation:
                logger.debug("Packet normalization failed, skipping")
                return
            
            self._stats["observations_created"] += 1
            
            # Log summary if enabled
            if self.config.log_packet_summary:
                logger.debug(
                    "Packet normalized",
                    src_ip=observation.source_ip,
                    dst_ip=observation.destination_ip,
                    proto=observation.protocol,
                )
            
            # Send to detection engine
            if self.detection_engine:
                results = self.detection_engine.process_observation(observation)
                self._stats["detections_produced"] += len(results)
                
                for result in results:
                    if result.detected:
                        logger.info(
                            "Detection from live packet",
                            detector=result.detector_name,
                            event_type=result.event_type.value,
                        )
        
        except Exception as e:
            self._stats["errors"] += 1
            logger.warning("Packet processing error", error=str(e))
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get capture statistics."""
        stats = {**self._stats}
        if self._capture_source:
            stats["capture"] = self._capture_source.get_statistics()
        return stats
    
    def get_status(self) -> Dict[str, Any]:
        """Get manager status."""
        return {
            "is_running": self._running,
            "statistics": self.get_statistics(),
            "config": self.config.to_dict(),
        }
