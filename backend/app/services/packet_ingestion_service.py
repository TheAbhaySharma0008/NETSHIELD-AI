"""Packet ingestion orchestration service."""

from typing import Optional, List, Dict, Any
from datetime import datetime, timezone

from backend.app.capture.config import CaptureConfig
from backend.app.capture.manager import CaptureManager
from backend.app.detection.engine import DetectionEngine
from backend.app.services.event_service import EventService
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class PacketIngestionService:
    """
    Orchestrates packet ingestion pipeline.
    
    Manages the end-to-end flow from packet capture to detection.
    """
    
    def __init__(
        self,
        capture_config: Optional[CaptureConfig] = None,
        detection_engine: Optional[DetectionEngine] = None,
        event_service: Optional[EventService] = None,
    ):
        """
        Initialize ingestion service.
        
        Args:
            capture_config: Capture configuration
            detection_engine: Detection engine
            event_service: Event service for persistence
        """
        self.capture_config = capture_config or CaptureConfig.from_env()
        self.detection_engine = detection_engine
        self.event_service = event_service
        self.capture_manager: Optional[CaptureManager] = None
        self._is_running = False
    
    def start(self) -> None:
        """Start packet ingestion."""
        if self._is_running:
            logger.warning("Ingestion already running")
            return
        
        # Create capture manager
        self.capture_manager = CaptureManager(
            config=self.capture_config,
            detection_engine=self.detection_engine,
        )
        
        # Start capture
        self.capture_manager.start()
        self._is_running = True
        
        logger.info("Packet ingestion started")
    
    def stop(self) -> None:
        """Stop packet ingestion."""
        if not self._is_running:
            return
        
        if self.capture_manager:
            self.capture_manager.stop()
        
        self._is_running = False
        logger.info("Packet ingestion stopped")
    
    def is_running(self) -> bool:
        """Check if ingestion is running."""
        return self._is_running
    
    def get_status(self) -> Dict[str, Any]:
        """Get ingestion status."""
        status = {
            "is_running": self._is_running,
            "config": self.capture_config.to_dict(),
        }
        
        if self.capture_manager:
            status["statistics"] = self.capture_manager.get_statistics()
        
        return status
    
    def ingest_pcap(self, pcap_path: str) -> Dict[str, Any]:
        """
        Ingest a PCAP file for offline processing.
        
        Args:
            pcap_path: Path to PCAP file
            
        Returns:
            Dict[str, Any]: Processing statistics
        """
        from scapy.all import rdpcap
        
        logger.info("Ingesting PCAP file", path=pcap_path)
        
        try:
            # Read packets
            packets = rdpcap(pcap_path)
            
            processed = 0
            detections = 0
            
            for packet in packets:
                # Convert to dict
                packet_data = {
                    "time": packet.time if hasattr(packet, "time") else time.time(),
                    "packet": packet,
                }
                
                # Normalize
                if self.capture_manager and self.capture_manager.normalizer:
                    observation = self.capture_manager.normalizer.normalize(packet_data)
                    
                    if observation and self.detection_engine:
                        results = self.detection_engine.process_observation(observation)
                        detections += len(results)
                        processed += 1
            
            logger.info(
                "PCAP ingestion complete",
                processed=processed,
                detections=detections,
            )
            
            return {
                "processed": processed,
                "detections": detections,
                "path": pcap_path,
            }
            
        except Exception as e:
            logger.error("PCAP ingestion failed", error=str(e), exc_info=True)
            raise
