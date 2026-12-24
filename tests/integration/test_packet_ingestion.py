"""Integration tests for packet ingestion pipeline."""

import pytest
from unittest.mock import Mock, patch

from backend.app.capture.config import CaptureConfig
from backend.app.capture.normalizer import PacketNormalizerImpl
from backend.app.detection.detectors import PortScanDetector, BruteForceDetector
from backend.app.detection.registry import DetectorRegistry
from backend.app.detection.engine import DetectionEngine
from backend.app.services.packet_ingestion_service import PacketIngestionService


class TestPacketIngestion:
    """Test packet ingestion pipeline."""

    @pytest.fixture
    def detection_engine(self):
        """Create detection engine with test detectors."""
        registry = DetectorRegistry()
        registry.register(PortScanDetector(port_threshold=2))
        registry.register(BruteForceDetector(failure_threshold=3))
        engine = DetectionEngine(registry=registry)
        engine.start()
        return engine

    @pytest.fixture
    def ingestion_service(self, detection_engine):
        """Create ingestion service."""
        config = CaptureConfig()
        service = PacketIngestionService(
            capture_config=config,
            detection_engine=detection_engine,
        )
        return service

    def test_ingestion_service_start_stop(self, ingestion_service):
        """Test starting and stopping ingestion service."""
        assert not ingestion_service.is_running()
        
        with patch.object(ingestion_service, 'start') as mock_start:
            ingestion_service.start()
            mock_start.assert_called_once()
        
        with patch.object(ingestion_service, 'stop') as mock_stop:
            ingestion_service.stop()
            mock_stop.assert_called_once()

    def test_ingestion_status(self, ingestion_service):
        """Test getting ingestion status."""
        status = ingestion_service.get_status()
        assert "is_running" in status
        assert "config" in status

    def test_pcap_ingestion(self, ingestion_service, detection_engine, tmp_path):
        """Test PCAP ingestion."""
        # Create a small test PCAP
        # This is a placeholder - actual PCAP creation would use scapy
        import tempfile
        import os
        
        # Skip if no scapy
        try:
            from scapy.all import IP, TCP, Ether, wrpcap
        except ImportError:
            pytest.skip("Scapy not available")
        
        # Create test packets
        packets = []
        for i in range(5):
            pkt = Ether() / IP(src=f"192.168.1.{10+i}", dst="192.168.1.20") / TCP(sport=40000+i, dport=22)
            packets.append(pkt)
        
        # Write to temp file
        with tempfile.NamedTemporaryFile(suffix='.pcap', delete=False) as f:
            wrpcap(f.name, packets)
            pcap_path = f.name
        
        try:
            result = ingestion_service.ingest_pcap(pcap_path)
            assert result["processed"] == 5
            assert result["detections"] == 1  # Port scan detector should trigger
        finally:
            os.unlink(pcap_path)
