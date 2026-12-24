"""Tests for packet normalizer."""

import pytest
from datetime import datetime, timezone

from backend.app.capture.normalizer import PacketNormalizerImpl
from backend.app.detection.models import Protocol


class TestPacketNormalizer:
    """Test packet to observation normalization."""

    def setup_method(self):
        self.normalizer = PacketNormalizerImpl()

    def test_normalize_valid_tcp_packet(self):
        """Test normalizing a valid TCP packet."""
        packet_data = {
            "src_ip": "192.168.1.10",
            "dst_ip": "192.168.1.20",
            "sport": 43210,
            "dport": 80,
            "protocol": "TCP",
            "packet_size": 64,
        }

        obs = self.normalizer.normalize(packet_data)
        assert obs is not None
        assert obs.source_ip == "192.168.1.10"
        assert obs.destination_ip == "192.168.1.20"
        assert obs.source_port == 43210
        assert obs.destination_port == 80
        assert obs.protocol == Protocol.TCP

    def test_normalize_valid_udp_packet(self):
        """Test normalizing a valid UDP packet."""
        packet_data = {
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "sport": 53,
            "dport": 12345,
            "protocol": "UDP",
        }

        obs = self.normalizer.normalize(packet_data)
        assert obs is not None
        assert obs.source_ip == "10.0.0.1"
        assert obs.destination_ip == "10.0.0.2"
        assert obs.source_port == 53
        assert obs.destination_port == 12345
        assert obs.protocol == Protocol.UDP

    def test_normalize_invalid_ip(self):
        """Test normalizing a packet with invalid IP."""
        packet_data = {
            "src_ip": "256.256.256.256",
            "dst_ip": "192.168.1.1",
        }

        obs = self.normalizer.normalize(packet_data)
        assert obs is None

    def test_normalize_invalid_port(self):
        """Test normalizing a packet with invalid port."""
        packet_data = {
            "src_ip": "192.168.1.1",
            "dst_ip": "192.168.1.2",
            "sport": 99999,
            "dport": 80,
        }

        obs = self.normalizer.normalize(packet_data)
        assert obs is not None
        assert obs.source_port is None  # Invalid port should be filtered

    def test_normalize_with_timestamp(self):
        """Test normalizing packet with timestamp."""
        now = datetime.now(timezone.utc)
        packet_data = {
            "src_ip": "192.168.1.1",
            "dst_ip": "192.168.1.2",
            "time": now,
        }

        obs = self.normalizer.normalize(packet_data)
        assert obs is not None
        assert obs.timestamp == now

    def test_normalize_with_scapy_packet(self):
        """Test normalizing a Scapy packet dict."""
        packet_data = {
            "packet": {
                "src": "192.168.1.10",
                "dst": "192.168.1.20",
                "sport": 43210,
                "dport": 443,
            },
            "time": datetime.now(timezone.utc),
        }

        obs = self.normalizer.normalize(packet_data)
        assert obs is not None

    def test_normalize_incomplete_packet(self):
        """Test normalizing incomplete packet data."""
        packet_data = {"src_ip": "192.168.1.1"}

        obs = self.normalizer.normalize(packet_data)
        assert obs is not None
        assert obs.source_ip == "192.168.1.1"
        assert obs.destination_ip is None

    def test_normalize_bounded_metadata(self):
        """Test metadata size bounding."""
        large_metadata = {"data": "x" * (1024 * 1024 + 100)}
        packet_data = {
            "src_ip": "192.168.1.1",
            "dst_ip": "192.168.1.2",
            "protocol": "TCP",
            "large_field": large_metadata,
        }

        obs = self.normalizer.normalize(packet_data)
        assert obs is not None
        # Metadata should be bounded
        assert "large_field" not in obs.raw_metadata
