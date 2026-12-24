"""Tests for capture configuration."""

import os
from unittest.mock import patch

from backend.app.capture.config import CaptureConfig


class TestCaptureConfig:
    """Test capture configuration."""

    def test_default_config(self):
        """Test default configuration."""
        config = CaptureConfig()
        assert config.interface == ""
        assert config.promiscuous is True
        assert config.snapshot_length == 65536
        assert config.max_packets_per_batch == 100
        assert config.max_queue_size == 1000

    def test_from_env(self):
        """Test loading config from environment."""
        with patch.dict(os.environ, {
            "CAPTURE_INTERFACE": "eth0",
            "CAPTURE_PROMISCUOUS": "false",
            "CAPTURE_SNAPLEN": "1500",
            "CAPTURE_FILTER": "tcp port 80",
            "CAPTURE_BATCH_SIZE": "50",
            "CAPTURE_QUEUE_SIZE": "500",
            "CAPTURE_TIMEOUT": "2.0",
        }):
            config = CaptureConfig.from_env()
            assert config.interface == "eth0"
            assert config.promiscuous is False
            assert config.snapshot_length == 1500
            assert config.bpf_filter == "tcp port 80"
            assert config.max_packets_per_batch == 50
            assert config.max_queue_size == 500
            assert config.timeout_seconds == 2.0

    def test_to_dict(self):
        """Test config to dictionary conversion."""
        config = CaptureConfig(
            interface="eth0",
            promiscuous=True,
            bpf_filter="tcp",
        )
        d = config.to_dict()
        assert d["interface"] == "eth0"
        assert d["promiscuous"] is True
        assert d["bpf_filter"] == "tcp"
