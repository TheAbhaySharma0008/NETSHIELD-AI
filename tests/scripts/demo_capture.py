#!/usr/bin/env python3
"""
Live packet capture demo for NetShield AI.

This script demonstrates the complete packet ingestion pipeline:
1. Start capture on a network interface
2. Normalize packets to observations
3. Run detectors (port scan, brute force)
4. Generate SecurityEvents
5. Display results
"""

import sys
import os
import time
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from backend.app.capture import CaptureConfig, CaptureManager
from backend.app.capture.normalizer import PacketNormalizerImpl
from backend.app.detection import DetectionEngine, DetectorRegistry
from backend.app.detection.detectors import PortScanDetector, BruteForceDetector
from backend.app.core.logging import configure_logging, get_logger
from backend.app.config import get_settings


def main():
    """Run live capture demo."""
    print("=" * 60)
    print("NETSHIELD AI - Live Packet Capture Demo")
    print("=" * 60)
    
    # Configure logging
    settings = get_settings()
    configure_logging(settings)
    logger = get_logger(__name__)
    
    # Create registry and register detectors
    print("\n[1] Initializing detectors...")
    registry = DetectorRegistry()
    
    port_scan = PortScanDetector(
        time_window_seconds=30,
        port_threshold=2,  # Low threshold for demo
    )
    brute_force = BruteForceDetector(
        time_window_seconds=30,
        failed_attempt_threshold=3,
    )
    
    registry.register(port_scan)
    registry.register(brute_force)
    
    print(f"  - Registered: {port_scan.name} v{port_scan.version}")
    print(f"  - Registered: {brute_force.name} v{brute_force.version}")
    
    # Create detection engine
    print("\n[2] Starting detection engine...")
    engine = DetectionEngine(registry=registry)
    engine.start()
    print("  - Detection engine running")
    
    # Create capture config
    print("\n[3] Configuring packet capture...")
    config = CaptureConfig(
        interface="",  # Auto-select
        promiscuous=False,
        bpf_filter="",  # No filter - capture all
        max_queue_size=100,
    )
    print(f"  - Interface: Auto-select")
    print(f"  - Promiscuous: {config.promiscuous}")
    
    # Create capture manager
    print("\n[4] Starting packet capture...")
    normalizer = PacketNormalizerImpl()
    manager = CaptureManager(
        config=config,
        detection_engine=engine,
        normalizer=normalizer,
    )
    
    # Start capture
    manager.start()
    print("  - Capture running. Press Ctrl+C to stop.")
    
    print("\n" + "=" * 60)
    print("MONITORING LIVE TRAFFIC")
    print("=" * 60)
    
    try:
        # Run for specified time or until Ctrl+C
        duration = 30  # seconds
        start_time = time.time()
        
        while time.time() - start_time < duration:
            # Display statistics periodically
            stats = manager.get_statistics()
            print(f"\rPackets: {stats['packets_processed']} | "
                  f"Observations: {stats['observations_created']} | "
                  f"Detections: {stats['detections_produced']} | "
                  f"Errors: {stats['errors']}", end="")
            
            # Check for detections in engine
            engine_stats = engine.get_status()
            if engine_stats.get("detections_produced", 0) > 0:
                print(f"\n  ⚡ Detection(s) produced!")
            
            time.sleep(1)
    
    except KeyboardInterrupt:
        print("\n\n[!] Stopping capture...")
    
    finally:
        # Stop capture
        manager.stop()
        print("  - Capture stopped")
        
        # Stop engine
        engine.stop()
        print("  - Detection engine stopped")
        
        # Final statistics
        print("\n[5] Final Statistics:")
        stats = manager.get_statistics()
        print(f"  - Packets processed: {stats.get('packets_processed', 0)}")
        print(f"  - Observations created: {stats.get('observations_created', 0)}")
        print(f"  - Detections produced: {stats.get('detections_produced', 0)}")
        print(f"  - Errors: {stats.get('errors', 0)}")
        
        print("\n" + "=" * 60)
        print("DEMO COMPLETE")
        print("=" * 60)


if __name__ == "__main__":
    main()
