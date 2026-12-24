"""Event normalization layer for detector-specific outputs."""

from typing import Dict, Any, Optional
from datetime import datetime, timezone

from backend.app.domain.events.entities import SecurityEvent
from backend.app.domain.events.enums import (
    EventType,
    Severity,
    DetectionMethod,
    Protocol,
    AttackCategory,
)
from backend.app.domain.events.value_objects import (
    EventEvidence,
    EventProvenance,
    IPAddress,
    Port,
    Confidence,
)


class EventNormalizer:
    """
    Normalizes detector-specific outputs into canonical SecurityEvent format.
    
    This layer ensures all detectors produce events in the same structure,
    isolating detectors from the database/API layers.
    """
    
    @staticmethod
    def normalize(
        detector_name: str,
        detection_method: DetectionMethod,
        detector_output: Dict[str, Any],
    ) -> SecurityEvent:
        """
        Normalize detector output to a SecurityEvent.
        
        Args:
            detector_name: Name of the detector
            detection_method: Detection method used
            detector_output: Raw detector output
            
        Returns:
            SecurityEvent: Normalized security event
        """
        
        # Extract common fields with reasonable defaults
        event_type = EventType(
            detector_output.get("event_type", "NETWORK_ACTIVITY")
        )
        
        severity = Severity(
            detector_output.get("severity", "MEDIUM")
        )
        
        confidence = Confidence(
            detector_output.get("confidence", 0.5)
        )
        
        # IP addresses
        source_ip = detector_output.get("source_ip")
        if source_ip:
            source_ip = IPAddress(source_ip)
        
        destination_ip = detector_output.get("destination_ip")
        if destination_ip:
            destination_ip = IPAddress(destination_ip)
        
        # Ports
        source_port = detector_output.get("source_port")
        if source_port is not None:
            source_port = Port(source_port)
        
        destination_port = detector_output.get("destination_port")
        if destination_port is not None:
            destination_port = Port(destination_port)
        
        # Protocol
        protocol = detector_output.get("protocol")
        if protocol:
            try:
                protocol = Protocol(protocol)
            except ValueError:
                protocol = Protocol.OTHER
        
        # Attack category
        attack_category = detector_output.get("attack_category")
        if attack_category:
            try:
                attack_category = AttackCategory(attack_category)
            except ValueError:
                attack_category = AttackCategory.UNKNOWN
        
        # Evidence
        evidence = EventEvidence(
            packet_count=detector_output.get("packet_count"),
            connection_count=detector_output.get("connection_count"),
            frequency=detector_output.get("frequency"),
            unique_ports=detector_output.get("unique_ports"),
            unique_ips=detector_output.get("unique_ips"),
            feature_vector=detector_output.get("feature_vector"),
            model_prediction=detector_output.get("model_prediction"),
            rule_matches=detector_output.get("rule_matches"),
            behavioral_indicators=detector_output.get("behavioral_indicators"),
        )
        
        # Provenance
        provenance = EventProvenance(
            sensor_id=detector_output.get("sensor_id"),
            detector=detector_name,
            detection_method=detection_method.value,
            model_name=detector_output.get("model_name"),
            model_version=detector_output.get("model_version"),
            rule_id=detector_output.get("rule_id"),
            rule_version=detector_output.get("rule_version"),
            detector_version=detector_output.get("detector_version", "1.0"),
        )
        
        # Create event
        event = SecurityEvent(
            event_type=event_type,
            source_ip=source_ip,
            destination_ip=destination_ip,
            source_port=source_port,
            destination_port=destination_port,
            protocol=protocol,
            detector=detector_name,
            detection_method=detection_method,
            severity=severity,
            confidence=confidence,
            attack_category=attack_category,
            attack_technique=detector_output.get("attack_technique"),
            description=detector_output.get(
                "description",
                f"{event_type.value} detected by {detector_name}"
            ),
            evidence=evidence,
            provenance=provenance,
            correlation_id=detector_output.get("correlation_id"),
            raw_metadata=detector_output.get("raw_metadata"),
        )
        # Keep the time the traffic was observed. Without this every event was
        # stamped with processing time, which breaks correlation windows for
        # replayed or delayed traffic (PCAP files, batch ingestion).
        observed_at = detector_output.get("event_timestamp")
        if observed_at is not None:
            event.event_timestamp = observed_at
        
        return event
