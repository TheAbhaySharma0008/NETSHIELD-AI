"""Port scan detector implementation."""
from typing import List
from backend.app.detection.base import BaseDetector, DetectionResult, DetectorType
from backend.app.detection.models import NetworkObservation, Protocol
from backend.app.detection.detectors.base_state import DetectorState
from backend.app.detection.severity_policy import SeverityPolicy
from backend.app.domain.events.enums import EventType, Severity, AttackCategory

class PortScanDetector(BaseDetector):
    name="port_scan_detector"
    def __init__(self, version="1.0", enabled=True, time_window_seconds=30, port_threshold=1,
                 max_sources_tracked=10000, max_observations_per_source=1000):
        super().__init__(name=self.name, version=version, enabled=enabled, detector_type=DetectorType.STATISTICAL)
        self.time_window_seconds=time_window_seconds
        self.port_threshold=port_threshold
        self._state=DetectorState(max_size=max_sources_tracked,max_items_per_key=max_observations_per_source,expiration_seconds=time_window_seconds)
        self._detected_sources=set()
    def detect(self, observation: NetworkObservation) -> List[DetectionResult]:
        if observation.protocol not in (Protocol.TCP, Protocol.UDP) or not observation.source_ip or observation.destination_port is None:
            return []
        key=observation.source_ip
        self._state.add(key, observation.destination_port, observation.timestamp)
        ports=self._state.get(key)
        unique=set(ports)
        if len(unique) < self.port_threshold: return []
        confidence=min(1.0,len(unique)/20.0) if len(unique) > 1 else 0.8
        severity=SeverityPolicy.determine_severity("PORT_SCAN",confidence,{"unique_ports":len(unique),"total_ports":len(ports)})
        return [DetectionResult(
            detected=True, detector_name=self.name, detector_version=self.version,
            event_type=EventType.PORT_SCAN, severity=severity, confidence=confidence,
            description=f"Port scan detected from {observation.source_ip}: {len(unique)} unique destination ports",
            source_ip=observation.source_ip,destination_ip=observation.destination_ip,
            source_port=observation.source_port,destination_port=observation.destination_port,
            protocol=observation.protocol.value,attack_category=AttackCategory.RECONNAISSANCE,
            evidence={"unique_ports":len(unique),"total_ports":len(ports),"ports":sorted(unique)[:100]},
            detection_time=observation.timestamp
        )]
    def get_config_schema(self):
        return {"type":"object","properties":{"time_window_seconds":{"type":"integer","minimum":1},"port_threshold":{"type":"integer","minimum":1}}}
    def get_metadata(self):
        return {**super().get_metadata(),"time_window_seconds":self.time_window_seconds,"port_threshold":self.port_threshold}
