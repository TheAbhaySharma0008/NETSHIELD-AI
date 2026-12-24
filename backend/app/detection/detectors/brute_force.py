"""Brute-force authentication detector."""
from typing import List
from collections import defaultdict, deque
from datetime import datetime, timezone, timedelta
from backend.app.detection.base import BaseDetector, DetectionResult, DetectorType
from backend.app.detection.models import NetworkObservation, Protocol
from backend.app.domain.events.enums import EventType, Severity, AttackCategory

class BruteForceDetector(BaseDetector):
    name="brute_force_detector"
    def __init__(self, version="1.0", enabled=True, time_window_seconds=60, failure_threshold=5, max_sources=10000):
        super().__init__(name=self.name, version=version, enabled=enabled, detector_type=DetectorType.RULE)
        self.time_window_seconds=time_window_seconds
        self.failure_threshold=failure_threshold
        self._failures=defaultdict(deque)
        self._max_sources=max_sources
        self._detected=set()
    def detect(self, observation: NetworkObservation) -> List[DetectionResult]:
        if not observation.authentication_failed or not observation.source_ip:
            return []
        key=(observation.source_ip, observation.username or "", observation.service or "")
        now=observation.timestamp or datetime.now(timezone.utc)
        q=self._failures[key]
        q.append(now)
        cutoff=now-timedelta(seconds=self.time_window_seconds)
        while q and q[0] < cutoff: q.popleft()
        if len(self._failures)>self._max_sources:
            oldest=min(self._failures, key=lambda k:self._failures[k][0] if self._failures[k] else now)
            self._failures.pop(oldest,None)
        if len(q) < self.failure_threshold or key in self._detected:
            return []
        self._detected.add(key)
        confidence=min(1.0, len(q)/(self.failure_threshold*2))
        severity=Severity.HIGH if len(q)<10 else Severity.CRITICAL
        return [DetectionResult(
            detected=True, detector_name=self.name, detector_version=self.version,
            event_type=EventType.BRUTE_FORCE, severity=severity, confidence=confidence,
            description=f"Repeated authentication failures from {observation.source_ip}",
            source_ip=observation.source_ip, destination_ip=observation.destination_ip,
            source_port=observation.source_port, destination_port=observation.destination_port,
            protocol=observation.protocol.value if observation.protocol else None,
            attack_category=AttackCategory.CREDENTIAL_ACCESS,
            evidence={"failed_attempts":len(q),"username":observation.username,"service":observation.service},
            detection_time=now
        )]
    def get_config_schema(self):
        return {"type":"object","properties":{"time_window_seconds":{"type":"integer","minimum":1},"failure_threshold":{"type":"integer","minimum":1}}}
    def get_metadata(self):
        return {**super().get_metadata(),"time_window_seconds":self.time_window_seconds,"failure_threshold":self.failure_threshold}
