"""Risk service."""
from typing import Optional
import time
from backend.app.risk.engine import RiskEngine
from backend.app.services.research_logging_service import research_logger

class RiskService:
    def __init__(self,config=None,risk_repository=None,incident_repository=None,event_repository=None):
        self.engine=RiskEngine(config); self.risk_repository=risk_repository; self.incident_repository=incident_repository; self.event_repository=event_repository
    def _incident_ids(self, incident_id):
        """Both identifiers of an incident (internal row id and public incident_id).

        Risk assessments are stored against the internal id by the detection
        pipeline, while the API addresses incidents by their public id, so
        look-ups must match either one.
        """
        ids = [incident_id]
        if self.incident_repository:
            incident = self.incident_repository.get_by_id(incident_id)
            if incident:
                ids = [i for i in {incident.id, incident.incident_id, incident_id} if i]
        return ids
    def calculate_risk(self,incident_id,force=False):
        if not self.incident_repository:return None
        start_time = time.time()
        incident=self.incident_repository.get_by_id(incident_id)
        if not incident:return None
        if not force and self.risk_repository:
            existing=self.risk_repository.get_latest_for_incident(self._incident_ids(incident_id))
            if existing:return existing
        events=[]
        if self.event_repository:
            if hasattr(self.event_repository, "get_by_ids"):
                events=self.event_repository.get_by_ids(incident.event_ids)
            else:
                events=[self.event_repository.get_by_id(eid) for eid in incident.event_ids]
                events=[e for e in events if e]
        assessment=self.engine.assess(incident,events)
        if self.risk_repository:self.risk_repository.save(assessment)
        
        # Log research metrics
        latency_ms = (time.time() - start_time) * 1000
        research_logger.log_risk_stage(
            incident_id=incident_id,
            risk_score=assessment.risk_score,
            risk_level=assessment.risk_level.value,
            confidence=assessment.confidence,
            latency_ms=latency_ms,
        )
        
        return assessment
    def get_risk(self,incident_id): return self.risk_repository.get_latest_for_incident(self._incident_ids(incident_id)) if self.risk_repository else None
    def get_risk_history(self,incident_id,limit=10): return self.risk_repository.get_history_for_incident(self._incident_ids(incident_id),min(limit,100)) if self.risk_repository else []
    def get_summary(self): return self.risk_repository.get_summary() if self.risk_repository else {}
    def recalculate_incident(self,incident_id): return self.calculate_risk(incident_id,True)
    def get_statistics(self): return self.get_summary()
