"""Deterministic correlation rules."""
from abc import ABC, abstractmethod
from datetime import timedelta
from backend.app.correlation.models import CorrelationRelationship
from backend.app.correlation.enums import RelationshipType

class CorrelationRule(ABC):
    name="base"; priority=100; enabled=True; version="1.0"
    def __init__(self, time_window_seconds=300, **kwargs):
        self.time_window_seconds=time_window_seconds
        self.enabled=True
        self.priority=getattr(self.__class__,"priority",100)
    @abstractmethod
    def evaluate(self,event,candidates): ...

def _recent(event,candidates,window):
    cutoff=event.event_timestamp-timedelta(seconds=window)
    return [c for c in candidates if c.event_id!=event.event_id and cutoff<=c.event_timestamp<=event.event_timestamp]

class SameSourceRule(CorrelationRule):
    name="same_source"; priority=10
    def __init__(self,time_window_seconds=300,min_events=2): super().__init__(time_window_seconds); self.min_events=min_events
    def evaluate(self,event,candidates):
        if not event.source_ip:return []
        return [CorrelationRelationship(source_event_id=c.event_id,target_event_id=event.event_id,relationship_type=RelationshipType.SAME_SOURCE,reason="Same source IP",correlation_score=0.8,evidence={"source_ip":event.source_ip}) for c in _recent(event,candidates,self.time_window_seconds) if c.source_ip==event.source_ip][:100]

class SameDestinationRule(CorrelationRule):
    name="same_destination"; priority=20
    def __init__(self,time_window_seconds=300,min_events=2): super().__init__(time_window_seconds); self.min_events=min_events
    def evaluate(self,event,candidates):
        if not event.destination_ip:return []
        return [CorrelationRelationship(source_event_id=c.event_id,target_event_id=event.event_id,relationship_type=RelationshipType.SAME_DESTINATION,reason="Same destination IP",correlation_score=0.75,evidence={"destination_ip":event.destination_ip}) for c in _recent(event,candidates,self.time_window_seconds) if c.destination_ip==event.destination_ip][:100]

class TemporalProximityRule(CorrelationRule):
    name="temporal_proximity"; priority=30
    def __init__(self,time_window_seconds=60,min_events=2): super().__init__(time_window_seconds); self.min_events=min_events
    def evaluate(self,event,candidates):
        out=[]
        for c in _recent(event,candidates,self.time_window_seconds):
            delta=abs((event.event_timestamp-c.event_timestamp).total_seconds())
            out.append(CorrelationRelationship(source_event_id=c.event_id,target_event_id=event.event_id,relationship_type=RelationshipType.TEMPORAL_SEQUENCE,reason="Events occurred within temporal window",correlation_score=max(0.1,1-delta/max(1,self.time_window_seconds)),evidence={"delta_seconds":delta}))
        return out[:100]

class FrequencyRule(CorrelationRule):
    name="frequency"; priority=40
    def __init__(self,time_window_seconds=60,frequency_threshold=5): super().__init__(time_window_seconds); self.frequency_threshold=frequency_threshold
    def evaluate(self,event,candidates):
        recent=_recent(event,candidates,self.time_window_seconds)
        same=[c for c in recent if (not event.source_ip or c.source_ip==event.source_ip)]
        if len(same)+1 < self.frequency_threshold:return []
        return [CorrelationRelationship(source_event_id=c.event_id,target_event_id=event.event_id,relationship_type=RelationshipType.FREQUENCY_BASED,reason="High event frequency",correlation_score=min(1,(len(same)+1)/20),evidence={"count":len(same)+1}) for c in same[-50:]]

class AttackProgressionRule(CorrelationRule):
    name="attack_progression"; priority=50
    def __init__(self,time_window_seconds=600): super().__init__(time_window_seconds)
    def evaluate(self,event,candidates):
        from backend.app.correlation.enums import get_attack_stage
        stage=get_attack_stage(event.event_type.value,event.detector)
        if not stage:return []
        out=[]
        for c in _recent(event,candidates,self.time_window_seconds):
            other=get_attack_stage(c.event_type.value,c.detector)
            if other and other!=stage:
                out.append(CorrelationRelationship(source_event_id=c.event_id,target_event_id=event.event_id,relationship_type=RelationshipType.ATTACK_PROGRESSION,reason="Different attack stages in sequence",correlation_score=0.7,evidence={"source_stage":other.value,"target_stage":stage.value}))
        return out[:100]

class MultiDetectorRule(CorrelationRule):
    name="multi_detector"; priority=60
    def __init__(self,time_window_seconds=300,min_detectors=2): super().__init__(time_window_seconds); self.min_detectors=min_detectors
    def evaluate(self,event,candidates):
        recent=_recent(event,candidates,self.time_window_seconds)
        related=[c for c in recent if c.source_ip==event.source_ip and c.detector!=event.detector] if event.source_ip else []
        if len({c.detector for c in related+[event]})<self.min_detectors:return []
        return [CorrelationRelationship(source_event_id=c.event_id,target_event_id=event.event_id,relationship_type=RelationshipType.DETECTOR_AGREEMENT,reason="Multiple detectors observed related activity",correlation_score=0.85,evidence={"detectors":list({c.detector for c in related+[event]})}) for c in related[:50]]
