from typing import Optional,List,Any
from datetime import datetime
from pydantic import BaseModel, Field
class IncidentCreateRequest(BaseModel):
    title:str=Field(min_length=1,max_length=255); description:str=Field(min_length=1,max_length=10000)
    severity:str="MEDIUM"; event_ids:List[str]=Field(default_factory=list,max_length=500)
    source_ip:Optional[str]=None; destination_ip:Optional[str]=None
class IncidentResponse(BaseModel):
    id:str; incident_id:str; status:str; severity:str; priority:str; incident_type:str; title:str; description:str
    source_ip:Optional[str]=None; destination_ip:Optional[str]=None; first_seen:Optional[datetime]=None; last_seen:Optional[datetime]=None
    correlation_group_id:Optional[str]=None; event_ids:List[str]=[]; assigned_to:Optional[str]=None; created_at:datetime; updated_at:datetime
    @classmethod
    def from_domain(cls,x): return cls(**{k:v for k,v in x.to_dict().items() if k in cls.model_fields})
class IncidentListResponse(BaseModel):
    items:List[IncidentResponse]; total:int; limit:int; offset:int
class IncidentDetailResponse(IncidentResponse):
    events:List[dict]=[]; timeline:List[dict]=[]; evidence:List[dict]=[]
    @classmethod
    def from_domain(cls,x,events):
        d=x.to_dict(); d.update(events=[e.to_dict() for e in events],timeline=[t.to_dict() for t in getattr(x,"timeline",[])],evidence=[e.to_dict() for e in getattr(x,"evidence",[])])
        return cls(**{k:v for k,v in d.items() if k in cls.model_fields})
class _ActorRequest(BaseModel):
    actor:Optional[str]=None
class IncidentStatusUpdateRequest(_ActorRequest):
    status:str; reason:str=""
class IncidentAssignRequest(_ActorRequest):
    assigned_to:str=Field(min_length=1,max_length=100)
class IncidentAddEventRequest(_ActorRequest):
    event_id:str
class IncidentResolveRequest(_ActorRequest):
    resolution:str=Field(min_length=1,max_length=5000)
class IncidentCloseRequest(_ActorRequest):
    closure_reason:str=Field(min_length=1,max_length=5000)
class IncidentFalsePositiveRequest(_ActorRequest):
    reason:str=Field(min_length=1,max_length=5000)
