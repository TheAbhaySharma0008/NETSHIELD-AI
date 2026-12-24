from typing import Optional,List,Any
from pydantic import BaseModel,Field
from datetime import datetime
class AuditLogQueryParams(BaseModel):
    actor_user_id:Optional[str]=None; action:Optional[str]=None; resource_type:Optional[str]=None; resource_id:Optional[str]=None; outcome:Optional[str]=None
class AuditLogResponse(BaseModel):
    id:str; timestamp:datetime; actor_user_id:Optional[str]; actor_type:str; actor_username:Optional[str]; action:str; resource_type:str; resource_id:Optional[str]; outcome:str; source_ip:Optional[str]; request_id:Optional[str]; details:dict; created_at:datetime
    @classmethod
    def from_domain(cls,x): return cls(**x.to_dict())
class AuditLogListResponse(BaseModel): items:List[AuditLogResponse]; total:int; limit:int; offset:int
