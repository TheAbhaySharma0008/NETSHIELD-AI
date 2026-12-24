from typing import Any,Dict,List
from pydantic import BaseModel
class RealtimeStatusResponse(BaseModel):
    is_running:bool; current_connections:int; events_published:int; events_delivered:int
class RealtimeStatsResponse(BaseModel):
    statistics:Dict[str,Any]; connections:List[Dict[str,Any]]
