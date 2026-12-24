from typing import Optional,List
from datetime import datetime
from pydantic import BaseModel,Field
class UserCreateRequest(BaseModel):
    username:str=Field(min_length=3,max_length=50); email:str=Field(min_length=3,max_length=100); password:str=Field(min_length=8,max_length=256); role:Optional[str]=None
class UserResponse(BaseModel):
    id:str; username:str; email:str; role:str; is_active:bool; created_at:datetime; updated_at:datetime; last_login_at:Optional[datetime]=None; is_locked:bool=False
    @classmethod
    def from_domain(cls,x): return cls(**x.to_dict())
class UserListResponse(BaseModel): items:List[UserResponse]; total:int; limit:int; offset:int
class UserUpdateRequest(BaseModel): email:Optional[str]=None; password:Optional[str]=Field(default=None,min_length=8,max_length=256)
class UserDisableRequest(BaseModel): disable:bool; user_id:Optional[str]=None
class UserRoleChangeRequest(BaseModel): role:str
