from typing import Optional,Any,Dict,List
from datetime import datetime
from pydantic import BaseModel,Field
class LoginRequest(BaseModel): username:str=Field(min_length=1,max_length=50); password:str=Field(min_length=1,max_length=256)
class LoginResponse(BaseModel): access_token:str; token_type:str="Bearer"; user:Dict[str,Any]
class TokenRefreshRequest(BaseModel): refresh_token:str
class TokenRefreshResponse(BaseModel): access_token:str; token_type:str="Bearer"
class LogoutResponse(BaseModel): success:bool; message:str
class MeResponse(BaseModel):
    id:str; username:str; email:str; role:str; is_active:bool; created_at:datetime; last_login_at:Optional[datetime]=None; permissions:List[str]=[]
class PasswordChangeRequest(BaseModel): current_password:str; new_password:str=Field(min_length=8,max_length=256)
class PasswordChangeResponse(BaseModel): success:bool; message:str
