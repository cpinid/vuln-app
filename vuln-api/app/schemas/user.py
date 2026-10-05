#app/schemas/user.py
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class UserResponse(BaseModel):
    id: int
    username: str
    role: str
    is_active: bool
    created_at: datetime
    is_default_password: bool
    class Config:
        model_config = ConfigDict(from_attributes=True)

class NewUserRequest(BaseModel):
    username: str
    password: str
    role: str

class ChangePasswordRequest(BaseModel):
    old_password: str
    new_password: str
    confirm_password: str 

class ExistingUserRequest(BaseModel):
    id: int
    username: str
    password: str
    role: str