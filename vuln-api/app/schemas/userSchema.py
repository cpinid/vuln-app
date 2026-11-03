# app/schemas/user.py
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    role: str
    is_active: bool
    created_at: datetime
    is_default_password: bool


class NewUserRequest(BaseModel):
    username: str
    password: str
    role: str
    groups: list[int]


class ChangePasswordRequest(BaseModel):
    old_password: str
    new_password: str
    confirm_password: str


class ModifySelfRequest(BaseModel):
    password: str


class ModifyUserRequest(BaseModel):
    username: str
    role: str
    groups: list[int]
