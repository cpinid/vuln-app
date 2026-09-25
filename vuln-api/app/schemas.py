from pydantic import BaseModel

class WazuhConnectionRequest(BaseModel):
    name: str
    indexer_url: str
    wazuh_user: str
    wazuh_password: str

class WazuhConnectionResponse(BaseModel):
    id: int
    name: str
    indexer_url: str
    wazuh_user: str
    is_active: bool

class ChangePasswordRequest(BaseModel):
    old_password: str
    new_password: str
    confirm_password: str 

class NewUserRequest(BaseModel):
    username: str
    password: str