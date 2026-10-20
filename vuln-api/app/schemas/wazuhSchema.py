# app/schemas/wazuh.py
from pydantic import BaseModel
from datetime import datetime

class WazuhConnectionRequest(BaseModel):
    name: str
    indexer_url: str
    indexer_user: str
    indexer_password: str
    server_url: str
    server_user: str
    server_password: str

class WazuhConnectionResponse(BaseModel):
    id: int
    name: str
    indexer_url: str
    indexer_user: str
    server_url: str
    server_user: str
    is_active: bool
    tested: bool
    last_tested_at: datetime
    last_test_ok: bool