import os

from time import time
#from typing import Any

# from jose import jwt, JWTError
WAZUH_TOKEN_TTL = int(os.getenv("WAZUH_TOKEN_TTL", "300"))

class WazuhServerToken:
    #token: str
    #claims: dict[str, Any]
    #expires: int

    def __init__(self, token: str):
        self.token = token
        self.obtained_at = int(time())

    def is_expired(self) -> bool:
        return int(time()) - self.obtained_at >= WAZUH_TOKEN_TTL
