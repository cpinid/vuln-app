import os
from time import time
from typing import Any

from jose import jwt

ALGORITHM = "HS256"
SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-key")


class WazuhServerToken:
    token: str
    claims: dict[str, Any]
    expires: int

    def __init__(self, token: str):
        self.update(token)

    def is_expired(self) -> bool:
        now = int(time())
        return now >= self.expires

    def update(self, token: str):
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM], options={"verify_signature": True})
            return payload
        except jwt.ExpiredSignatureError:
            raise ValueError("Token expiro")
        except jwt.InvalidTokenError as e:
            raise ValueError(f"Token invalido: {str(e)}")
                                
