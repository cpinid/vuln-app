from time import time
from typing import Any

from jose import jwt, JWTError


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
        self.token = token
        try:
            self.claims = jwt.get_unverified_claims(token)
        except JWTError as e:
            raise ValueError(f"Token inválido: {e}")
        self.expires = int(self.claims["exp"])
