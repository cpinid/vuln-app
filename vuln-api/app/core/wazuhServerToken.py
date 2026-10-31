from time import time
from typing import Any

from jose import jwt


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
        self.claims = jwt.get_unverified_claims(self.token)
        self.expires = self.claims["exp"]
