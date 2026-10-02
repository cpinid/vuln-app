#Definicion de respuestas para lo que devuleven los tokens 
from typing import Optional

from pydantic import BaseModel


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"

#Esquema de como seran los payloads que se envian en los tokens, ejemplo: {"sub": "username", "exp": 123456}
class TokenPayload(BaseModel):
    sub: str #PUede ser generalmente cualquier cosa del usuario, pero porfavor, usar ID
    exp: Optional[int] = None
    role: Optional[str] = None #Para poder agregar roles en el token