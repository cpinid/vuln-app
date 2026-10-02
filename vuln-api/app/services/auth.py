# app/auth.py
import os
from datetime import datetime, timedelta, timezone
from typing import Optional
from pydantic import BaseModel, ValidationError

from jose import JWTError, jwt
import bcrypt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import User
from app.schemas.token import TokenPayload, TokenResponse

SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-key")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30


def verify_password(plain, hashed):
    return bcrypt.checkpw(plain.encode('utf-8'), hashed.encode('utf-8'))

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

def hash_password(password: str) -> str:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

def create_access_token(payload: TokenPayload, expires_delta: Optional[timedelta] = None) -> TokenResponse:
    #Convertimos el modelo a dict excluyendo campos none para poder asignarlo al payload del token
    to_encode = payload.model_dump(exclude_unset=True, exclude={"exp"})
    #Calculamos la expiracion
    expire = datetime.now(timezone.utc) + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    #Agregamos la expiracion al payload en numerico
    to_encode["exp"] = int(expire.timestamp())
    #Generamos el jwt
    encodedJWT = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    #Lo retornamos como el esquema tokenResponse para que tenga la estructura correcta 
    return TokenResponse(access_token=encodedJWT)

def authenticate_user(db: Session, username: str, password: str):
    user = db.query(User).filter(User.username == username).first()
    if not user:
        return None
    if not verify_password(password, user.password_hash):
        return None
    if not user.is_active:
        return None
    return user

def get_current_user(db: Session = Depends(get_db), token: str = Depends(oauth2_scheme)) -> User:
    creds_exc = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Credenciales inválidas",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        #Decodificamos el token y obtenemos el payload junto a su expiracon.
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        tokenData = TokenPayload(**payload)

    except (JWTError, ValidationError):
        raise creds_exc
    #Para verificar si el id es un numero entero valido, ya que el token puede ser manipulado y el sub puede ser cualquier cosa.
    try:
        user_id = int(tokenData.sub)
    except (ValueError, TypeError):
        raise creds_exc

    user = db.query(User).filter(User.id == user_id).first()

    if user is None:
        raise creds_exc
    
    return user

def verificarRol(user: User, rolAVerificar: str):
    if not user or not rolAVerificar:
        return False
    return user.role.lower() == rolAVerificar.lower()
