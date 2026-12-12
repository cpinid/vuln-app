# app/services/auth.py
import os
from datetime import datetime, timedelta, timezone
from typing import Optional
from pydantic import ValidationError

from jose import JWTError, jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.userModel import User
from app.schemas.tokenSchema import TokenPayload, TokenResponse
from app.services.cryptoService import verify_password, hash_password
from app.services.usersService import find_user_by_filter
from app.core.exceptions import InvalidToken, UserNotFoundError, InvalidPasswordError, InvalidError

SECRET_KEY = os.getenv("SECRET_KEY", "")
if len(SECRET_KEY) < 32 or SECRET_KEY.startswith("CAMBIAR_"):
    raise RuntimeError("SECRET_KEY debe configurarse con al menos 32 caracteres aleatorios")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

#Se crea el jwt para poder verificar el usuario activo
def create_access_token(payload: TokenPayload, expires_delta: Optional[timedelta] = None) -> TokenResponse:
    #Convertimos el modelo a dict excluyendo campos none para poder asignarlo al payload del token
    to_encode = payload.model_dump(exclude_unset=True, exclude={"exp"})
    #Calculamos la expiracion
    expire = datetime.now(timezone.utc) + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    #Agregamos la expiracion al payload en numerico
    to_encode["exp"] = int(expire.timestamp())
    #Generamos el jwt
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    #Lo retornamos como el esquema tokenResponse para que tenga la estructura correcta 
    return TokenResponse(access_token=encoded_jwt)

def authenticate_user(db: Session, username: str, password: str):
    user = find_user_by_filter("username", db, username)
    if not user:
        raise UserNotFoundError("No existe el usuario")
    if not verify_password(password, user.password_hash):
        raise InvalidPasswordError("Contraseña invalida o incorrecta")
    return user

#Obtiene el usuario actual verificando que el jwt que se envia contenga su id
def _user_from_token(db: Session, token: str) -> User:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        token_data = TokenPayload(**payload)
        user_id = int(token_data.sub)
    except (JWTError, ValidationError, ValueError, TypeError):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="El token no es válido o expiró")
    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="El usuario del token no existe")
    return user


def get_current_user(db: Session = Depends(get_db), token: str = Depends(oauth2_scheme)) -> User:
    user = _user_from_token(db, token)
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="La cuenta no está activada")
    return user


def get_pending_user(db: Session = Depends(get_db), token: str = Depends(oauth2_scheme)) -> User:
    """Permite que una cuenta pendiente solo complete su cambio inicial de clave."""
    return _user_from_token(db, token)

#Verifica si el rol enviado en el jwt es el mismo rol del usuario
def verificar_rol(user: User, rol_a_verificar: str):
    if not user or not rol_a_verificar:
        return False
    return user.role.lower() == rol_a_verificar.lower()

#Funcion que verifica el primer login del usuario, permitiendole cambiar su clave y activando la cuenta
def first_login(new_password: str, current_user: User, db: Session):
    if current_user.is_active:
        raise InvalidError("Usted ya tiene su cuenta activa! no tiene permitido estar aqui")
    try:
        current_user.password_hash = hash_password(new_password)
        current_user.is_active = True 
        current_user.is_default_password = False
        db.add(current_user)
        db.commit()
        db.refresh(current_user)
        return current_user
    except SQLAlchemyError:
        raise InvalidError("Ocurrio un error al actualizar la contraseña")
