from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from typing import Optional
from jose import JWTError, jwt
from pydantic import BaseModel, ValidationError
from sqlalchemy.orm import Session
import os

from app.db import get_db
from app.models import User
from app.services.auth import get_current_user, hash_password
from app.schemas.user import NewUserRequest
from app.schemas.token import TokenPayload, TokenResponse


SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-key")
ALGORITHM = "HS256"

#if SECRET_KEY == "dev-secret-key":
 #   raise RuntimeError(
  #      "CRITICAL: SECRET_KEY insegura o no configurada"
   #     "Define una variable de entorno tipo SECRET_KEY antes de iniciar"
    #)

#Variable global para definir la ruta de login para el esquema de autenticacion OAuth2
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")


def get_current_user(db: Session = Depends(get_db), token: str = Depends(oauth2_scheme)):
    try:
        #Se valida que el payload tenga la estructura correcta y que el token sea valido
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        tokenData = TokenPayload.model_validate(payload)
    except(jwt.PyJWTError, ValidationError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token no valido",
        )
    user = db.query(User).filter(User.id == int(tokenData.sub)).first()
    if not user:
        raise HTTPException(
            status_code=404,
            detail="Usuario no encontrado",
        )
    else:
        return user

def create_user(request: NewUserRequest, db: Session = Depends(get_db)):
    existing = db.query(User).filter(User.username == request.username).first()
    if existing:
        raise HTTPException(status_code=400, detail="El nombre de usuario ya esta ocupado. Elige otro.")
    else:
        new_user = User(
            username=request.username, 
            password_hash=hash_password(request.password),
            is_default_password=True,
        )
        db.add(new_user)
        db.commit()
        db.refresh(new_user)
        return {"message": "Usuario " + new_user.username + " creado con exito"}
    
def getAllUsers(db: Session = Depends(get_db)):
    users = db.query(User).all()
    return users

def deleteUser(user_id: int, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.id == user_id).first()

    if not user:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")

    db.delete(user)
    db.commit()
    return {"message": "Usuario eliminado"}