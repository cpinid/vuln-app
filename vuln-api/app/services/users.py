# app/services/users.py
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import jwt
from pydantic import  ValidationError
from sqlalchemy.orm import Session
import os

from app.db import get_db
from app.models.userModel import User
from app.services.crypto import hash_password
from app.schemas.user import NewUserRequest, ExistingUserRequest
from app.schemas.token import TokenPayload
from app.services.crypto import verify_password


SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-key")
ALGORITHM = "HS256"

#if SECRET_KEY == "dev-secret-key":
 #   raise RuntimeError(
  #      "CRITICAL: SECRET_KEY insegura o no configurada"
   #     "Define una variable de entorno tipo SECRET_KEY antes de iniciar"
    #)

#Variable global para definir la ruta de login para el esquema de autenticacion OAuth2
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

#Obtiene el usuario actual que este usando la app, para verificar que sea el quien ahce cambios, etc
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

#Crea un usuario nuevo verificando que no exista alguien del mismo nombre
def create_user(request: NewUserRequest, db: Session = Depends(get_db)):
    if not verifyUserName(request.username, db):
        new_user = User(
            username=request.username, 
            password_hash=hash_password(request.password),
            role = request.role,
            is_default_password=True,
        )
        db.add(new_user)
        db.commit()
        db.refresh(new_user)
        return {"message": "Usuario " + new_user.username + " creado con exito"}
    else:
        return {"message": "Nombre de usuario ya existe, por favor elegir otro"}
    
#Permite borrar un usuario existente, esto deberia ser solo para administrador, creo que esta en el endpoint
def deleteUser(user_id: int, db: Session = Depends(get_db)):
    user = findUserByFilter("id", db, user_id)
    db.delete(user)
    db.commit()
    return {"message": "Usuario eliminado"}

#Permite modificar al usuario su nombre y/o contrasena, verifica que no sean vacias ni que sean la misma que la anterior
def modifyUser(user_id: int, request: ExistingUserRequest, db: Session = Depends(get_db)):
    user = findUserByFilter("id", db, user_id)
    if(not verifyUserName(request.username, db) and (request.username != "" or request.username != None)):
        user.username = request.username
    else:
        return {"message": "Nombre de usuario ya existe, por favor elegir otro"}
    
    if(not verify_password(request.password, user.password_hash) and (request.password != "" or request.password != None)):
        user.password_hash = hash_password(request.password)
    else:
        return {"message": "La nueva contraseña debe ser diferente a la anterior"}

    if(request.role == None or request.role == ""):
        db.commit()
        return {"message": "Nombre y/o contrasena y/o modificado con exito"}
    user.role = request.role
    db.commit()
    return {"message": "Nombre y/o contrasena y rol modificado con exito"}

#Funcion creada para buscar usuarios por filtros, por el momento, tenemos que busque a todos, por username o por id
def findUserByFilter(filterType: str, db: Session = Depends(get_db), filterValue: str = None):
    if filterType == "all":
        return getAllUsers(db)
        
    elif filterType == "username":
        return db.query(User).filter(User.username == filterValue).first()
    
    elif filterType == "id":
        
        if filterValue is None or not str(filterValue).isdigit():
            return None     
        return db.query(User).filter(User.id == int(filterValue)).first()
    
    return None

#Verifica si el nombre ingresado ya pertenece a algun usuario de la base de datos, true si existe, false si no
def verifyUserName(username: str, db: Session = Depends(get_db)):
    existing = findUserByFilter("username", db, username)
    if not existing:
        return False
    if existing.username == username:
        return True
    return False

#Obtiene todos los usuarios
def getAllUsers(db: Session = Depends(get_db)):
    users = db.query(User).all()
    return users



