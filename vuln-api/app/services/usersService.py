# app/services/users.py
import os

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import jwt
from pydantic import  ValidationError
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.userModel import User
from app.services.cryptoService import hash_password, verify_password
from app.schemas.userSchema import NewUserRequest, ExistingUserRequest
from app.schemas.tokenSchema import TokenPayload
from app.core.exceptions import UserNotFoundError, UsernameAlreadyExistsError, InvalidPasswordError, InvalidToken, RoleCantDo, UserIsSame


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
def get_current_user(db: Session, token: str = Depends(oauth2_scheme)):
    try:
        #Se valida que el payload tenga la estructura correcta y que el token sea valido
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        tokenData = TokenPayload.model_validate(payload)
    except(jwt.PyJWTError, ValidationError):
        raise InvalidToken(f"Token invalido o expirado")
    user = db.query(User).filter(User.id == int(tokenData.sub)).first()
    if not user:
        raise UserNotFoundError(f"Usuario no encontrado")
    else:
        return user

#Crea un usuario nuevo verificando que no exista alguien del mismo nombre
def createUser(request: NewUserRequest, db: Session, current_user: User):
    if current_user.role != "admin":
        raise RoleCantDo(f"Solo un administrador crear usuarios")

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
        return new_user
    else:
        raise UsernameAlreadyExistsError(f"Nombre de usuario ya existe, crea uno con otro nombre")
    
#Permite borrar un usuario existente, esto deberia ser solo para administrador, creo que esta en el endpoint
def deleteUser(user_id: int, db: Session, current_user: User):
    if current_user.role != "admin":
        raise RoleCantDo(f"Solo un administrador puede eliminar usuarios")

    if(user_id == current_user.id):
        raise UserIsSame(f"No puedes eliminarte a ti mismo!")
    user = findUserByFilter("id", db, user_id)
    if not user:
        raise UserNotFoundError(f"Usuario con id {user_id} no encontrado")
    db.delete(user)
    db.commit()
    return {"message": "Usuario eliminado"}

#Permite modificar al usuario su nombre y/o contrasena, verifica que no sean vacias ni que sean la misma que la anterior
def modifyUser(user_id: int, request: ExistingUserRequest, db: Session, current_user: User):
    if current_user.role != "admin" and current_user.id != user_id:
        raise RoleCantDo(f"No tienes permisos para modificar este usuario")
    
    if request.role is not None and current_user.role != "admin":
        raise RoleCantDo(f"Solo un administrador puede modificar roles")
    
    user = findUserByFilter("id", db, user_id)

    if not user:
        raise UserNotFoundError(f"Usuario con id {user_id} no encontrado")
    
    if(request.username):
        if verifyUserName(request.username, db, user_id):
            raise UsernameAlreadyExistsError(f"Ya existe un usuario con ese nombre")
        user.username = request.username
    
    if(request.password):
        if verify_password(request.password, user.password_hash):
            raise InvalidPasswordError(f"La nueva contraseña debe ser distinta a la anterior")
        user.password_hash = hash_password(request.password)
        
    if(request.role and current_user.role == "admin"):
         user.role = request.role
    db.commit()
    db.refresh(user)
    return user

#Funcion creada para buscar usuarios por filtros, por el momento, tenemos que busque a todos, por username o por id
def findUserByFilter(filterType: str, db: Session, filterValue: str = None):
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
def verifyUserName(username: str, db: Session, exclude_user: int = None):
    existing = findUserByFilter("username", db, username)
    if not existing:
        return False
    
    if exclude_user is not None and existing.id == exclude_user:
        return False
    
    return True

#Obtiene todos los usuarios
def getAllUsers(db: Session = Depends(get_db)):
    users = db.query(User).all()
    return users



